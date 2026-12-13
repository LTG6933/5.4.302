#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_cfi_no_panic.py —— 保留 __cfi_slowpath 这个名字，但 CFI 失败只警告不 panic。

死结在哪
--------
vendor 的 camera.ko 是按 CFI 编的，它的未定义符号里有一个

    UND __cfi_slowpath

而 kernel/cfi.c 里这个符号的名字由 CONFIG_CFI_PERMISSIVE 决定：

    #ifdef CONFIG_CFI_PERMISSIVE
    #define cfi_failure_handler  __ubsan_handle_cfi_check_fail
    #define cfi_slowpath_handler __cfi_slowpath_diag
    #else
    #define cfi_failure_handler  __ubsan_handle_cfi_check_fail_abort
    #define cfi_slowpath_handler __cfi_slowpath
    #endif

于是三条路全被堵死：
  1) CONFIG_CFI_CLANG=n
     kernel/Makefile:108 是 obj-$(CONFIG_CFI_CLANG) += cfi.o，
     cfi.o 不编译，__cfi_slowpath 不存在，camera.ko 在 simplify_symbols
     阶段就以 Unknown symbol 被拒。相机永远起不来（#147 / #151 就是这样）。
  2) CONFIG_CFI_CLANG=y 且 enforcing
     符号有了，模块能加载，但 handle_cfi_failure() 里是
         panic("CFI failure (target: %pS)\\n", ptr);
     任何一次 CFI 检查失败直接 panic，真机卡在开机第一屏（#149）。
  3) CONFIG_CFI_CLANG=y 且 CONFIG_CFI_PERMISSIVE=y
     失败只 WARN，但符号名变成 __cfi_slowpath_diag，camera.ko 要的
     __cfi_slowpath 又不见了。

本脚本的做法
------------
保持 CONFIG_CFI_PERMISSIVE 关闭（这样 cfi_slowpath_handler 仍然展开成
__cfi_slowpath，camera.ko 的未定义符号能被解析），只把
handle_cfi_failure() 的函数体从 panic() 换成 WARN_RATELIMIT()。

于是：
  - __cfi_slowpath 存在            → camera.ko 能加载
  - struct module 带 cfi_check     → module_layout CRC 与原内核一致
  - CFI 检查失败只警告             → 不再 panic，能开机
  - 真正的 CFI 失败可见            → dmesg 里有 "CFI failure (target: ...)"
    而不是无声卡屏，下一轮就能拿到具体失败点

幂等：已打过则跳过。
用法: python3 patch_cfi_no_panic.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_CFI_NO_PANIC'

TARGET_CANDIDATES = ['kernel/cfi.c', 'cfi.c']

OLD = '''static inline void handle_cfi_failure(void *ptr)
{
	if (IS_ENABLED(CONFIG_CFI_PERMISSIVE))
		WARN_RATELIMIT(1, "CFI failure (target: %pS):\\n", ptr);
	else
		panic("CFI failure (target: %pS)\\n", ptr);
}'''

NEW = '''static inline void handle_cfi_failure(void *ptr)
{
	/* %s
	 * 保留 enforcing 分支下的符号名（__cfi_slowpath），因为 vendor 的
	 * camera.ko 只认这个名字；但把 panic 换成 WARN，让 CFI 失败不再
	 * 直接把机器打死在开机第一屏。
	 *
	 * 原实现里 enforcing 走的是：
	 *     panic("CFI failure (target: %%pS)");
	 * #149 开了 CONFIG_CFI_CLANG=y 却卡第一屏，就是撞在这里。
	 * 而切到 CONFIG_CFI_PERMISSIVE=y 又会让 cfi_slowpath_handler 改名成
	 * __cfi_slowpath_diag，camera.ko 要的 __cfi_slowpath 随之消失。
	 *
	 * 折中：名字不动，只改行为。失败仍会打出 target，可定位。
	 */
	WARN_RATELIMIT(1, "CFI failure (target: %%pS):\\n", ptr);
}''' % MARK


def main():
    if len(sys.argv) < 2:
        print('用法: python3 patch_cfi_no_panic.py <kernel_root>')
        return 2
    root = sys.argv[1]
    # 传进来的 root 可能是仓库根，也可能是已经 cd 进去的 kernel/，
    # 两种都试一遍，免得 kernel/kernel/cfi.c 这种拼错。
    p = None
    for cand in TARGET_CANDIDATES:
        q = os.path.join(root, cand)
        if os.path.isfile(q):
            p = q
            break
    if p is None:
        print('ERROR: 找不到 cfi.c（试过 %s）' % ', '.join(TARGET_CANDIDATES))
        return 2
    print('  定位: %s' % p)

    s = io.open(p, encoding='utf-8', errors='replace').read()

    if MARK in s:
        print('%s: 已打过，跳过' % p)
        return 0

    if OLD not in s:
        print('%s: 找不到原始的 handle_cfi_failure()，树里的写法可能不同' % p)
        print('  期望匹配的是 enforcing 分支带 panic 的那一版')
        return 1

    s = s.replace(OLD, NEW, 1)
    io.open(p, 'w', encoding='utf-8').write(s)
    print('%s: handle_cfi_failure() 已改为只 WARN 不 panic（%s）' % (p, MARK))
    print('  __cfi_slowpath 符号名保持不变，camera.ko 仍可解析')
    return 0


if __name__ == '__main__':
    sys.exit(main())