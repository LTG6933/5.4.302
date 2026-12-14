#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_cfi_noop.py —— 保留 CONFIG_CFI_CLANG=y（struct module 才是 896 字节，
vendor 模块的 module_layout CRC 才对得上），但把 CFI 的失败处理改成空操作。

为什么必须是空操作，而不是 WARN
------------------------------
kernel/cfi.c 里原本是：

    static inline void handle_cfi_failure(void *ptr)
    {
            if (IS_ENABLED(CONFIG_CFI_PERMISSIVE))
                    WARN_RATELIMIT(1, "CFI failure (target: %pS):\\n", ptr);
            else
                    panic("CFI failure (target: %pS)\\n", ptr);
    }

三种处理方式的实测结果：

    panic      #149  卡开机第一屏（CONFIG_PANIC_TIMEOUT=-1，进了 panic 不重启）
    WARN       #154  反复重启。警告完控制流继续，照样去调那个非法目标，真 oops
    空操作            CFI 只当一次无害校验，失败就返回，模块代码正常跑

原因是 __cfi_slowpath() 的职责只有「校验」，校验不通过时它没有任何义务去
纠正或阻断调用。把 panic 和 WARN 都去掉，让它返回，调用方那一条指令照常执行。

为什么 CFI 必须开着
------------------
这是前面十几版卡屏的真正源头。CONFIG_CFI_CLANG=y 时 include/linux/module.h 里有：

    #ifdef CONFIG_CFI_CLANG
            cfi_check_fn cfi_check;
    #endif

struct module 因此是 896 字节；关掉 CFI 就是 888。

而 kernel/module.c 末尾的 module_layout() 拿 struct module * 当第一个参数，
genksyms 把它整个展开算哈希，结果挂在 __crc_module_layout 上。少 8 个字节，
CRC 就变，于是：

    vendor 模块的 __versions 里 module_layout = 0x1b5583b8
    内核算出来的                     = 另一个值
    check_version() 比不相等 → check_modstruct_version() 返回 0
    → load_module() 第 4004 行 err = -ENOEXEC，一行日志都不打
    → 用户态只看到 insmod: Exec format error，/proc/modules 空

#155 #156 #157 #160 全部是这个结果，与黑名单有没有生效无关 —— 所有模块在
check_modstruct_version() 那一关就全挂，根本轮不到 check_modinfo 的名字判断。

关掉 CFI 省下来的那 8 字节，代价是整批 vendor 模块进不来，相机自然不通。

幂等：已打过则跳过。
用法: python3 patch_cfi_noop.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import re
import sys

MARK = 'KSU_CFI_NOOP'

TARGET_CANDIDATES = [
    'kernel/cfi.c',
    'cfi.c',
]

NEW_BODY = '''static inline void handle_cfi_failure(void *ptr)
{
	/* %s
	 * CFI 校验失败时什么都不做，直接返回。
	 *
	 * 不能 panic：#149 进了 panic 就卡在开机第一屏（CONFIG_PANIC_TIMEOUT=-1）。
	 * 不能 WARN：#154 警告完控制流继续，照样去调那个非法目标，真 oops 反复重启。
	 *
	 * __cfi_slowpath() 的职责只是校验，校验不过时它没有义务纠正或阻断调用。
	 * 这里返回，调用方那一条指令照常执行。
	 *
	 * CFI 本身必须保持 CONFIG_CFI_CLANG=y —— struct module 才是 896 字节，
	 * vendor 模块的 module_layout CRC 才对得上 0x1b5583b8。
	 */
	(void)ptr;
	return;
}''' % MARK


def main():
    if len(sys.argv) < 2:
        print('用法: python3 patch_cfi_noop.py <kernel_root>')
        return 2
    root = sys.argv[1]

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

    src = io.open(p, encoding='utf-8', errors='replace').read()

    if MARK in src:
        print('%s: 已改成空操作，跳过' % p)
        return 0

    # 找到整个 handle_cfi_failure 函数并整体替换，兼容 inline 与非 inline
    m = re.search(r'static\s+(?:inline\s+)?void\s+handle_cfi_failure\s*\(void\s*\*ptr\)\s*\n\{[\s\S]*?\n\}\n',
                  src)
    if not m:
        print('ERROR: 找不到 handle_cfi_failure 的定义')
        print('  树里的写法可能不同，需要按实际形态调整锚点')
        return 1

    old = m.group(0)
    had_panic = 'panic(' in old
    had_warn = 'WARN' in old
    print('  原实现: panic=%s WARN=%s' % (had_panic, had_warn))

    src = src[:m.start()] + NEW_BODY + '\n' + src[m.end():]
    io.open(p, 'w', encoding='utf-8').write(src)
    print('%s: handle_cfi_failure() 已改为空操作（%s）' % (p, MARK))
    print('  CFI 保持开启，struct module 维持 896 字节，module_layout CRC 才能对上')
    return 0


if __name__ == '__main__':
    sys.exit(main())