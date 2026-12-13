#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
module_load_whitelist.py —— 只放行指定模块，其余一律 -ENOEXEC。

为什么要这一步
--------------
这棵树的 module.c 被两条强制 flag 控着：MODULE_INIT_IGNORE_VERMAGIC 和
MODULE_INIT_IGNORE_MODVERSIONS。带着它们、而 CONFIG_MODULE_FORCE_LOAD=n 时，
try_to_force_load() 直接 return -ENOEXEC，连一条日志都不打 —— 用户态只看到
「Exec format error」，dmesg 一片空白。

撤掉它们（#150）之后模块能真正参与 same_magic 和 CRC 比对，真机却卡在开机
第一屏。原因是模块 ini t真正开始执行了，其中某一个是启动路径上不可少的，
在这棵树上它的 init 跑不完。

于是把它切开：白名单里的模块照常走完整校验并可加载，白名单外的一律
-ENOEXEC，等效于 #147 的启动行为（#147 能开机）。这样启动路径保住，
同时相机依赖链上那四个模块真正被检验一次。

放行名单
--------
camera、hwid、apr_dlkm、leds-qti-flash

camera.ko 的 modinfo 里 depends=leds-qti-flash,hwid，apr_dlkm 是它运行期
依赖的 APR 通道。四个都放行，别的全拒。

判定位置
--------
check_modinfo() 的最开头。此时 info->name 已由 setup_load_info() 填好，
拿它比较最直接，也早于 same_magic 与 mod_syms 查找，不会产生副作用。

幂等：已打过则跳过。
用法: python3 module_load_whitelist.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_MODULE_WHITELIST'

ALLOW = []  # 空表示全拒：先保证开机，相机模块改为开机后手动 insmod

TARGET_CANDIDATES = ['kernel/module.c', 'module.c']

INJECT = r'''	/* %s
	 * 全部拒绝：启动路径上一个 vendor 模块都不加载。
	 *
	 * 起因：撤掉 MODULE_INIT_IGNORE_VERMAGIC / _MODVERSIONS 之后（#150），
	 * 模块真正参与 same_magic 与 CRC 比对并开始执行 init，真机卡在开机第一屏。
	 * 而带着那两条 flag、FORCE_LOAD=n 时又是静默 -ENOEXEC，模块一个都进不来
	 * （#147，能开机）。两头都堵着，只能把中间切开。
	 *
	 * 名单为空，等于全拒。这一步是有意退回来的：
	 *
	 *   #147  kernel_size=51737088  白名单空          能开机
	 *   #151  kernel_size=51870208  camera/hwid/apr_dlkm/leds-qti-flash  卡第一屏
	 *   #155  kernel_size=51870208  camera/leds-qti-flash                卡第一屏
	 *
	 * #151 与 #155 的体积完全相同（少放两个模块名的字节被页对齐吸收），
	 * 但两次都卡在有振动、不重启的第一屏。也就是说 hwid 与 apr_dlkm 不是
	 * 元凶，问题在两次共有的那两个里：camera 或 leds-qti-flash。
	 *
	 * camera.ko 的 init 要拉起 VFE/IFE/CSID/CPAS/SMMU 整套子系统，硬件时序
	 * 很深，放在启动路径上跑就会卡死。所以先把它从启动路径摘出去，让开机
	 * 退回 #147 那条稳定路径，再由用户开机后手动 insmod。
	 *
	 * 这一版与 #147 的区别：__cfi_slowpath 的 stub 在（add_cfi_slowpath_stub.py），
	 * 所以手动 insmod camera.ko 不会卡在 Unknown symbol，而是能走进更深处，
	 * 把真正的失败原因暴露出来。
	 *
	 * 名单外的模块一律拒绝。
	 */
	if (info->name)
		return -ENOEXEC;

'''


def main():
    if len(sys.argv) < 2:
        print('用法: python3 module_load_whitelist.py <kernel_root>')
        return 2
    root = sys.argv[1]
    p = None
    for cand in TARGET_CANDIDATES:
        q = os.path.join(root, cand)
        if os.path.isfile(q):
            p = q
            break
    if p is None:
        print('ERROR: 找不到 module.c（试过 %s）' % ', '.join(TARGET_CANDIDATES))
        return 2
    print('  定位: %s' % p)

    s = io.open(p, encoding='utf-8', errors='replace').read()

    if MARK in s:
        print('%s: 白名单已存在，跳过' % p)
        return 0

    # 定位 check_modinfo 的函数体开头
    import re
    m = re.search(r'static int check_modinfo\(struct load_info \*info,\s*'
                  r'struct module \*mod,\s*int flags\)\s*\n\{\n', s)
    if not m:
        # 参数可能写成一行
        m = re.search(r'static int check_modinfo\([^)]*\)\s*\n\{\n', s)
    if not m:
        print('ERROR: %s 里找不到 check_modinfo() 的定义' % p)
        return 1

    s = s[:m.end()] + (INJECT % MARK) + s[m.end():]
    io.open(p, 'w', encoding='utf-8').write(s)
    print('%s: 已注入模块白名单（%s）' % (p, MARK))
    print('  放行: %s' % ' '.join(ALLOW))
    print('  其余模块返回 -ENOEXEC，启动路径与 #147 一致')
    return 0


if __name__ == '__main__':
    sys.exit(main())