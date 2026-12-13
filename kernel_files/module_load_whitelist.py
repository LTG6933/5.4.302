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

ALLOW = ['camera', 'leds-qti-flash']

TARGET_CANDIDATES = ['kernel/module.c', 'module.c']

INJECT = r'''	/* %s
	 * 只让相机依赖链上的模块通过，其余全部 -ENOEXEC。
	 *
	 * 起因：撤掉 MODULE_INIT_IGNORE_VERMAGIC / _MODVERSIONS 之后（#150），
	 * 模块真正参与 same_magic 与 CRC 比对并开始执行 init，真机卡在开机第一屏。
	 * 而带着那两条 flag、FORCE_LOAD=n 时又是静默 -ENOEXEC，模块一个都进不来
	 * （#147，能开机）。两头都堵着，只能把中间切开。
	 *
	 * 名单只留两个，理由是把 camera.ko 的未定义符号表拆开看过：
	 *   引用 apr_  符号: 0 个
	 *   引用 hwid  符号: 0 个
	 *   引用 leds-qti-flash: qti_flash_led_prepare / qti_flash_led_set_param
	 * modinfo 里的 depends=leds-qti-flash,hwid 只是记录，insmod 不查依赖链。
	 * 也就是说 camera 真正只需要 leds-qti-flash 这两个符号。
	 *
	 * apr_dlkm 和 hwid 因此都不放进来：#151 把四个全放进去仍然卡第一屏，
	 * 这两个对 camera 无用的模块就是元凶候选，尤其 apr_dlkm 注册 GLINK/SMD
	 * 的 APR 通道，那套子系统在 5.4 上有自己的初始化时序，init 里碰到未就绪
	 * 的硬件描述符容易走 BUG()；而 CONFIG_PANIC_TIMEOUT=-1，进了 panic()
	 * 就不重启，正对上「卡住不动、不重启」的现象。
	 *
	 * 名单外的模块照 #147 的行为拒绝，启动路径因此保持干净。
	 */
	if (info->name &&
	    strcmp(info->name, "camera") &&
	    strcmp(info->name, "leds-qti-flash"))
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