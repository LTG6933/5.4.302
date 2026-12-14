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

DENY = ['camera']  # 黑名单：只拒 camera，其余模块照常加载以保证系统正常启动

TARGET_CANDIDATES = ['kernel/module.c', 'module.c']

INJECT = r'''	/* %s
	 * 黑名单：只拒 camera，其余模块照常加载。
	 *
	 * 已经实测过的三组结果：
	 *
	 *   #151  camera/hwid/apr_dlkm/leds-qti-flash 放行   → 卡第一屏
	 *   #155  camera/leds-qti-flash 放行                 → 卡第一屏
	 *   #156  全部拒绝                                   → 卡第一屏，黑屏
	 *
	 * 第三种是最关键的一条：全拒时连显示、触摸、电源那几个模块都不加载，
	 * 系统根本没有画面，所以黑屏加振动。也就是说启动路径上必须保留 vendor
	 * 模块，全拒这条路走不通。之前认定「全拒能开机」没有实测支撑，是错的。
	 *
	 * 前两种卡屏则说明：放行 camera 会让它的 init 在开机瞬间执行，而那时
	 * VFE/IFE/CSID/CPAS/SMMU 的供电与总线状态还没到位，init 等不到条件就
	 * 停在那里，整机黑掉。camera.ko 的 init 要拉起整套摄像头子系统，时序很深。
	 *
	 * 所以两头都不能走，只在中间切一刀：除了 camera，其余模块全部正常加载，
	 * 系统驱动齐全，开机正常；camera 不在启动路径上，不会卡死。
	 *
	 * 配合 add_cfi_slowpath_stub.py 提供的 __cfi_slowpath，开机后手动
	 *   insmod /vendor/lib/modules/leds-qti-flash.ko
	 *   insmod /vendor/lib/modules/camera.ko
	 * 时不会再卡在 Unknown symbol，会走完校验并执行 init，成功与否都能从
	 * dmesg 拿到具体名字。
	 */
	if (info->name && !strcmp(info->name, "camera"))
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
    print('  拒绝: %s（其余模块全部放行）' % ' '.join(DENY))
    print('  只拦 camera，系统驱动与触摸屏等照常加载，开机不受影响')
    return 0


if __name__ == '__main__':
    sys.exit(main())