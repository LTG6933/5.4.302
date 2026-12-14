#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
allow_vendor_modules.py —— 只给相机链路上的那几个模块开 vermagic 后门，
内核自己的 UTS_RELEASE 保持原样，initramfs 的模块照常匹配。

为什么要换掉「改 LOCALVERSION」这条路
------------------------------------
之前为了让 camera.ko 的 vermagic 对得上，把 CONFIG_LOCALVERSION 从
-11509ce9-g62792d2b61f7 改成了 -qgki-odin-QiuChenly。结果是：

  #134  LOCALVERSION=-11509ce9-g62792d2b61f7
        第一段 initramfs 的模块匹配 → 能开机
        vendor 模块 vermagic 不符，被 check_modinfo() 拒成 -ENOEXEC
        dmesg 一行不打，用户侧只看到 Exec format error

  #161  LOCALVERSION=-qgki-odin-QiuChenly
        vendor 模块匹配了
        但第一段 initramfs 的模块（按 -11509ce9-g62792d2b61f7 编的）反而不匹配
        第一段加载失败 → 卡开机第一屏，有振动，不重启

实测佐证来自 #134 上跑出来的那两条：
    insmod: failed to load leds-qti-flash.ko: Exec format error
    insmod: failed to load camera.ko: Exec format error
连 leds-qti-flash 也被拒，说明被拒的是「这批 vendor 模块」，不是相机一个。

所以 LOCALVERSION 这条不能动。要放行 vendor 模块，只能在 check_modinfo()
里单点开口子：

    static int check_modinfo(struct module *mod, struct load_info *info, int flags)
    {
            ...
            err = check_modinfo_arch(mod, info);   <-- 这里读 vermagic 比较
            ...
    }

本脚本在 check_modinfo() 函数体最前面插一段：名字命中白名单就直接返回 0，
跳过 vermagic 与 arch magic 两道比较。其余模块一律走原逻辑，行为不变。

为什么不继续用拒 camera 的黑名单
--------------------------------
#157 试过「只拒 camera、其余全放」，仍然卡第一屏。因为拒掉的那一刻，
第一段 initramfs 里如果有 camera 链上的东西，就被拆了。现在是反过来：
一个都不拒，只放白名单跳过 vermagic。

module_layout 的 CRC 仍然由 pin_module_layout_crc.py 钉在 0x1b5583b8，
__cfi_slowpath 仍由 add_cfi_slowpath_stub.py 提供，两处配合才能让
camera.ko 的 290 条 __versions 全部通过。

幂等：已打过则跳过。
用法: python3 allow_vendor_modules.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import re
import sys

MARK = 'KSU_ALLOW_VENDOR_MODULES'

# 相机链：camera 依赖 leds-qti-flash；hwid 与 apr_dlkm 是配套的 vendor 侧模块。
# 这些都按 -qgki-odin-QiuChenly 编，与内核的 -11509ce9-g62792d2b61f7 不同。
ALLOW = ['camera', 'leds-qti-flash', 'hwid', 'apr_dlkm', 'camerallog']

TARGET_CANDIDATES = ['kernel/module.c', 'module.c']

TEMPLATE = '''	/* %(mark)s
	 * 相机链路上的 vendor 模块按 -qgki-odin-QiuChenly 编，本内核的
	 * UTS_RELEASE 是原样那条（initramfs 要用它匹配），所以这两个 vermagic
	 * 永远对不上。check_modinfo() 会把它拒成 -ENOEXEC，一行日志都不打。
	 *
	 * 这里在函数体最前面单点开口：只有下面这几个名字跳过 vermagic 比较，
	 * 其余模块全部走原逻辑。LOCALVERSION 不动，第一段 initramfs 照常加载。
	 */
	if (info->name) {
		static const char * const ksu_allow[] = {
%(names)s
		};
		int ksu_i;
		for (ksu_i = 0; ksu_i < (int)ARRAY_SIZE(ksu_allow); ksu_i++) {
			if (!strcmp(info->name, ksu_allow[ksu_i]))
				return 0;
		}
	}
'''


def main():
    if len(sys.argv) < 2:
        print('用法: python3 allow_vendor_modules.py <kernel_root>')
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

    src = io.open(p, encoding='utf-8', errors='replace').read()

    if MARK in src:
        print('%s: 白名单已存在，跳过' % p)
        return 0

    # 锚点必须落在所有局部声明之后。
    # 这棵树是 -std=gnu89（Makefile:491），语句后面再出现声明会直接编译失败，
    # 所以不能插在函数体最前面 —— 那里有 const char *modmagic 和 int err 两条声明。
    # 5.4 的 check_modinfo() 开头是：
    #     const char *modmagic = get_modinfo(info, "vermagic");
    #     int err;
    #     if (flags & MODULE_INIT_IGNORE_VERMAGIC)
    # 把注入放到 int err; 之后，后面全是语句，gnu89 完全合规。
    m = None
    for pat in (r'static int check_modinfo\(struct module \*mod,[\s\S]{0,200}?\n\tconst char \*modmagic = get_modinfo\(info, "vermagic"\);\n\tint err;\n',
                r'static int check_modinfo\(struct module \*mod,[\s\S]{0,200}?\n\tint err;\n'):
        m = re.search(pat, src)
        if m:
            break
    if not m:
        print('ERROR: 找不到 check_modinfo 的声明区')
        print('  本树可能把签名或局部变量改了，需要按实际形态调整锚点')
        return 1

    names = '\n'.join('\t\t\t"%s",' % n for n in ALLOW)
    inject = TEMPLATE % {'mark': MARK, 'names': names}
    src = src[:m.end()] + inject + src[m.end():]

    io.open(p, 'w', encoding='utf-8').write(src)
    print('%s: 已注入白名单（%s）' % (p, ', '.join(ALLOW)))
    print('  这几个模块跳过 vermagic 比较，其余模块走原逻辑')
    print('  LOCALVERSION 不动，第一段 initramfs 的模块照常匹配')
    return 0


if __name__ == '__main__':
    sys.exit(main())