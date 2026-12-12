#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_uname_spoof.py —— 让 CMD_SUSFS_SET_UNAME 真正改到 uname。

问题
----
dmesg 里能看到这条成功：

    susfs:[0][1148][susfs_set_uname] set spoofed release: '4.19.157-perf-g1234567'
    susfs:[0][1148][susfs_set_uname] CMD_SUSFS_SET_UNAME -> ret: 0

但刷完机跑 uname -r，拿到的仍然是真实值 5.4.302-11509ce9-g62792d2b61f7。

原因：SUSFS 2.4.0 的 susfs_set_uname() 只把字符串存进自己的缓冲区，
真正替换返回值要靠 susfs_spoof_uname() 在 sys_newuname 的钩子里被调用。
而 Nova 3.x 的仓库里，susfs_spoof_uname 没有任何调用点：

    grep -rn "susfs_spoof_uname" kernel/   →  空

老版 KernelSU 在 kernel/ksu.c 的 newuname 钩子里调过它，Nova 改架构时
把这个调用点一起去掉了。所以值收下了，uname 照原样返回。

处置
----
Nova 自己有一套 feature/uts_spoof.c：ksu_set_spoof_version() 直接改写
init_uts_ns.name.release / version，是「一次性改全局」的路子，不需要钩子。
这里把两条接起来：CMD_SUSFS_SET_UNAME 处理完之后，把同一份 release/version
再交给 ksu_set_spoof_version()，uname 立刻反映新值。

为什么可以这样接
  st_susfs_uname 的布局是 char release[65]; char version[65]; int err;
  （SUSFS_UNAME_LEN = __NEW_UTS_LEN + 1 = 65）
  susfs_set_uname() 只读这块用户内存，不改它，所以处理完再读一次是安全的。

幂等：命中 KSU_SUSFS_UNAME_SPOOF 标记则跳过。

用法:
  python3 fix_susfs_uname_spoof.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SUSFS_UNAME_SPOOF'

BRIDGE_C = 'drivers/kernelsu/hook/syscall_event_bridge.c'

OLD_CASE = '''	case CMD_SUSFS_SET_UNAME:
		susfs_set_uname((void __user **)&arg);
		break;'''

NEW_CASE = '''	case CMD_SUSFS_SET_UNAME: {
		char __rel[65] = {0};
		char __ver[65] = {0};

		/* KSU_SUSFS_UNAME_SPOOF
		 * susfs_set_uname() 只把值存进缓冲区，SUSFS 的替换由
		 * susfs_spoof_uname() 在 newuname 钩子里做，而 Nova 没有那个调用点。
		 * st_susfs_uname 是 release[65] + version[65] + err(int)，
		 * susfs_set_uname() 只读这块内存，所以处理完再读一次是安全的。
		 * 拿到值后交给 Nova 自己的 ksu_set_spoof_version()，它直接改写
		 * init_uts_ns，uname 立刻反映新值。
		 */
		if (arg && !copy_from_user(__rel, (void __user *)arg, 64) &&
		    !copy_from_user(__ver, (void __user *)((char __user *)arg + 65), 64)) {
			susfs_set_uname((void __user **)&arg);
			if (__rel[0] != '\\0')
				ksu_set_spoof_version(__rel, __ver[0] != '\\0' ? __ver : NULL);
		} else {
			susfs_set_uname((void __user **)&arg);
		}
		break;
	}'''

INCLUDES = '''
/* KSU_SUSFS_UNAME_SPOOF */
#include <linux/uaccess.h>
#include "feature/uts_spoof.h"
'''


def read(p):
    with io.open(p, encoding='utf-8') as f:
        return f.read()


def write(p, s):
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: 不是目录: %s' % root)
        return 1

    p = os.path.join(root, BRIDGE_C)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % BRIDGE_C)
        return 0

    if 'KSU_SUSFS_PRCTL_DISPATCH' not in s or 'KSU_SUSFS_REBOOT_MAGIC' not in s:
        print('ERROR: 分发器还没补全，先跑 prctl 与 reboot 两个补丁')
        return 1

    n = s.count(OLD_CASE)
    if n != 2:
        print('ERROR: SET_UNAME 分支出现 %d 处（期望 2：prctl 与 reboot 各一），拒绝改写' % n)
        return 1

    s = s.replace(OLD_CASE, NEW_CASE)

    anchor = '#include <linux/static_key.h>\n'
    if s.count(anchor) != 1:
        print('ERROR: include 锚点出现 %d 次（期望 1）' % s.count(anchor))
        return 1
    s = s.replace(anchor, anchor + INCLUDES, 1)

    write(p, s)
    print('%s: SET_UNAME 已接上 ksu_set_spoof_version（两处），并补了 include' % BRIDGE_C)
    return 0


if __name__ == '__main__':
    sys.exit(main())
