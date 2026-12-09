#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_selinux_standalone.py —— 让 selinux/rules.c、sepolicy.c 能独立编译。

上游那两份文件是 unity build 用的：整个 kernel/ 由一个 ksu.c 串起来编译，
所有头都由 kernel_includes.h 和 ksu.c 的 include 顺序带进来，源文件自己
一个 #include 都不写。

但 shirkneko 这棵树的 Kbuild 是每个 .c 独立编译（日志里能看到逐个 rules.o、
sepolicy.o），所以直接把上游文件搬过来会缺版本宏、缺 u32、缺 KERNEL_SU_DOMAIN、
缺 sepolicy 的函数声明、缺 selinux 那三个 policyload 通知函数。

本脚本在最前面补一组等价的 include 和 5.4 的 extern 声明，不改动文件原有内容。

用法: patch_selinux_standalone.py <kernel_root>
"""

import io
import os
import sys

MARK = '/* KSU_54_STANDALONE_INCLUDES */'

BLOCK = MARK + '''
#include <linux/version.h>
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/rcupdate.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/delay.h>
#include <linux/stop_machine.h>
#include <linux/gfp.h>
#include "selinux.h"
#include "sepolicy.h"
#include "ss/policydb.h"

#if LINUX_VERSION_CODE < 329728 /* < 5.8 */
/* 5.4 的 policyload 通知函数签名不带 selinux_state 参数 */
extern void selnl_notify_policyload(u32 seqno);
extern void selinux_status_update_policyload(u32 seqno);
extern void selinux_xfrm_notify_policyload(void);
#endif
'''

TARGETS = [
    'drivers/kernelsu/selinux/rules.c',
    'drivers/kernelsu/selinux/sepolicy.c',
]


def main():
    if len(sys.argv) < 2:
        print('用法: patch_selinux_standalone.py <kernel_root>')
        return 2
    root = sys.argv[1]
    n = 0
    for rel in TARGETS:
        p = os.path.join(root, rel)
        if not os.path.exists(p):
            print('  WARN: %s 不存在，跳过' % rel)
            continue
        s = io.open(p, encoding='utf-8', errors='surrogateescape').read()
        if MARK in s:
            print('  %s: 已补过 include，跳过' % os.path.basename(rel))
            continue
        s = BLOCK + '\n' + s
        io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
        print('  %s: 已补独立编译所需的 include 与 5.4 声明' % os.path.basename(rel))
        n += 1
    if not n:
        print('  无需处理')
    return 0


if __name__ == '__main__':
    sys.exit(main())
