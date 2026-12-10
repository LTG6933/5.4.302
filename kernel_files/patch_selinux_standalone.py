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
/* 照上游 ksu.c 的顺序带内核 SELinux 头：这三个 policyload 通知函数
 * 在这个 vendor 的 5.4 上已经 backport 了 selinux_state 参数，
 * 所以不能自己写 extern 声明，否则签名冲突 */
#include <security.h>
#include <avc_ss.h>
#include <objsec.h>
#include <ss/services.h>
#include <ss/symtab.h>
#include <xfrm.h>
#include <avc.h>
@@UAPI_INCLUDE@@
#include "selinux.h"
#include "sepolicy.h"
#include "ss/policydb.h"
'''

# uapi/selinux.h 的位置随 Nova 版本不同：
#   新版重构后 uapi/ 在仓库根（复制进 drivers/kernelsu/uapi/）
#   旧版在 kernel/include/uapi/
# 三个候选按顺序探测，取第一个真实存在的
UAPI_CANDIDATES = [
    '../uapi/selinux.h',
    '../include/uapi/selinux.h',
    '../include/selinux.h',
]

# 都找不到时，把 KSU_SEPOLICY_CMD_* 直接内联定义（内容取自上游 uapi/selinux.h）
UAPI_FALLBACK = '''/* KSU_54_SHIM: uapi/selinux.h 内联（源码树里没找到该文件） */
#ifndef __KSU_UAPI_SELINUX_H
#define __KSU_UAPI_SELINUX_H
#define KSU_SEPOLICY_CMD_NORMAL_PERM 1
#define KSU_SEPOLICY_CMD_XPERM 2
#define KSU_SEPOLICY_CMD_TYPE_STATE 3
#define KSU_SEPOLICY_CMD_TYPE 4
#define KSU_SEPOLICY_CMD_TYPE_ATTR 5
#define KSU_SEPOLICY_CMD_ATTR 6
#define KSU_SEPOLICY_CMD_TYPE_TRANSITION 7
#define KSU_SEPOLICY_CMD_TYPE_CHANGE 8
#define KSU_SEPOLICY_CMD_GENFSCON 9
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_ALLOW 1
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DENY 2
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_AUDITALLOW 3
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DONTAUDIT 4
#define KSU_SEPOLICY_SUBCMD_XPERM_ALLOW 1
#define KSU_SEPOLICY_SUBCMD_XPERM_AUDITALLOW 2
#define KSU_SEPOLICY_SUBCMD_XPERM_DONTAUDIT 3
#define KSU_SEPOLICY_SUBCMD_TYPE_STATE_PERMISSIVE 1
#define KSU_SEPOLICY_SUBCMD_TYPE_STATE_ENFORCE 2
#define KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_CHANGE 1
#define KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_MEMBER 2
#endif'''

TARGETS = [
    'drivers/kernelsu/selinux/rules.c',
    'drivers/kernelsu/selinux/sepolicy.c',
]


def main():
    if len(sys.argv) < 2:
        print('用法: patch_selinux_standalone.py <kernel_root>')
        return 2
    root = sys.argv[1]
    # 探测 uapi 头位置
    probe_dir = os.path.join(root, 'drivers/kernelsu/selinux')
    uapi_line = None
    for cand in UAPI_CANDIDATES:
        if os.path.exists(os.path.join(probe_dir, cand)):
            uapi_line = '#include "%s"' % cand
            print('  uapi 头: %s' % cand)
            break
    if uapi_line is None:
        uapi_line = UAPI_FALLBACK
        print('  uapi 头: 源码树里没找到，内联定义 KSU_SEPOLICY_CMD_*')

    block = BLOCK.replace('@@UAPI_INCLUDE@@', uapi_line)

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
        s = block + '\n' + s
        io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
        print('  %s: 已补独立编译所需的 include 与 5.4 声明' % os.path.basename(rel))
        n += 1
    if not n:
        print('  无需处理')
    return 0


if __name__ == '__main__':
    sys.exit(main())
