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
/* 上游 kernel/ 是 unity build：ksu.c 依次 include kernel_includes.h、
   内核 SELinux 头、uapi 头、kernel_compat.h，其它 .c 由 ksu.c 串起来编译，
   所以它们自己一个 include 都不写。这棵树是每个 .c 独立编译（能看到逐个
   rules.o / sepolicy.o），这里照同样的顺序把入口补上，兼容层就全在了：
     kernel_includes.h  → C23 兼容（nullptr/constexpr/auto）
     kernel_compat.h    → 654 行 5.x 兼容宏
                          （copy_from_user_nofault、strncpy_from_user_nofault、
                           TWA_RESUME、strscpy_pad、path_mount ...） */
#ifndef KSU_COMPAT_USE_SELINUX_STATE
#define KSU_COMPAT_USE_SELINUX_STATE 1
#endif
#include "../kernel_includes.h"
#include <security.h>
#include <avc_ss.h>
#include <objsec.h>
#include <ss/services.h>
#include <ss/symtab.h>
#include <xfrm.h>
#include <avc.h>
@@UAPI_INCLUDE@@
#include "../kernel_compat.h"
#include "selinux.h"
#include "sepolicy.h"
#include "ss/policydb.h"

/* 上游只有调用、没有定义（这个分支里缺），给个空实现：
 * 它的作用是记录「已应用过哪些 sepolicy 命令」，规则本身已经写进 policydb 了 */
#ifndef ksu_add_shit_to_list
static inline void ksu_add_shit_to_list(u32 cmd, const char **args)
{
	(void)cmd;
	(void)args;
}
#endif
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
        name = os.path.basename(rel)
        changed = False

        # 上游源码里用了 C23 的 nullptr，内核按 gnu11/gnu17 编，它是个未定义标识符
        if 'nullptr' in s:
            cnt = s.count('nullptr')
            s = s.replace('nullptr', 'NULL')
            print('  %s: nullptr -> NULL（%d 处，C23 关键字）' % (name, cnt))
            changed = True

        if MARK in s:
            print('  %s: 已补过 include' % name)
        else:
            s = block + '\n' + s
            print('  %s: 已补独立编译所需的 include 与 5.4 声明' % name)
            changed = True

        if changed:
            io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
            n += 1
    if not n:
        print('  无需处理')
    return 0


if __name__ == '__main__':
    sys.exit(main())
