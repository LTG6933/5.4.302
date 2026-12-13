#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fix_module_layout_cfi.py —— 让 struct module 的 cfi_check 字段无条件存在，
从而在不开 CONFIG_CFI_CLANG 的前提下，与原内核的 struct module 布局完全一致。

背景
----
vendor 的 camera.ko 的 __versions 第一项是

    module_layout            0x1b5583b8

这个值由 genksyms 对 struct module 的完整定义算出。struct module 里有一处
条件编译段（include/linux/module.h）：

    #ifdef CONFIG_CFI_CLANG
        cfi_check_fn cfi_check;
    #endif

原移植内核（真机 /proc/config.gz 实测 7048 行）是 CONFIG_CFI_CLANG=y，
本树的 defconfig 模板里没有这一项，于是两边 struct module 在
syms / crcs / num_syms 之后所有字段整体错位一个指针，module_layout 的
CRC 随之不同。check_modstruct_version() 在 simplify_symbols 之前就比对它，
不符直接 -ENOEXEC，用户态显示 Exec format error 而 dmesg 一行都没有。

为什么不是直接把 CONFIG_CFI_CLANG 打开
------------------------------------
试过。#149 打开了 CONFIG_CFI_CLANG=y（依赖 LTO_CLANG && KALLSYMS &&
!GCOV_KERNEL 全部满足，编译也通过、Image 增大约 5.7 MB），但真机刷入后
反复重启，停在开机第一屏。原因是 clang 22 编译 5.4 这套老式
-fsanitize=cfi 与内核运行时存在兼容问题，内核自身在 init 早期就崩。
原内核是 clang 18.1.3 编的，那条路在 18 上成立，在 22 上不成立。

本脚本的做法
------------
保留条件编译，但把 #else 分支补上等价的声明：

    #ifdef CONFIG_CFI_CLANG
        cfi_check_fn cfi_check;
    #else
        /* KSU_MODULE_LAYOUT_CFI_FIELD */
        void (*cfi_check)(uint64_t id, void *ptr, void *diag);
    #endif

genksyms 会把 typedef 展开：cfi_check_fn 的真身是
    typedef void (*cfi_check_fn)(uint64_t id, void *ptr, void *diag);
两条分支展开后是同一个 token 序列
    void ( * ) ( unsigned long long , void * , void * )
所以无论 CONFIG_CFI_CLANG 是 y 还是 n，module_layout 的 CRC 都是同一个。
而 CFI 检查代码本身（kernel/cfi.c 里的 __cfi_check 调用、编译期的
-fsanitize=cfi）在 CONFIG_CFI_CLANG=n 时完全不参与，不会引入 #149 那种
运行时崩溃。

幂等：已改过则跳过。
用法: python3 fix_module_layout_cfi.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import re
import sys

MARK = 'KSU_MODULE_LAYOUT_CFI_FIELD'

RE_BLOCK = re.compile(
    r'#ifdef\s+CONFIG_CFI_CLANG\s*\n'
    r'(\s*)cfi_check_fn\s+cfi_check\s*;\s*\n'
    r'\s*#endif[^\n]*\n'
)

REPLACEMENT = (
    '#ifdef CONFIG_CFI_CLANG\n'
    '{ind}cfi_check_fn cfi_check;\n'
    '#else\n'
    '{ind}/* ' + MARK + '\n'
    '{ind} * 本树不开 CONFIG_CFI_CLANG（clang 22 与 5.4 老式 -fsanitize=cfi\n'
    '{ind} * 运行时不兼容，实测会反复重启在开机第一屏）。但原移植内核开了\n'
    '{ind} * 这一项，struct module 里就有 cfi_check 这个指针；少了它，\n'
    '{ind} * syms/crcs/num_syms 之后所有字段偏移错位，genksyms 算出的\n'
    '{ind} * module_layout CRC 与 vendor 模块的 0x1b5583b8 对不上，\n'
    '{ind} * check_modstruct_version() 直接 -ENOEXEC。\n'
    '{ind} * 这里补一个展开后完全等价的匿名函数指针（cfi_check_fn 的真身\n'
    '{ind} * 就是 typedef void (*)(uint64_t, void *, void *)），两条分支\n'
    '{ind} * 经 genksyms 展开得到同一 token 序列，CRC 因此一致。\n'
    '{ind} * 而 CFI 检查代码本身在 CONFIG_CFI_CLANG=n 时不参与编译与运行。\n'
    '{ind} */\n'
    '{ind}void (*cfi_check)(uint64_t id, void *ptr, void *diag);\n'
    '#endif\n'
)

CANDIDATES = [
    'include/linux/module.h',
]


def main():
    if len(sys.argv) < 2:
        print('用法: python3 fix_module_layout_cfi.py <kernel_root>')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: 目录不存在: %s' % root)
        return 2

    patched = 0
    for rel in CANDIDATES:
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            continue
        s = io.open(p, encoding='utf-8', errors='replace').read()
        if MARK in s:
            print('%s: 已打过，跳过' % rel)
            patched += 1
            continue
        m = RE_BLOCK.search(s)
        if m:
            ind = m.group(1)
            s = s[:m.start()] + REPLACEMENT.format(ind=ind) + s[m.end():]
            io.open(p, 'w', encoding='utf-8').write(s)
            print('%s: 已让 cfi_check 在两分支下都存在（%s）' % (rel, MARK))
            patched += 1
            continue

        # 形态 C：字段已经无条件存在（被别的补丁展开过）。
        # 布局本来就对齐，不需要再动，但要确认它真是那个函数指针。
        m_plain = re.search(
            r'^\s*(cfi_check_fn|void\s*\(\s*\*\s*\)\s*\([^)]*\))\s+cfi_check\s*;',
            s, re.M)
        if m_plain:
            print('%s: cfi_check 已无条件存在，布局已对齐，跳过' % rel)
            patched += 1
            continue

        # 形态 D：整段都没有这个字段。补一个无条件声明，放在 num_syms 之后。
        # 这正是原内核 CFI_CLANG=y 时的字段位置，偏移一致。
        m_anchor = re.search(r'(\tunsigned int num_syms;\n)', s)
        if not m_anchor:
            print('%s: 找不到 num_syms 锚点，无法补 cfi_check 字段' % rel)
            continue
        insert = (
            '\n\t/* ' + MARK + '\n'
            '\t * 本树不开 CONFIG_CFI_CLANG（clang 22 与 5.4 老式 -fsanitize=cfi\n'
            '\t * 运行时不兼容，实测会反复重启在开机第一屏）。但原移植内核开了\n'
            '\t * 这一项，struct module 里就有 cfi_check 这个指针；少了它，\n'
            '\t * syms/crcs/num_syms 之后所有字段偏移错位，genksyms 算出的\n'
            '\t * module_layout CRC 与 vendor 模块的 0x1b5583b8 对不上。\n'
            '\t * cfi_check_fn 的真身是 typedef void (*)(uint64_t, void *, void *)，\n'
            '\t * 这里直接写匿名函数指针，genksyms 展开后 token 序列相同。\n'
            '\t */\n'
            '\tvoid (*cfi_check)(uint64_t id, void *ptr, void *diag);\n'
        )
        s = s[:m_anchor.end()] + insert + s[m_anchor.end():]
        io.open(p, 'w', encoding='utf-8').write(s)
        print('%s: 原树无 cfi_check 字段，已在 num_syms 之后补上（%s）' % (rel, MARK))
        patched += 1

    if not patched:
        print('ERROR: 没有任何文件被处理，确认内核树路径是否正确')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())