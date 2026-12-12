#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_kallsyms_hide.py —— 补齐 /proc/kallsyms 符号隐藏的漏网规则。

现状
----
kernel/kallsyms.c 的 s_show() 里已经有 SUSFS 的隐藏逻辑：

    #ifndef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
        seq_printf(m, "%px %c %s\\n", value, iter->type, iter->name);
    #else
        {
            if (strstr(iter->name, "ksu_") || !strncmp(iter->name, "susfs_", 6)
                || !strncmp(iter->name, "ksud", 4)) {
                return 0;
            }
            seq_printf(m, "%px %c %s\\n", value, iter->type, iter->name);
        }
    #endif

ke/susfs 是编进 vmlinux 的内置符号，iter->module_name 为空，所以走的是
下面那个带过滤的 #else 分支，规则本身是生效的。

漏网
----
ksu.c 里有：

    static int __init kernelsu_init(void)     // 280 行
    device_initcall(kernelsu_init);           // 354 行

static 函数被 device_initcall 引用，不会被优化掉；CONFIG_KALLSYMS_ALL=y 时
它会出现在 /proc/kallsyms 里。而 "kernelsu_init" 既不包含 "ksu_"
（是 kernelsu_），也没有 susfs_ / ksud 前缀，三个规则一个都命不中。

workflow 收集符号时用的也是 grep -E "^(susfs_|ksu_|ksud)"，
所以 kernel.syms.txt 里看不到它，对着符号表检查也发现不了这个缺口。

做法
----
把条件扩成：

    if (strstr(iter->name, "ksu_") || strstr(iter->name, "kernelsu")
        || !strncmp(iter->name, "susfs_", 6) || !strncmp(iter->name, "ksud", 4))

"kernelsu" 命中了 kernelsu_init / kernelsu_exit 这类符号。内核里没有别的
正常符号名包含这个子串，不会误杀。

幂等：已经加过就跳过。

用法
----
  fix_kallsyms_hide.py <kernel_root>
"""

import io
import os
import sys

TARGET = 'kernel/kallsyms.c'
MARK = 'KSU_KALLSYMS_HIDE_EXT'

ORIG = ('if (strstr(iter->name, "ksu_") || '
        '!strncmp(iter->name, "susfs_", 6) || '
        '!strncmp(iter->name, "ksud", 4)) {')

NEW = ('/* %s\n'
       '\t\t * 原有三条规则漏掉 kernelsu_init / kernelsu_exit：\n'
       '\t\t * 它们不含 ksu_，也没有 susfs_ / ksud 前缀，但确实在符号表里。\n'
       '\t\t * 内核中没有其它正常符号包含 kernelsu 子串，不会误杀。\n'
       '\t\t */\n'
       '\t\tif (strstr(iter->name, "ksu_") || '
       'strstr(iter->name, "kernelsu") ||\n'
       '\t\t    !strncmp(iter->name, "susfs_", 6) || '
       '!strncmp(iter->name, "ksud", 4)) {') % MARK


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2
    path = os.path.join(sys.argv[1], TARGET)
    if not os.path.isfile(path):
        print('ERROR: 找不到 %s' % path)
        return 1

    s = io.open(path, encoding='utf-8').read()

    if MARK in s:
        print('  %s: %s 已存在，跳过' % (TARGET, MARK))
        return 0

    if ORIG not in s:
        # 可能上游改了写法，或者没带这段 SUSFS 逻辑
        if 'CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS' not in s:
            print('WARN: %s 里没有 SUSFS 隐藏逻辑，上游可能变了，跳过' % TARGET)
            return 0
        print('ERROR: 找到 SUSFS 隐藏宏但过滤条件不是预期写法')
        print('       期望片段: %s' % ORIG)
        return 1

    s = s.replace(ORIG, NEW, 1)
    io.open(path, 'w', encoding='utf-8').write(s)

    t = io.open(path, encoding='utf-8').read()
    if 'strstr(iter->name, "kernelsu")' not in t:
        print('ERROR: 补丁后仍没有 kernelsu 规则')
        return 1
    print('  %s: 已补 kernelsu 过滤规则（覆盖 kernelsu_init / kernelsu_exit）' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())