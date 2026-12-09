#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_nova_54.py —— 修正新版 Nova 源码在 Linux 5.4 上的头文件不兼容。

Nova 上游主要面向 5.10+，部分 include 在 5.4 上不存在：
  <linux/pgtable.h>        5.8 才拆出来，5.4 用 <asm/pgtable.h>
  <linux/mm.h> 的某些子头  同理

本脚本把不兼容的 include 换成条件编译，>= 5.8 走新路径，否则走 asm 路径。

用法: fix_nova_54.py <kernel_root>
"""

import io
import os
import re
import sys

# (旧 include, 新 include) —— 只在 5.8+ 存在的头
REWRITES = [
    ('#include <linux/pgtable.h>',
     '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)\n'
     '#include <linux/pgtable.h>\n'
     '#else\n'
     '#include <asm/pgtable.h>\n'
     '#endif'),
    ('#include <linux/pgtable_types.h>',
     '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)\n'
     '#include <linux/pgtable_types.h>\n'
     '#else\n'
     '#include <asm/pgtable-types.h>\n'
     '#endif'),
]

TARGET_DIRS = ('drivers/kernelsu',)
EXTS = ('.c', '.h')


def walk_files(root):
    for base in TARGET_DIRS:
        d = os.path.join(root, base)
        if not os.path.isdir(d):
            continue
        for dirpath, _dirnames, filenames in os.walk(d):
            for fn in filenames:
                if fn.endswith(EXTS):
                    yield os.path.join(dirpath, fn)


def main():
    if len(sys.argv) < 2:
        print('用法: fix_nova_54.py <kernel_root>')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: %s 不是目录' % root)
        return 1

    total = 0
    for path in walk_files(root):
        try:
            s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
        except OSError:
            continue
        orig = s
        for old, new in REWRITES:
            if old in s and 'asm/pgtable' not in s:
                s = s.replace(old, new)
                total += 1
        if s != orig:
            io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)
            print('  修正 %s' % os.path.relpath(path, root))

    if total == 0:
        print('  无需修正（没有 5.8+ 专属的头文件引用）')
    else:
        print('  共修正 %d 处' % total)
    return 0


if __name__ == '__main__':
    sys.exit(main())
