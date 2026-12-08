#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_namei.py —— 把树内 namei.c 的 1.5.x i_state 位判定换成 2.4.0 接口。

树内（1.5.7）写法：
    if (unlikely(inode->i_state & INODE_STATE_SUS_PATH)) { ... }
    if (unlikely(filp->f_inode->i_state & INODE_STATE_OPEN_REDIRECT)) { ... }

2.4.0 写法：
    if (unlikely(susfs_is_inode_sus_path(inode))) { ... }
    if (unlikely(SUSFS_IS_INODE_OPEN_REDIRECT(filp->f_inode))) { ... }

用法: python3 fix_namei.py fs/namei.c
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import re
import sys

RE_SUS_PATH = re.compile(
    r'([A-Za-z_]\w*(?:->[A-Za-z_]\w*)*)->i_state\s*&\s*INODE_STATE_SUS_PATH'
)
RE_OPEN_REDIRECT = re.compile(
    r'([A-Za-z_]\w*(?:->[A-Za-z_]\w*)*)->f_inode->i_state\s*&\s*INODE_STATE_OPEN_REDIRECT'
)

ANCHOR = '#include <linux/susfs_def.h>\n'
EXTERN = 'extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n'


def has_extern(s):
    for line in s.split('\n'):
        if 'susfs_is_inode_sus_path' in line and 'extern' in line:
            return True
    return False


def main():
    if len(sys.argv) < 2:
        print('用法: fix_namei.py <file.c> [file2.c ...]')
        return 2

    rc = 0
    for path in sys.argv[1:]:
        r = fix_one(path)
        if r != 0:
            rc = r
    return rc


def fix_one(path):
    try:
        s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    except OSError as e:
        print(f'ERROR: 读不到文件 {path}: {e}')
        return 1

    if 'INODE_STATE_SUS_PATH' not in s and 'INODE_STATE_OPEN_REDIRECT' not in s:
        print('无需处理：文件里没有 1.5.x 的 i_state 位判定')
        return 0

    if not has_extern(s):
        if ANCHOR not in s:
            print('ERROR: 找不到 #include <linux/susfs_def.h> 锚点，无法插入 extern')
            return 1
        s = s.replace(ANCHOR, ANCHOR + '#ifdef CONFIG_KSU_SUSFS\n' + EXTERN + '#endif\n', 1)
        print('插入 extern 声明: 1 处')

    n1 = len(RE_SUS_PATH.findall(s))
    s = RE_SUS_PATH.sub(r'susfs_is_inode_sus_path(\1)', s)
    n2 = len(RE_OPEN_REDIRECT.findall(s))
    s = RE_OPEN_REDIRECT.sub(r'SUSFS_IS_INODE_OPEN_REDIRECT(\1->f_inode)', s)
    print(f'替换 SUS_PATH 判定: {n1} 处')
    print(f'替换 OPEN_REDIRECT 判定: {n2} 处')

    bad = []
    for i, line in enumerate(s.split('\n'), 1):
        if 'INODE_STATE_SUS_PATH' in line or 'INODE_STATE_OPEN_REDIRECT' in line:
            bad.append(f'  {i}: {line.rstrip()}')
    if bad:
        print('ERROR: 仍有残留')
        print('\n'.join(bad[:12]))
        return 1

    io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('写入完成:', path)
    return 0


if __name__ == '__main__':
    sys.exit(main())