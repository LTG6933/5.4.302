#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_task_mmu.py —— 把树内 task_mmu.c 的 1.5.x SUS_KSTAT 判定换成 2.4.0 接口。

树内（1.5.7）写法：
    extern void susfs_sus_ino_for_show_map_vma(unsigned long ino, dev_t *out_dev, unsigned long *out_ino);
    if (unlikely(inode->i_state & INODE_STATE_SUS_KSTAT)) {
        susfs_sus_ino_for_show_map_vma(inode->i_ino, &dev, &ino);
        goto bypass_orig_flow;
    }

2.4.0 写法：
    extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);
    extern void susfs_sus_kstat_spoof_show_map_vma(struct inode *inode, dev_t *out_dev, unsigned long *out_ino);
    {
        bool is_fuse = false;
        if (unlikely(susfs_is_inode_sus_kstat(inode, &is_fuse))) {
            susfs_sus_kstat_spoof_show_map_vma(inode, &dev, &ino);
            goto bypass_orig_flow;
        }
    }

用法: python3 fix_task_mmu.py fs/proc/task_mmu.c
退出码: 0 成功或无需处理, 1 应该替换却找不到目标, 2 参数错误
"""

import io
import re
import sys

OLD_EXTERN = re.compile(
    r'[ \t]*extern void susfs_sus_ino_for_show_map_vma\(unsigned long ino, dev_t \*out_dev, unsigned long \*out_ino\);\n'
)

OLD_BLOCK = re.compile(
    r'(?P<indent>[ \t]*)#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
    r'(?P<i2>[ \t]*)if \(unlikely\(inode->i_state & INODE_STATE_SUS_KSTAT\)\) \{\n'
    r'[ \t]*susfs_sus_ino_for_show_map_vma\(inode->i_ino, &dev, &ino\);\n'
    r'[ \t]*goto bypass_orig_flow;\n'
    r'[ \t]*\}\n'
    r'[ \t]*#endif\n'
)

NEW_EXTERN = (
    'extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n'
    'extern void susfs_sus_kstat_spoof_show_map_vma(struct inode *inode, dev_t *out_dev, '
    'unsigned long *out_ino);\n'
)


def build_new_block(indent, i2):
    return (
        f'{indent}#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        f'{i2}{{\n'
        f'{i2}\tbool is_fuse = false;\n'
        f'{i2}\tif (unlikely(susfs_is_inode_sus_kstat(inode, &is_fuse))) {{\n'
        f'{i2}\t\tsusfs_sus_kstat_spoof_show_map_vma(inode, &dev, &ino);\n'
        f'{i2}\t\tgoto bypass_orig_flow;\n'
        f'{i2}\t}}\n'
        f'{i2}}}\n'
        f'{i2}#endif\n'
    )


def main():
    if len(sys.argv) != 2:
        print('用法: fix_task_mmu.py <task_mmu.c>')
        return 2

    path = sys.argv[1]
    try:
        s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    except OSError as e:
        print(f'ERROR: 读不到文件 {path}: {e}')
        return 1

    if 'INODE_STATE_SUS_KSTAT' not in s and 'susfs_sus_ino_for_show_map_vma' not in s:
        print('无需处理：文件里没有 1.5.x 的 SUS_KSTAT 判定')
        return 0

    if OLD_EXTERN.search(s):
        s = OLD_EXTERN.sub(NEW_EXTERN.rstrip() + '\n', s, count=1)
        print('替换 extern 声明: 1 处')

    m = OLD_BLOCK.search(s)
    if not m:
        print('ERROR: 找到 1.5.x 痕迹但判定块格式不匹配')
        for i, line in enumerate(s.split('\n'), 1):
            if 'INODE_STATE_SUS_KSTAT' in line:
                print(f'  {i}: {line.rstrip()}')
        return 1

    s = s[:m.start()] + build_new_block(m.group('indent'), m.group('i2')) + s[m.end():]
    print('替换判定块: 1 处')

    if 'INODE_STATE_SUS_KSTAT' in s or 'susfs_sus_ino_for_show_map_vma' in s:
        print('ERROR: 仍有残留')
        for i, line in enumerate(s.split('\n'), 1):
            if 'INODE_STATE_SUS_KSTAT' in line or 'susfs_sus_ino_for_show_map_vma' in line:
                print(f'  {i}: {line.rstrip()}')
        return 1

    io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('写入完成:', path)
    return 0


if __name__ == '__main__':
    sys.exit(main())