#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
给 fs/susfs.c 的 susfs_is_inode_sus_path() 补两层防御。

2.4.0 原版开头：

    __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode)
    {
	uid_t uid = current_uid().val % 100000;
	struct fuse_inode *fi = NULL;

	if (uid < 10000) {
		return false;
	}

	if (!inode->i_mapping) {          <- inode 直接解引用，没有 NULL 检查
	    ...
	}

	if (inode->i_sb->s_magic == FUSE_SUPER_MAGIC) {   <- i_sb 也没检查

5.4 的 fs/namei.c、fs/readdir.c 里，这个函数处在 vfs_getattr / filldir
这类路径上，inode 和 i_sb 都不是恒定的：

  - vfs_getattr 里 inode 来自 d_backing_inode(dentry)，dentry 为 negative 时是 NULL
  - 部分伪 inode 在特定阶段 i_sb 尚未赋值

只要一次踩空就是内核 oops。这台机器 panic_on_oops 若是 1，
oops 会升级成 panic，而 panic 全程关中断、UFS 完成中断永远不来，
什么日志都留不下，表现为黑屏反复重启。

这里在函数入口把两件事挡住，行为保持原语义（返回 false，即"不隐藏"），
只是不再崩。

用法：
  python3 fix_susfs_inode_guard.py fs/susfs.c
退出码：0 成功或无需处理，1 失败，2 参数错误
"""

import io
import sys

FUNC_SIG = 'bool susfs_is_inode_sus_path(struct inode *inode)\n{\n'

# 原版紧跟函数开括号的正文（实测顺序：先 uid，再 fi，然后空行）
# 注意 gnu89：声明必须全部在语句之前，所以防御 if 要放在两条声明之后。
ORIG_BLOCK = (
    '\tuid_t uid = current_uid().val % 100000;\n'
    '\tstruct fuse_inode *fi = NULL;\n'
    '\n'
)

GUARD = (
    '\tuid_t uid = current_uid().val % 100000;\n'
    '\tstruct fuse_inode *fi = NULL;\n'
    '\n'
    '\t/* 防御：vfs_getattr / filldir 这些路径上 inode 可能为 NULL，\n'
    '\t * 部分伪 inode 的 i_sb 也可能尚未赋值。原版直接解引用，\n'
    '\t * 一次踩空就是 oops。 */\n'
    '\tif (unlikely(!inode || !inode->i_sb))\n'
    '\t\treturn false;\n'
    '\n'
)

GUARD_MARK = 'vfs_getattr / filldir'
KSTAT_MARK = 'show_map_vma 路径'

FUNC_SIG_KSTAT = 'bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse) {\n'

KSTAT_OLD = '\tif (!inode)\n\t\treturn false;\n'
KSTAT_NEW = (
    '\t/* 防御：show_map_vma 路径上 inode 的 i_sb 可能尚未赋值，\n'
    '\t * 原版直接解引用 s_magic。 */\n'
    '\tif (unlikely(!inode || !inode->i_sb))\n'
    '\t\treturn false;\n'
)



def patch_sus_path(s):
    if GUARD_MARK in s:
        return s, 'skip'

    idx = s.find(FUNC_SIG)
    if idx < 0:
        return s, 'nosig'
    if s.find(FUNC_SIG, idx + 1) >= 0:
        return s, 'dup'

    body_start = idx + len(FUNC_SIG)
    if not s.startswith(ORIG_BLOCK, body_start):
        return s, 'noanchor'

    return s[:body_start] + GUARD + s[body_start + len(ORIG_BLOCK):], 'patched'


def patch_kstat(s):
    if KSTAT_MARK in s:
        return s, 'skip'

    idx = s.find(FUNC_SIG_KSTAT)
    if idx < 0:
        return s, 'nosig'
    if s.find(FUNC_SIG_KSTAT, idx + 1) >= 0:
        return s, 'dup'

    # 只在这个函数体内找那三行，避免误伤别处同名的写法
    j = s.find(KSTAT_OLD, idx)
    if j < 0 or j > idx + 400:
        return s, 'noanchor'

    return s[:j] + KSTAT_NEW + s[j + len(KSTAT_OLD):], 'patched'


def main():
    if len(sys.argv) != 2:
        print('用法: %s <path/to/fs/susfs.c>' % sys.argv[0])
        return 2

    path = sys.argv[1]
    try:
        with io.open(path, encoding='utf-8') as f:
            s = f.read()
    except FileNotFoundError:
        print('ERROR: 找不到文件 %s' % path)
        return 1
    except OSError as e:
        print('ERROR: 读取 %s 失败: %s' % (path, e))
        return 1

    s, st_path = patch_sus_path(s)
    if st_path in ('nosig', 'dup', 'noanchor'):
        print('ERROR: susfs_is_inode_sus_path 处理失败: %s' % st_path)
        return 1

    s, st_kstat = patch_kstat(s)
    if st_kstat in ('nosig', 'dup', 'noanchor'):
        print('ERROR: susfs_is_inode_sus_kstat 处理失败: %s' % st_kstat)
        return 1

    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(s)

    print('susfs_is_inode_sus_path : %s' % st_path)
    print('susfs_is_inode_sus_kstat: %s' % st_kstat)
    return 0


if __name__ == '__main__':
    sys.exit(main())
