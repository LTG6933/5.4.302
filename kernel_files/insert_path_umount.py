#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""insert_path_umount.py —— 给 5.4 内核补回 path_umount()（5.10 特性）。

KernelSU-Next / SukiSU-Nova v3 用 path_umount() 做挂载隐藏，5.4 内核没有这个函数。
在 fs/namespace.c 里插入 can_umount + path_umount，在 fs/internal.h 里插入声明。

幂等：已存在则跳过，不重复插入。

用法: python3 insert_path_umount.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import os
import re
import sys

IMPL = '''static int can_umount(const struct path *path, int flags)
{
	struct mount *mnt = real_mount(path->mnt);

	if (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))
		return -EINVAL;
	if (!may_mount())
		return -EPERM;
	if (path->dentry != path->mnt->mnt_root)
		return -EINVAL;
	if (!check_mnt(mnt))
		return -EINVAL;
	if (mnt->mnt.mnt_flags & MNT_LOCKED)
		return -EINVAL;
	if (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}

int path_umount(struct path *path, int flags)
{
	struct mount *mnt = real_mount(path->mnt);
	int ret = can_umount(path, flags);

	if (!ret)
		ret = do_umount(mnt, flags);
	dput(path->dentry);
	mntput_no_expire(mnt);
	return ret;
}

'''

DECL = 'int path_umount(struct path *path, int flags);\n'

ANCHORS_NS = [
    'static bool is_mnt_ns_file(struct dentry *dentry)',
    'static bool is_mnt_ns_file(',
    'SYSCALL_DEFINE1(oldumount',
]
ANCHORS_H = [
    'extern void __init mnt_init(void);',
    'extern int finish_automount(struct vfsmount *, struct path *);',
]


def insert_before(text, anchors, block):
    for a in anchors:
        i = text.find(a)
        if i >= 0:
            return text[:i] + block + text[i:], a
    return None, None


def main():
    if len(sys.argv) < 2:
        print('用法: python3 insert_path_umount.py <kernel_root>')
        return 2
    root = sys.argv[1]
    ns = os.path.join(root, 'fs', 'namespace.c')
    ih = os.path.join(root, 'fs', 'internal.h')

    if not os.path.exists(ns):
        print('ERROR: 找不到 %s' % ns)
        return 1

    src = open(ns, encoding='utf-8', errors='replace').read()
    if re.search(r'\bint path_umount\s*\(', src):
        print('  path_umount 已存在于 namespace.c，跳过')
    else:
        new, anchor = insert_before(src, ANCHORS_NS, IMPL)
        if new is None:
            print('ERROR: namespace.c 里找不到插入锚点')
            return 1
        open(ns, 'w', encoding='utf-8').write(new)
        print('  已在 namespace.c 插入 path_umount（锚点: %s）' % anchor[:50])

    if os.path.exists(ih):
        hsrc = open(ih, encoding='utf-8', errors='replace').read()
        if 'path_umount' in hsrc:
            print('  fs/internal.h 已有声明，跳过')
        else:
            hnew, hanchor = insert_before(hsrc, ANCHORS_H, DECL + '\n')
            if hnew is None:
                hnew = hsrc + '\n' + DECL
                print('  fs/internal.h 按末尾追加声明')
            else:
                print('  已在 fs/internal.h 插入声明（锚点: %s）' % hanchor[:50])
            open(ih, 'w', encoding='utf-8').write(hnew)
    else:
        print('  WARN: 找不到 fs/internal.h，只改了 namespace.c')

    src = open(ns, encoding='utf-8', errors='replace').read()
    n = len(re.findall(r'\bpath_umount\s*\(', src))
    print('  namespace.c 中 path_umount 出现 %d 次' % n)
    return 0


if __name__ == '__main__':
    sys.exit(main())