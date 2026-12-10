#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_240_namei.py —— 给 SUSFS 2.4.0 的 fs/susfs.c 补一个 1.5.x 兼容函数。

问题
----
树内 fs/namei.c 仍是 1.5.x 的 susfs 补丁，在 do_filp_open() 里这样用：

    #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
    extern struct filename* susfs_get_redirected_path(unsigned long ino);
    #endif
    ...
    fake_pathname = susfs_get_redirected_path(filp->f_inode->i_ino);
    if (!IS_ERR(fake_pathname)) { ... }

而 2.4.0 已经删掉了这个函数，改成在 fs/open.c 的 do_sys_openat2() 层调用
susfs_open_redirect_spoof_do_sys_openat(struct inode *)，失败返回 NULL。

所以 apply_susfs=true 时，link 阶段会报：
    undefined symbol: susfs_get_redirected_path   (vmlinux.o:(do_filp_open))

处置
----
在 2.4.0 的 fs/susfs.c 里补一个同名函数，保持 1.5.x 语义（拿不到返回
ERR_PTR(-ENOENT)，因为调用方用 IS_ERR() 判断）。这样不必整体替换
fs/namei.c —— 那会丢掉小米对 namei.c 的改动，风险远大于收益。

不能简单把调用点改成 susfs_open_redirect_spoof_do_sys_openat()：两者失败
返回值不同（ERR_PTR(-ENOENT) vs NULL），调用方是 IS_ERR() 判断，换成 NULL
会走进成功分支然后解引用空指针。

幂等：已存在 KSU_SUSFS_240_NAMEI_COMPAT 标记则跳过。

用法: python3 fix_susfs_240_namei.py fs/susfs.c
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import sys

MARK = 'KSU_SUSFS_240_NAMEI_COMPAT'
FN = 'susfs_get_redirected_path'
ANCHOR = 'struct filename *susfs_open_redirect_spoof_do_sys_openat(struct inode *inode) {'

IMPL = '''/* %s */
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
/*
 * 1.5.x 兼容层。
 *
 * 树内 fs/namei.c 在 do_filp_open() 里按 ino 取重定向路径，并用 IS_ERR() 判失败：
 *     fake_pathname = susfs_get_redirected_path(filp->f_inode->i_ino);
 *     if (!IS_ERR(fake_pathname)) { ... }
 *
 * 2.4.0 把这块逻辑挪到了 fs/open.c 的 do_sys_openat2()，函数改成收 inode、
 * 失败返回 NULL。这里按 1.5.x 语义补一个同名函数，让树内的 namei.c 不用改。
 *
 * 必须返回 ERR_PTR(-ENOENT) 而不是 NULL —— 调用方用 IS_ERR() 判断，
 * 返回 NULL 会被当成成功，随后解引用空指针。
 */
struct filename* %s(unsigned long ino) {
\tstruct st_susfs_open_redirect_hlist *entry = NULL;
\tstruct filename *new_filename = NULL;
\tint srcu_idx = srcu_read_lock(&susfs_srcu_open_redirect);

\thash_for_each_possible_rcu(OPEN_REDIRECT_HLIST, entry, node, ino) {
\t\tif (entry->target_ino == ino) {
\t\t\tnew_filename = getname_kernel(entry->info.redirected_pathname);
\t\t\tbreak;
\t\t}
\t}
\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);

\treturn new_filename ? new_filename : ERR_PTR(-ENOENT);
}
#endif /* CONFIG_KSU_SUSFS_OPEN_REDIRECT */
/* /%s */

''' % (MARK, FN, MARK)


def patch_text(s):
    """返回 (新文本, 状态)，状态为 'patched' / 'skip' / 'noanchor'。"""
    if MARK in s:
        return s, 'skip'
    if 'susfs_open_redirect_spoof_do_sys_openat' not in s:
        return s, 'not240'
    if 'susfs_srcu_open_redirect' not in s:
        return s, 'nosrcu'

    idx = s.find(ANCHOR)
    if idx < 0:
        # 定义可能换行或空格不同，退一步按行定位：含函数名且以 { 结尾的行
        pos = 0
        for line in s.split('\n'):
            if 'susfs_open_redirect_spoof_do_sys_openat' in line and line.rstrip().endswith('{'):
                idx = pos
                break
            pos += len(line) + 1
        if idx < 0:
            return s, 'noanchor'

    return s[:idx] + IMPL + s[idx:], 'patched'


def main():
    if len(sys.argv) < 2:
        print('用法: fix_susfs_240_namei.py <fs/susfs.c>')
        return 2

    rc = 0
    for path in sys.argv[1:]:
        try:
            s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
        except OSError as e:
            print('ERROR: 读不到 %s: %s' % (path, e))
            rc = 1
            continue

        new, st = patch_text(s)
        if st == 'skip':
            print('  %s: 兼容层已存在，跳过' % path)
        elif st == 'not240':
            print('ERROR: %s 里没有 susfs_open_redirect_spoof_do_sys_openat，'
                  '不像 2.4.0 的 fs/susfs.c，放弃修改' % path)
            rc = 1
        elif st == 'nosrcu':
            print('ERROR: %s 里没有 susfs_srcu_open_redirect，兼容层无法工作' % path)
            rc = 1
        elif st == 'noanchor':
            print('ERROR: %s 定位不到 susfs_open_redirect_spoof_do_sys_openat 的定义' % path)
            rc = 1
        else:
            io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(new)
            print('  %s: 已补 %s 兼容层（1.5.x 的 namei.c 用）' % (path, FN))

    return rc


if __name__ == '__main__':
    sys.exit(main())