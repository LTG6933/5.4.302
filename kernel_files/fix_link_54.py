#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KSU Nova 在 5.4.302（xiaomi_kernel_odin_bpf exp/sukisu-nova）上的链接期补丁。

编译已全部通过，问题出在链接：两个符号在这棵树里根本没有定义。

1. path_mount
   Nova 的 infra/su_mount_ns.c 用它把 root mount 标成 MS_PRIVATE | MS_REC。
   这棵树的 fs/namespace.c 只有 path_umount()，没有 path_mount()。
   替代：do_mount()（这棵树里非 static，fs/namespace.c:3394），
   MS_PRIVATE|MS_REC 在 do_mount 内部走的正是 do_change_type(&path, flags)，
   跟 path_mount 走的是同一条路。do_mount 的 dir_name 是 __user 指针，
   用 set_fs(KERNEL_DS) 让内核字符串 "/" 可用（5.4 仍支持 set_fs）。

2. seccomp_filter_release
   5.9 才引入。这棵树的 kernel/seccomp.c 里等价物是 put_seccomp_filter()
   （非 static，kernel/seccomp.c:595），它内部就是
   __put_seccomp_filter(tsk->seccomp.filter)。
   app_profile.c 里的 fake 用完就 kfree，不需要再清指针，语义足够。
"""

import io
import os
import re
import sys

V58 = 329728  # 5.8.0
MARK = 'KSU_54_LINK'

MOUNT_DECL_OLD = """extern int path_mount(const char *dev_name, struct path *path, const char *type_page, unsigned long flags,
                      void *data_page);"""

MOUNT_DECL_NEW = """#if LINUX_VERSION_CODE < %d /* %s */
/* 这棵树没有 path_mount（fs/namespace.c 里只有 path_umount），
 * 但 do_mount 是非 static 的，MS_PRIVATE|MS_REC 在它内部走的正是
 * do_change_type(&path, flags)，与 path_mount 行为一致。
 * do_mount 的 dir_name 是 __user 指针，配合 set_fs(KERNEL_DS) 传内核字符串。 */
extern long do_mount(const char *dev_name, const char __user *dir_name, const char *type_page, unsigned long flags,
                     void *data_page);
#else
extern int path_mount(const char *dev_name, struct path *path, const char *type_page, unsigned long flags,
                      void *data_page);
#endif""" % (V58, MARK)

MOUNT_CALL_OLD = """    int pm_ret = path_mount(NULL, &root_path, NULL, MS_PRIVATE | MS_REC, NULL);"""

MOUNT_CALL_NEW = """#if LINUX_VERSION_CODE < %d /* %s */
    int pm_ret;
    mm_segment_t old_fs;

    (void)root_path;
    old_fs = get_fs();
    set_fs(KERNEL_DS);
    pm_ret = do_mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL);
    set_fs(old_fs);
#else
    int pm_ret = path_mount(NULL, &root_path, NULL, MS_PRIVATE | MS_REC, NULL);
#endif""" % (V58, MARK)

SECCOMP_DECL_OLD = """void seccomp_filter_release(struct task_struct *tsk);"""

SECCOMP_DECL_NEW = """#if LINUX_VERSION_CODE < %d /* %s */
/* 5.4 没有 seccomp_filter_release()。这棵树 seccomp.c 里的
 * put_seccomp_filter() 实现了同样的核心（内部 __put_seccomp_filter），
 * 而且是非 static 的全局函数。fake 用完立刻 kfree，不需要再清指针。 */
void put_seccomp_filter(struct task_struct *tsk);
#else
void seccomp_filter_release(struct task_struct *tsk);
#endif""" % (V58, MARK)

SECCOMP_CALL_OLD = """    seccomp_filter_release(fake);
    kfree(fake);"""

SECCOMP_CALL_NEW = """#if LINUX_VERSION_CODE < %d /* %s */
    put_seccomp_filter(fake);
#else
    seccomp_filter_release(fake);
#endif
    kfree(fake);""" % (V58, MARK)


def patch_file(path, pairs, label, extra_include=None):
    if not os.path.exists(path):
        print('  skip: %s (not found)' % path)
        return False
    s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    if MARK in s:
        print('  %s: already patched, skip' % label)
        return False
    ok = True
    for old, new in pairs:
        n = s.count(old)
        if n != 1:
            print('  %s: pattern count=%d, abort this file' % (label, n))
            ok = False
            break
        s = s.replace(old, new)
    if not ok:
        return False
    if extra_include and extra_include not in s:
        anchor = '#include <linux/version.h>\n'
        if anchor in s:
            s = s.replace(anchor, anchor + extra_include + '\n', 1)
        else:
            m = re.search(r'^#include <linux/', s, re.M)
            if m:
                s = s[:m.start()] + extra_include + '\n' + s[m.start():]
            else:
                s = extra_include + '\n' + s
    io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('  %s: patched' % label)
    return True


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    ksu = os.path.join(root, 'drivers', 'kernelsu')
    if not os.path.isdir(ksu):
        print('no drivers/kernelsu under %s' % root)
        return 1
    print('5.4 link-time patch:')
    patch_file(os.path.join(ksu, 'infra', 'su_mount_ns.c'),
               [(MOUNT_DECL_OLD, MOUNT_DECL_NEW), (MOUNT_CALL_OLD, MOUNT_CALL_NEW)],
               'su_mount_ns.c', extra_include='#include <linux/uaccess.h>')
    patch_file(os.path.join(ksu, 'policy', 'app_profile.c'),
               [(SECCOMP_DECL_OLD, SECCOMP_DECL_NEW), (SECCOMP_CALL_OLD, SECCOMP_CALL_NEW)],
               'app_profile.c')
    return 0


if __name__ == '__main__':
    sys.exit(main())
