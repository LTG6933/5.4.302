#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_240_ksu_iface.py —— 给 Nova 补 SUSFS 2.4.0 期望但 Nova 没有的 3 个 KSU 侧接口。

背景
----
SUSFS 2.4.0 的调用点会 extern 引用 KernelSU 侧的函数/变量，但 Nova 新版重构后
没有这些名字，链接阶段直接报：

    ld.lld: error: undefined symbol: ksu_is_init_rc_hook_enabled
    >>>               vmlinux.o:(__jump_table+0xca58)
    ld.lld: error: undefined symbol: ksu_handle_vfs_fstat
    >>>               vmlinux.o:(vfs_statx_fd)
    ld.lld: error: undefined symbol: susfs_is_current_ksu_domain
    >>>               vmlinux.o:(vfs_create_mount)

上游（KernelSU-Next / SukiSU）里这三个是 KSU 提供的，2.4.0 的 SUSFS 只是 extern。
Nova 里对应的实现是：

    susfs_is_current_ksu_domain()      → selinux/selinux.c 的 is_ksu_domain()
    ksu_handle_vfs_fstat(fd, size)     → runtime/ksud_integration.c 的
                                         is_init_rc() + load_module_rc_once()
                                         （Nova 只做了 syscall 表层的 ksu_sys_fstat，
                                          缺 vfs_statx_fd 这一层）
    ksu_is_init_rc_hook_enabled        → Nova 没有同名开关

处置
----
1. selinux/selinux.c 末尾补 susfs_is_current_ksu_domain()，直接转发 is_ksu_domain()。
2. runtime/ksud_integration.c 末尾补 ksu_is_init_rc_hook_enabled 与
   ksu_handle_vfs_fstat()。必须放在同一个文件，因为 is_init_rc / load_module_rc_once
   / module_rc_len 都是该文件的 static，外部拿不到。
   同时补 #include <linux/jump_label.h>（DEFINE_STATIC_KEY_TRUE 需要）。

幂等：已存在 KSU_SUSFS_240_IFACE 标记则跳过。

用法: python3 fix_susfs_240_ksu_iface.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SUSFS_240_IFACE'

SELINUX_F = 'selinux/selinux.c'
KSI_F = 'runtime/ksud_integration.c'

SELINUX_IMPL = '''
/* %s: SUSFS 2.4.0 的 fs/namespace.c 在 vfs_create_mount() 里 extern 引用它，
 * 用来判断当前进程是否处在 ksu domain（决定要不要绕开原生的 mnt_group_id 分配）。
 *
 * 关键：vfs_create_mount() 在 mount_root() 阶段就会被调用，那是启动极早期，
 * SELinux 还没初始化。此时 cached_su_sid 还是 0，直接转发 is_ksu_domain()
 * 会让 is_sid_match() 走 slow path：
 *     if (__security_secid_to_secctx(tsec->sid, &ctx))
 * 在 SELinux 策略库尚未载入时进这个函数，澎湃 OS4 的策略结构下会崩在启动
 * 阶段（表现为第一屏动画后黑屏反复重启，连振动初始化都到不了）。
 *
 * cached_su_sid 非 0 才代表 SELinux 已初始化且 KSU 已经 cache 过 su 上下文，
 * 所以先用它做门禁。 */
bool susfs_is_current_ksu_domain(void)
{
\tif (!cached_su_sid)
\t\treturn false;
\treturn is_ksu_domain();
}
/* /%s */
''' % (MARK, MARK)

KSI_IMPL = '''
/* %s: SUSFS 2.4.0 的 fs/stat.c 在 vfs_statx_fd() 里用这两个。
 *
 * ksu_is_init_rc_hook_enabled 是一个 static key，SUSFS 这样包住调用：
 *     if (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))
 *         ksu_handle_vfs_fstat(fd, &stat->size);
 * Nova 原来只在 syscall 表那层做了 ksu_sys_fstat，vfs 这层是空的，
 * 所以 2.4.0 的调用点找不到符号。这里补上，初始为 true。
 *
 * ksu_handle_vfs_fstat 的语义和 ksu_sys_fstat 一致：init 进程 stat
 * /system/etc/init/hw/init.rc 时，把 ksu 注入的 rc 长度补进 st_size，
 * 让 init 能读到追加在末尾的模块 rc。
 */
DEFINE_STATIC_KEY_TRUE(ksu_is_init_rc_hook_enabled);

void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr)
{
\tstruct file *file;

\t/* ksu_cred 由 kernelsu_init 里 prepare_creds() 赋值，而 /init 起手就对
\t * init.rc 做 fstat，那时 ksu_cred 还是 NULL。继续往下走会进
\t * load_module_rc_once() 的 override_creds(ksu_cred)，等于把 NULL 交给
\t * get_new_cred()，实测在 odin 上就是第一屏动画后黑屏反复重启。
\t * cred 未就绪时直接返回：此时也没有可注入的 module rc。 */
\tif (!ksu_cred)
\t\treturn;

\tif (!kstat_size_ptr)
\t\treturn;

\tfile = fget(fd);
\tif (!file)
\t\treturn;

\tif (is_init_rc(file)) {
\t\tload_module_rc_once();
\t\t*kstat_size_ptr += ksu_rc_len + module_rc_len;
\t}

\tfput(file);
}
/* /%s */
''' % (MARK, MARK)

JL_INCLUDE = '#include <linux/jump_label.h>\n'
JL_ANCHOR = '#include <linux/types.h>\n'


def patch_selinux(path):
    s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    if MARK in s:
        return s, 'skip'
    if 'bool is_ksu_domain(void)' not in s:
        return s, 'nois'
    return s.rstrip('\n') + '\n' + SELINUX_IMPL, 'patched'


def patch_ksi(path):
    s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    if MARK in s:
        return s, 'skip'
    for need in ('static bool is_init_rc(struct file *fp)',
                 'static void load_module_rc_once(void)'):
        if need not in s:
            return s, 'nomember:' + need
    if JL_INCLUDE not in s:
        if JL_ANCHOR not in s:
            return s, 'noanchor'
        s = s.replace(JL_ANCHOR, JL_ANCHOR + JL_INCLUDE, 1)
    return s.rstrip('\n') + '\n' + KSI_IMPL, 'patched'


def resolve_nova_root(root):
    """参数既可以是内核根，也可以直接是 Nova 根（drivers/kernelsu）。

    走 GitHub Actions 里跟别的 5.4 脚本一样的调用约定（传内核根），
    但本地手工跑时常常直接指到 drivers/kernelsu，两种都接受。
    """
    cand = os.path.join(root, 'drivers', 'kernelsu')
    if os.path.isdir(cand):
        return cand
    return root


def main():
    if len(sys.argv) < 2:
        print('用法: fix_susfs_240_ksu_iface.py <kernel_root | drivers/kernelsu>')
        return 2

    root = resolve_nova_root(sys.argv[1])
    print('  Nova 根: %s' % root)
    rc = 0

    for rel, fn in ((SELINUX_F, patch_selinux), (KSI_F, patch_ksi)):
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            print('ERROR: 找不到 %s' % path)
            rc = 1
            continue
        new, st = fn(path)
        if st == 'skip':
            print('  %s: 已补过，跳过' % rel)
        elif st.startswith('no'):
            print('ERROR: %s 缺少前置条件（%s），像不是预期版本的 Nova，放弃' % (rel, st))
            rc = 1
        else:
            io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(new)
            print('  %s: 已补 SUSFS 2.4.0 需要的 KSU 侧接口' % rel)

    return rc


if __name__ == '__main__':
    sys.exit(main())