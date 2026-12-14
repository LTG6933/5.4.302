#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_hide_defer.py —— 把 selinux_hide 的早期自动启用延到 boot_completed。

现象
----
在管理器里打开「隐藏 SELinux 修改」，重启后彻底失去 root：

    MT 管理器终端：exec("bash"): Permission denied
    管理器主界面：Unable to create a shell!

而不是重启、在系统跑起来之后手动打开同一个开关，一切正常。

机制
----
selinux_hide 的 my_inode_setxattr 对 app（uid >= 10000）不走原函数，
而是用 backup_sepolicy 重新解析一遍再打标签：

    if (likely(current_uid().val < 10000) || strcmp(name, XATTR_NAME_SELINUX))
        goto call_orig;
    ...
    rc = security_context_to_sid_with_policy(backup_sepolicy, value, size, &backup_sid, ...);

系统启动过程中 init / vold / 各服务会大量 setxattr 给文件打标签。
如果此刻 selinux_hide 已经挂上，这些标签全部经 backup_sepolicy 重写，
结果 /data/adb/ksud、MT 的 term/bin/bash 等被贴上错误上下文：

    exec("bash"): Permission denied     ← EACCES，SELinux 在 execve 拒绝
    管理器建不出 shell                  ← ksud 标签同样错了

而系统启动完成之后再打开，启动期标签早已落盘，它只影响之后新增的文件，
所以不坏。

自动应用走的是 feature 的 set_handler，而 ksu_feature_apply_forced()
在 on_post_fs_data 阶段就执行，正好落在启动期，于是重启必废。

处置
----
在 selinux_hide_feature_set() 里判断时机：
若 ksu_boot_completed 还是 false，就不要立即 enable，只记录 pending，
并保持 ksu_selinux_hide_enabled = true（界面显示仍然是已开启）。

等 on_boot_completed() 时再真正 enable——这时机的行为与用户手动打开完全等价。

关键顺序：调用必须排在 ksu_selinux_hide_drop_backup_if_unused() 之前。
那函数在未 enable 时会丢弃 backup_sepolicy，一旦先丢，
延后启用就会报 no backup sepolicy available，功能直接空转。

幂等：命中 KSU_SELINUX_HIDE_DEFER 标记则跳过。

用法: python3 fix_selinux_hide_defer.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SELINUX_HIDE_DEFER'
C_FILE = 'drivers/kernelsu/feature/selinux_hide.c'
H_FILE = 'drivers/kernelsu/feature/selinux_hide.h'
BOOT_EVENT = 'drivers/kernelsu/runtime/boot_event.c'

INC = '#include "runtime/ksud_boot.h" /* %s */\n' % MARK
# 锚点不能只认 '#include "util.h"'。
# Nova 上游改过 include 结构：早期版本有 util.h，
# 现在的 selinux_hide.c 第一个 include 是 "selinux_hide.h"，
# 后面跟 infra/symbol_resolver.h、selinux/sepolicy.h 等，util.h 没了。
# 所以按优先级给几个候选，取第一个恰好出现一次的。
INC_ANCHOR_CANDIDATES = [
    '#include "selinux_hide.h"\n',
    '#include "util.h"\n',
    '#include "runtime/ksud_boot.h"\n',
]

PENDING = '''
/* %s */
static bool ksu_selinux_hide_pending_enable;
''' % MARK

SET_ANCHOR = '''static int selinux_hide_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret = 0;
    pr_info("selinux_hide: set to %d\\n", enable);
'''

SET_ADD = '''    /*
     * %s
     * 开机早期自动应用时若立即启用，my_inode_setxattr 会用 backup_sepolicy
     * 重写启动期所有 setxattr，把 /data/adb/ksud 和 term/bin/bash 的上下文
     * 贴错，表现为 exec("bash"): Permission denied、管理器建不出 shell。
     * 这里只记 pending，等 boot_completed 再真正启用——那个时机与用户手动
     * 打开等价，只影响之后新增的文件。
     */
    if (enable && !ksu_boot_completed) {
        ksu_selinux_hide_pending_enable = true;
        ksu_selinux_hide_enabled = enable;
        pr_info("selinux_hide: deferred until boot_completed\\n");
        return 0;
    }
''' % MARK

BOOT_FN = '''
void ksu_selinux_hide_handle_boot_completed(void)
{
    int ret;

    if (!ksu_selinux_hide_pending_enable)
        return;

    ksu_selinux_hide_pending_enable = false;

    if (!ksu_selinux_hide_enabled || ksu_selinux_hide_running)
        return;

    mutex_lock(&selinux_hide_mutex);
    ret = ksu_selinux_hide_enable();
    if (!ret) {
        ksu_selinux_hide_running = true;
        pr_info("selinux_hide: enabled at boot_completed\\n");
    } else {
        pr_err("selinux_hide: enable at boot_completed failed: %d\\n", ret);
    }
    mutex_unlock(&selinux_hide_mutex);
}
'''

H_DECL_ANCHOR = 'void ksu_selinux_hide_handle_post_fs_data();\n'
H_DECL = 'void ksu_selinux_hide_handle_boot_completed(); /* %s */\n' % MARK

BE_ANCHOR = '    ksu_selinux_hide_drop_backup_if_unused();\n'
BE_ADD = '''    /* %s: 必须排在 drop_backup_if_unused 之前，
     * 否则 backup_sepolicy 被提前丢弃，延后启用会失败。 */
    ksu_selinux_hide_handle_boot_completed();
''' % MARK


def read(p):
    with io.open(p, encoding='utf-8') as f:
        return f.read()


def write(p, s):
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2

    root = sys.argv[1]
    for rel in (C_FILE, H_FILE, BOOT_EVENT):
        if not os.path.isfile(os.path.join(root, rel)):
            print('ERROR: 缺文件 %s' % rel)
            return 1

    # ---- selinux_hide.c ----
    p = os.path.join(root, C_FILE)
    s = read(p)
    if MARK in s and 'ksu_selinux_hide_handle_boot_completed' in s:
        print('%s: 已打过，跳过' % C_FILE)
    else:
        if 'runtime/ksud_boot.h' not in s:
            anchor = None
            for cand in INC_ANCHOR_CANDIDATES:
                if s.count(cand) == 1:
                    anchor = cand
                    break
            if anchor is None:
                print('ERROR: include 锚点一个都没命中（期望某个候选出现 1 次）')
                for cand in INC_ANCHOR_CANDIDATES:
                    print('  候选 %-42r 出现 %d 次' % (cand, s.count(cand)))
                return 1
            s = s.replace(anchor, anchor + INC, 1)
            print('  include 插在 %r 之后' % anchor.strip())

        if PENDING.strip() not in s:
            n = s.count('static DEFINE_MUTEX(selinux_hide_mutex);\n')
            if n != 1:
                print('ERROR: mutex 锚点出现 %d 次（期望 1）' % n)
                return 1
            s = s.replace('static DEFINE_MUTEX(selinux_hide_mutex);\n',
                          'static DEFINE_MUTEX(selinux_hide_mutex);\n' + PENDING, 1)

        if 'deferred until boot_completed' not in s:
            n = s.count(SET_ANCHOR)
            if n != 1:
                print('ERROR: feature_set 锚点出现 %d 次（期望 1）' % n)
                return 1
            s = s.replace(SET_ANCHOR, SET_ANCHOR + SET_ADD, 1)

        if 'ksu_selinux_hide_handle_boot_completed' not in s:
            n = s.count('static const struct ksu_feature_handler selinux_hide_handler = {')
            if n != 1:
                print('ERROR: handler 锚点出现 %d 次（期望 1）' % n)
                return 1
            s = s.replace('static const struct ksu_feature_handler selinux_hide_handler = {',
                          BOOT_FN + '\nstatic const struct ksu_feature_handler selinux_hide_handler = {', 1)

        write(p, s)
        print('%s: 已加延后启用逻辑' % C_FILE)

    # ---- selinux_hide.h ----
    p = os.path.join(root, H_FILE)
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % H_FILE)
    else:
        n = s.count(H_DECL_ANCHOR)
        if n != 1:
            print('ERROR: 头文件锚点出现 %d 次（期望 1）' % n)
            return 1
        s = s.replace(H_DECL_ANCHOR, H_DECL_ANCHOR + H_DECL, 1)
        write(p, s)
        print('%s: 已加声明' % H_FILE)

    # ---- boot_event.c ----
    p = os.path.join(root, BOOT_EVENT)
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % BOOT_EVENT)
    else:
        n = s.count(BE_ANCHOR)
        if n != 1:
            print('ERROR: on_boot_completed 锚点出现 %d 次（期望 1）' % n)
            return 1
        s = s.replace(BE_ANCHOR, BE_ADD + BE_ANCHOR, 1)
        write(p, s)
        print('%s: 已在 on_boot_completed 里插入调用' % BOOT_EVENT)

    return 0


if __name__ == '__main__':
    sys.exit(main())