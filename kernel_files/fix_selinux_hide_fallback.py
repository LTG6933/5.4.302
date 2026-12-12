#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_hide_fallback.py —— selinux_hide 算不出结果时退回原始实现。

真机现象
--------
开着 selinux_hide 重启，管理器报 Unable to create a shell，root 拿不到。
关掉再重启，一切恢复。

logcat 里的直接证据
------------------
    KsuCli: og4: Unable to create a shell!
    Caused by: java.io.IOException: Cannot run program
      "/data/app/.../lib/arm64/libqcetmsgjuw.so": error=13, Permission denied
    avc: denied { transition } path="/system/bin/sh" scontext=u:r:untrusted_app:s0
    avc: denied { execute } name="sh" tcontext=u:object_r:vendor_shell_exec:s0

su 二进制改名成 libqcetmsgjuw.so 藏在 app 的 lib 目录，它提权失败后，管理器
回退成直接 exec sh，又撞在正常的 untrusted_app 策略上。所以病根在 su 二进制
那一跳，不在 sh。

dmesg 时间线也印证延后机制是在正常工作的
    10.673378  selinux_hide: set to 1
    10.673395  selinux_hide: deferred until boot_completed
    30.593751  selinux_hide: init selinux hide
    30.934986  selinux_hide: enabled at boot_completed
延后到 boot_completed 也救不了，因为管理器自己也在 boot_completed 之后启动。

根因
----
selinux_hide 把三处换成自己的实现，内部都用 backup_sepolicy（KSU 改策略之前的
快照）去解析，失败时直接把错误抛回用户态：

  my_write_context   /sys/fs/selinux/context   算不出 -> return 负数
  my_write_access    /sys/fs/selinux/access    算不出 -> return 负数
  my_setprocattr     attr/current              算不出 -> return 负数

最致命的是 my_setprocattr 里这一段：

    error = security_context_to_sid_live(value, size, &sid);
    if (error == -EAGAIN) {
        error2 = security_context_to_sid_with_policy(backup_sepolicy, ...);
        if (error2 || error)
            return error2 ?: error;        <- 抛给用户态
    } else if (error) {
        return error;                      <- 抛给用户态
    }

su 要切到 u:r:ksu:s0，这个域是 KSU 后加进策略的。实时解析一旦回 -EAGAIN，这里
改用 backup_sepolicy 解析，而 backup 里根本没有 ksu 域，必然失败，失败还被原样
抛回。app 写 attr/current 就断在这里。

处置
----
不改隐藏行为，只补失败回退：算不出来就走原始实现，让用户态拿到真实结果。
隐藏照样能做，代价是极端情况下暴露真实策略，这比让 root 直接废掉要好。

    my_write_context   length < 0            -> orig_context_write
    my_write_access    length < 0            -> orig_access_write
    my_setprocattr     PROCESS__SETCURRENT   -> goto call_orig
    my_setprocattr     live 解析失败          -> goto call_orig
    my_setprocattr     backup 双解析失败      -> goto call_orig
    my_inode_setxattr  context 解析失败       -> goto call_orig

abort_change 那几条（bounded_transition / DYNTRANSITION / ptrace）保留不动，
那是真正的权限拒绝，原始实现同样会拒。

幂等：命中 KSU_SELINUX_HIDE_FALLBACK_V2 则跳过。

用法:
  python3 fix_selinux_hide_fallback.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SELINUX_HIDE_FALLBACK_V2'
TARGET = 'drivers/kernelsu/feature/selinux_hide.c'

OLD_CTX = '''out:
    kfree(canon);
    return length;
}'''

NEW_CTX = '''out:
    kfree(canon);
    /* KSU_SELINUX_HIDE_FALLBACK_V2
     * 算不出来就退回原始实现，不把错误抛给用户态。失败时 libselinux 拿不到
     * 判定结果，su 的整条链会断掉。
     */
    if (length < 0)
        return orig_context_write(file, buf, size);
    return length;
}'''

OLD_ACCESS = '''out:
    kfree(tcon);
    kfree(scon);
    return length;
}'''

NEW_ACCESS = '''out:
    kfree(tcon);
    kfree(scon);
    /* KSU_SELINUX_HIDE_FALLBACK_V2：算不出结果就退回原始实现 */
    if (length < 0)
        return orig_access_write(file, buf, size);
    return length;
}'''

OLD_PROC = '''    error = ksu_avc_has_perm_compat(mysid, mysid, SECCLASS_PROCESS, PROCESS__SETCURRENT, NULL);
    if (error)
        return error;

    /* Obtain a SID for the context, if one was specified. */
    if (size && str[0] && str[0] != '\\n') {
        if (str[size - 1] == '\\n') {
            str[size - 1] = 0;
            size--;
        }
        error = security_context_to_sid_live(value, size, &sid);
        if (error == -EAGAIN) {
            // stale type mark, use the dual parse
            error2 = security_context_to_sid_with_policy(backup_sepolicy, value, size, &tmp_sid, SECSID_NULL,
                                                         GFP_KERNEL, &sid, &error);
            if (error2 || error)
                return error2 ?: error;
        } else if (error) {
            return error;
        }
    }'''

NEW_PROC = '''    error = ksu_avc_has_perm_compat(mysid, mysid, SECCLASS_PROCESS, PROCESS__SETCURRENT, NULL);
    /* KSU_SELINUX_HIDE_FALLBACK_V2：检查失败就退回原始实现，不阻断用户态 */
    if (error)
        goto call_orig;

    /* Obtain a SID for the context, if one was specified. */
    if (size && str[0] && str[0] != '\\n') {
        if (str[size - 1] == '\\n') {
            str[size - 1] = 0;
            size--;
        }
        error = security_context_to_sid_live(value, size, &sid);
        if (error == -EAGAIN) {
            // stale type mark, use the dual parse
            error2 = security_context_to_sid_with_policy(backup_sepolicy, value, size, &tmp_sid, SECSID_NULL,
                                                         GFP_KERNEL, &sid, &error);
            /* KSU_SELINUX_HIDE_FALLBACK_V2
             * 这里是 root 断掉的确切位置。su 要切到 u:r:ksu:s0，这个域是 KSU
             * 后加进策略的。实时解析回 -EAGAIN 时改用 backup_sepolicy 解析，
             * 而 backup 是 KSU 改策略之前的快照，没有 ksu 域，必然失败，失败
             * 还被原样抛回用户态，app 写 attr/current 就断在这里。
             */
            if (error2 || error)
                goto call_orig;
        } else if (error) {
            /* KSU_SELINUX_HIDE_FALLBACK_V2：解析失败退回原始实现 */
            goto call_orig;
        }
    }'''


OLD_SETX = '''    if (rc)
        return rc;

    rc = ksu_avc_has_perm_compat(sid, newsid, isec->sclass, FILE__RELABELTO, &ad);'''

NEW_SETX = '''    /* KSU_SELINUX_HIDE_FALLBACK_V2
     * context 解析失败时退回原始实现，由它按实时策略重新解析。
     * installd 打标签走的正是这条隐藏路径（uid 0 且有 CAP_MAC_ADMIN），
     * backup_sepolicy 是 KSU 改策略之前的快照，缺新加的 context 就解析失败。
     * 失败被抛回意味着标签没设上，文件落到默认上下文，之后 exec 就是
     * error=13。su 二进制改名藏进 app 的 lib 目录，就是这么被打坏的。
     */
    if (rc)
        goto call_orig;

    rc = ksu_avc_has_perm_compat(sid, newsid, isec->sclass, FILE__RELABELTO, &ad);'''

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
    p = os.path.join(root, TARGET)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % TARGET)
        return 0

    for old, new, name in ((OLD_CTX, NEW_CTX, 'my_write_context'),
                           (OLD_ACCESS, NEW_ACCESS, 'my_write_access'),
                           (OLD_PROC, NEW_PROC, 'my_setprocattr'),
                           (OLD_SETX, NEW_SETX, 'my_inode_setxattr')):
        n = s.count(old)
        if n != 1:
            print('ERROR: %s 的锚点出现 %d 次（期望 1）' % (name, n))
            return 1
        s = s.replace(old, new, 1)

    write(p, s)
    print('%s: 六处失败回退已补（context / access / setprocattr x3 / setxattr）' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())
