#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_hide_access_scope.py —— access 这处的伪造只对 KSU 自己的域生效。

真机现象
--------
开启隐藏 SELinux，uid 是 0（root 还在），但什么程序都起不来：

    getprop  : Cannot run program "getprop": error=13, Permission denied
    logcat   : Cannot run program "logcat": error=13, Permission denied
    MT 终端  : exec("bash"): Permission denied
    管理器   : og4: Unable to create a shell!

bugreport 里的证据
------------------
    avc_spoof: su SID: 2403
    avc_spoof: ksu SID: 86
    avc_spoof: slow_avc_audit spoofing enabled

所以整份 logcat 里搜不到 scontext=u:r:ksu —— 域是切过去了，只是 avc 被 avc_spoof 盖掉了。
根子不在域切换，在权限判定被喂了错的答案。

    avc: granted { execute } for comm="bin.mt.plus" name="bash"
      scontext=u:r:untrusted_app_27:s0:c49
      tcontext=u:object_r:app_data_file:s0:c49

MT 自己那个 bash 在私有目录里，带 category c49。
以 app 身份跑，内核给的是 granted。提权之后是 su 域，而 su 域没有 c49 这个 category，
内核会拒。但 MT 事先用 /sys/fs/selinux/access 问过「su 能不能 exec 这个文件」，
拿到的答复是「能」，于是它就去 exec，然后 error 13。

为什么答复是「能」
------------------
my_write_access 是这样算的：

    security_compute_av_user_with_policy(backup_sepolicy, ssid, tsid, tclass, &avd);
    ...
    scnprintf(buf, ..., "%x %x %x %x %u %x", avd.allowed, 0xffffffff, ...);

avd.allowed 用的是 backup_sepolicy —— KSU 改策略之前的快照。
那个快照里没有 KSU 后加的规则，算出来的 allowed 与运行时策略不一致。
而且 0xffffffff 那个位置是 auditallow 字段（把审计盖掉），不是 allowed，
所以这里不是「无条件全允许」，而是「按旧策略算出的答案」。

旧策略答「允许」，运行时策略答「拒绝」，app 信了前者，就踩空了。

处置
----
这处伪造的本意是让检测方看不到 KSU 自己的域，那就只对 KSU 自己的域生效：

    scon 属于 su / ksu / priv_app  -> 照旧用 backup 策略伪造
    其它（普通 app 查自己）        -> 交回原始实现，拿运行时策略的真实答案

这样检测方查 su/ksu 时看到的还是旧策略，而 MT、系统工具这些查询自己权限的
场景拿回真实结果，不会再往坑里跳。

幂等：命中 KSU_SELINUX_HIDE_ACCESS_SCOPE 则跳过。

用法:
  python3 fix_selinux_hide_access_scope.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SELINUX_HIDE_ACCESS_SCOPE'
TARGET = 'drivers/kernelsu/feature/selinux_hide.c'

OLD = '''    sconlen = strlen(scon);
    tconlen = strlen(tcon);

    length =
        security_context_to_sid_with_policy(backup_sepolicy, scon, sconlen, &ssid, SECSID_NULL, GFP_KERNEL, NULL, NULL);'''

NEW = '''    sconlen = strlen(scon);
    tconlen = strlen(tcon);

    /* KSU_SELINUX_HIDE_ACCESS_SCOPE
     * 这处的伪造只对 KSU 自己的域生效。
     *
     * 旧写法对任何来源都按 backup_sepolicy 算 allowed。那份快照是 KSU 改策略
     * 之前的状态，答出来的结果和运行时策略不一致。普通 app 拿这个答案去判断
     * 「我能不能 exec 某个文件」，就会踩空：以为能，实际被拒，报 error=13。
     *
     * 典型现场：MT 的 bash 在私有目录里、带 category，以 app 身份跑是 granted，
     * 提权到 su 域之后内核会拒（su 域没有那个 category）。但 MT 事先问 access
     * 拿到的答复是「能」，于是直接 exec，然后 Permission denied，终端进不去。
     *
     * 所以这里先看来源：只有 su / ksu / priv_app 的查询才走伪造，
     * 其余一律交回原始实现，让调用方拿到运行时策略的真实答案。
     */
    if (strncmp(scon, "u:r:su:", 7) && strncmp(scon, "u:r:ksu:", 8) && strncmp(scon, "u:r:priv_app:", 13)) {
        length = -EINVAL;
        goto out;
    }

    length =
        security_context_to_sid_with_policy(backup_sepolicy, scon, sconlen, &ssid, SECSID_NULL, GFP_KERNEL, NULL, NULL);'''


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2
    p = os.path.join(sys.argv[1], TARGET)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    with io.open(p, encoding='utf-8') as f:
        s = f.read()
    if MARK in s:
        print('%s: 已打过，跳过' % TARGET)
        return 0
    n = s.count(OLD)
    if n != 1:
        print('ERROR: my_write_access 的锚点出现 %d 次（期望 1）' % n)
        return 1
    s = s.replace(OLD, NEW, 1)
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)
    print('%s: access 伪造范围已收窄到 KSU 自己的域' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())
