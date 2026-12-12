#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_hide_context_passthrough.py —— context 这处整条放行。

真机现象（#126 上依然存在）
--------------------------
dmesg 第一行就是 5.4.302-11509ce9 ... Sat Dec 12 06:25:52 UTC 2026，
也就是 #126 本体（basic.txt 里那个 5.4.233 是 susfs_set_uname 伪造的）。
现象没变：

    logcat   Cannot run program "logcat": error=13, Permission denied
    KsuCli   og4: Unable to create a shell!
    Caused by: Cannot run program
      "/data/app/.../lib/arm64/libqcetmsgjuw.so": error=13, Permission denied

而且 u:r:ksu:s0 是活的（process.txt 里 ksud、zygiskd 都在这个域），
说明域切换没问题，卡的是 exec 出去的那一步。

为什么是 context 这一处
------------------------
su 二进制启动后要用 setexeccon() 切到 u:r:su:s0，而 setexeccon 之前
libselinux 会先往 /sys/fs/selinux/context 写一个 context 做预校验，
拿回内核规范化后的结果，再用它去设执行上下文。

selinux_hide 把 selinux_write_op[SEL_CONTEXT] 换成了 my_write_context，
它用 backup_sepolicy 解析，再用 security_sid_to_context_with_policy
把 sid 转回字符串写进 buf。那份快照是 KSU 改策略之前的状态，
规范化出来的结果和运行时策略对不上 —— 类型名、category 都可能不一样。
app 拿着这个结果去 setexeccon，内核按运行时策略一校验就失败，
exec 接着被拒，这就是 error=13 的来源。

前面几版只做到「算不出来就回退」，但这里只要算得出来就会返回一个
错的结果，回退根本没机会触发。所以这处必须整条放行。

处置
----
my_write_context 无条件交回原始实现，只保留 fake status（检测方看
/sys/fs/selinux/status 时仍然是干净的样子）和 my_setprocattr 的域切换。

代价：检测方如果专门盯着 /sys/fs/selinux/context 的返回值看，
这一处会露出真实结果。相比 shell 完全起不来，这个必须换。

幂等：命中 KSU_SELINUX_HIDE_CONTEXT_PASSTHROUGH 则跳过。

用法:
  python3 fix_selinux_hide_context_passthrough.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SELINUX_HIDE_CONTEXT_PASSTHROUGH'
TARGET = 'drivers/kernelsu/feature/selinux_hide.c'

OLD = '''    char *canon = NULL;
    u32 sid, len;
    ssize_t length;

    length =
        ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__CHECK_CONTEXT, NULL);'''

NEW = '''    char *canon = NULL;
    u32 sid, len;
    ssize_t length;

    /* KSU_SELINUX_HIDE_CONTEXT_PASSTHROUGH
     * 整条交回原始实现。
     *
     * su 启动后要 setexeccon("u:r:su:s0")，而 setexeccon 之前 libselinux
     * 会先往这里写一次做预校验，拿回内核规范化后的结果。
     * 旧实现用 backup_sepolicy 解析、再把 sid 转回字符串写进 buf，
     * 那份快照是 KSU 改策略之前的状态，规范化结果和运行时策略对不上。
     * app 拿错的结果去 setexeccon，内核一校验就失败，exec 随即被拒：
     *     Cannot run program ".../libqcetmsgjuw.so": error=13
     *
     * 前面几版只做了「算不出来就回退」，但这里只要算得出来就会返回
     * 一个错的结果，回退就触发不了。所以必须整条放行。
     *
     * 放在变量声明之后：C89 不允许语句后再声明，而这些变量在后面的
     * 不可达代码里仍有引用，也不会触发 -Wunused-variable。
     *
     * fake status 与 my_setprocattr 的域切换都不受影响。
     */
    return orig_context_write(file, buf, size);

    length =
        ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__CHECK_CONTEXT, NULL);'''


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
        print('ERROR: my_write_context 的锚点出现 %d 次（期望 1）' % n)
        return 1
    s = s.replace(OLD, NEW, 1)
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)
    print('%s: context 已整条放行' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())
