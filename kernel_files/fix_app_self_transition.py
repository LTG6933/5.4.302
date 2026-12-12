#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_app_self_transition.py —— 补上 app 域往自己域 transition 的规则。

真机证据（bugreport 2026-12-12 16:24，内核 5.4.302-11509ce9，即 #126）
--------------------------------------------------------------------
关掉 avc_spoof 之后 dmesg 里直接抓到这条：

    avc: denied { transition } for comm="DefaultDispatch"
      path="/data/app/~~3b2n3_.../com.sukisu.nova-.../lib/arm64/libqcetmsgjuw.so"
      dev="dm-48" ino=29107
      scontext=u:r:untrusted_app:s0:c28,c256,c512,c768
      tcontext=u:r:untrusted_app:s0:c28,c256,c512,c768
      tclass=process permissive=0

三个字段要注意：
  tclass=process     不是 file，所以被拒的不是「执行权限」
  { transition }     拒绝的是域转换那一步
  源域 == 目标域      都是 untrusted_app

对应的用户态报错是：
    java.io.IOException: Cannot run program
      ".../libqcetmsgjuw.so": error=13, Permission denied

根因在哪
--------
libqcetmsgjuw.so 是 SukiSU 正式版随机改名后的 ksud 守护进程
（repack_apk.py 注释：Release builds randomize the ksud daemon file name），
安装后落在 APK 的 lib/arm64 下，context 是 app 的私有文件类型。

管理器通过 ProcessBuilder 直接 execve 它。execve 的检查顺序是：
  1) security_bprm_check  -> file:execute        （这一步是通的）
  2) security_transition_sid 算目标域            （算出来还是 untrusted_app）
  3) process:transition 检查                     （这一步被拒）

而 AOSP 标准策略里这条是刻意排除 app 域的（private/app.te:795）：

    allow { domain -appdomain -crash_dump -rs -virtualizationmanager }:process { transition };

app_domain() 宏（public/te_macros:242）里也没有补 allow $1 self:process transition。
也就是说普通 app 域本来就不许往 app 域 transition。

平时 app 加载 .so 走 linker 的 mmap，不是 execve，所以撞不到这条；
而 SukiSU 这个随机改名副本走的是真正的 execve，正好踩在缺口上。

补法
----
在写入策略时补一条，用属性名 appdomain 一次覆盖所有 app 域：

    allow appdomain appdomain:process transition;

transition 到自身时域不变，权限不扩张，只是把「exec 自己私有文件」
这条原本被策略禁掉的路径打开。

ksu_allow 的第一个参数本来就接受属性名（现有代码里 ksu_allow(db, "domain", ...)
用的就是属性 domain），所以这条能正常落进 policydb。

幂等：命中 KSU_APPDOMAIN_SELF_TRANSITION 则跳过。

用法:
  python3 fix_app_self_transition.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_APPDOMAIN_SELF_TRANSITION'
TARGET = 'drivers/kernelsu/selinux/rules.c'

ANCHOR = '''    // allow all!
    ksu_allow(db, KERNEL_SU_DOMAIN, ALL, ALL, ALL);'''

NEW = '''    /* KSU_APPDOMAIN_SELF_TRANSITION
     * Android 的 app.te 里那条 transition 规则把 appdomain 排除在外：
     *     allow { domain -appdomain -crash_dump -rs -virtualizationmanager }
     *           :process { transition };
     * app_domain() 宏里也没有补 allow $1 self:process transition。
     *
     * 平时 app 加载 .so 走 linker 的 mmap，不触发 execve 的 transition 检查，
     * 所以这条缺口一直没人踩到。但 SukiSU 正式版会把 ksud 随机改名塞进
     * APK 的 lib/arm64（repack_apk.py 里那段 randomization），管理器启动
     * 守护进程时是真 execve，于是撞上：
     *     avc: denied { transition }
     *       scontext=u:r:untrusted_app:s0:c28,c256,c512,c768
     *       tcontext=u:r:untrusted_app:s0:c28,c256,c512,c768
     *       tclass=process
     * 用户态看到的就是
     *     Cannot run program ".../libqcetmsgjuw.so": error=13
     *
     * 补一条。用属性名 appdomain，一次覆盖所有 app 域；现有代码里
     * ksu_allow(db, "domain", ...) 已经证明属性名可用。
     * transition 到自身时域不变，不扩张权限，只是打开「exec 自己私有文件」。
     */
    ksu_allow(db, "appdomain", "appdomain", "process", "transition");
    /* 兜底：万一这棵树的 vendor 策略裁掉了 appdomain 属性，
     * 上面那条会在 add_rule 里打印 "source type appdomain does not exist"
     * 然后返回 false，等于没打。untrusted_app 在 avc 里出现过，确定存在，
     * 再补一条实的。重复时 avtab 会合并，不会出错。
     */
    ksu_allow(db, "untrusted_app", "untrusted_app", "process", "transition");
    /* KSU_APKDATA_ENTRYPOINT
     * execve 的最后一道检查是 entrypoint：文件类型必须被标成合法入口点。
     * 标准策略里 apk_data_file 没有对 app 域开放 entrypoint，因为 Android
     * 不允许 app 把 APK 里的文件当可执行入口跑。SukiSU 正式版把 ksud 副本
     * 放在 lib/arm64 下，正好撞在这条上：
     *     avc: denied { entrypoint }
     *       scontext=u:r:untrusted_app:s0:c28,c256,c512,c768
     *       tcontext=u:object_r:apk_data_file:s0
     *       tclass=file
     * 补一条，把 apk_data_file 的 entrypoint 对 app 域开放。
     */
    ksu_allow(db, "appdomain", "apk_data_file", "file", "entrypoint");

    // allow all!
    ksu_allow(db, KERNEL_SU_DOMAIN, ALL, ALL, ALL);'''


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
    n = s.count(ANCHOR)
    # fix_selinux_54.py 会把 apply_kernelsu_rules 分成 5.4 与 5.8+ 两套，
    # 所以这个锚点在 3/3 阶段通常是 2 次：83 行是 5.4 那套（KSU_54_RULES
    # 从 51 行起），255 行是 5.8+ 那套（196 行的 #else）。5.4 在前，
    # 只替换第一次即可，规则会落进 5.4 分支。
    if n < 1:
        print('ERROR: 锚点出现 0 次，rules.c 结构和预期不符')
        return 1
    s = s.replace(ANCHOR, NEW, 1)
    if s.count('KSU_APPDOMAIN_SELF_TRANSITION') != 1:
        print('ERROR: 插入后标记数异常')
        return 1
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)
    print('%s: app 域 self transition 已补' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())
