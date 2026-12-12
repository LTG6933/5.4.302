#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_hide_setxattr_passthrough.py —— 让 inode_setxattr 一律走原始实现。

真机现象（#124 之后）
---------------------
开启隐藏 SELinux，root 还在（setprocattr 那处回退生效了），
但 MT 管理器的终端一进去就退出：

    exec("bash"): Permission denied
    [进程已结束 (error 1)]

连命令都敲不进去，等于没终端可用。

为什么是这一处
--------------
bash 的 SELinux 标签是 ksud 启动时用 setxattr 打上去的（ksu_file 之类）。
selinux_hide 把 selinux_inode_setxattr 换成了 my_inode_setxattr，
它自己解析 context、自己算 relabelfrom/relabelto/associate。

问题在于它内部解析用的是 backup_sepolicy —— KSU 改策略之前的快照。
那个快照里既没有 KSU 新加的 domain，也没有 KSU 新加的 file context。
于是这条链上任何一步出岔子，打标签就落不下去，文件保留创建时的默认上下文。
ksu 域对那个默认上下文没有 execute 权限，bash 就起不来。

关键差别是：root 还在，说明 su 自己已经能够完成域切换；
卡住的只有它 exec 出去的那一步。而 su 二进制和 bash 都是 ksud
在开机时用 setxattr 打标签的，走的正是这条被替换掉的路。

处置
----
my_inode_setxattr 开头无条件 goto call_orig，完全交回原始实现。

代价：这一处的隐藏没了，检测方如果专门去看 setxattr 的返回值，
      能看到真实结果。相比「终端里一个命令都敲不了」，这个代价必须付。
      注意这只影响 setxattr 这一条路径，context / access / setprocattr
      三处的隐藏照旧，SUSFS、uname 伪造这些也都不受影响。

幂等：命中 KSU_SELINUX_HIDE_SETXATTR_PASSTHROUGH 则跳过。

用法:
  python3 fix_selinux_hide_setxattr_passthrough.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SELINUX_HIDE_SETXATTR_PASSTHROUGH'
TARGET = 'drivers/kernelsu/feature/selinux_hide.c'

OLD = '''    struct inode *inode = d_backing_inode(dentry);
    struct inode_security_struct *isec;
    struct superblock_security_struct *sbsec;
    struct common_audit_data ad;
    u32 sid = current_sid(), newsid, backup_sid;
    int rc, backup_rc;

    if (likely(current_uid().val < 10000) || strcmp(name, XATTR_NAME_SELINUX))
        goto call_orig;'''

NEW = '''    struct inode *inode = d_backing_inode(dentry);
    struct inode_security_struct *isec;
    struct superblock_security_struct *sbsec;
    struct common_audit_data ad;
    u32 sid = current_sid(), newsid, backup_sid;
    int rc, backup_rc;

    /* KSU_SELINUX_HIDE_SETXATTR_PASSTHROUGH
     * 这一处一律交回原始实现。
     *
     * bash / su / ksud 这些文件的标签是 ksud 启动时用 setxattr 打上去的，
     * 而这里原本会用 backup_sepolicy 重算一遍。那个快照是 KSU 改策略之前
     * 的状态，缺 KSU 新加的 domain 和 file context，任何一步对不上，
     * 打标签就落不下去，文件保留创建时的默认上下文。ksu 域对那个默认
     * 上下文没有 execute，bash 起不来，终端一进去就退出：
     *     exec("bash"): Permission denied
     *
     * 放在变量声明之后、第一处使用之前：C89 不允许语句后再声明，
     * 而这些变量在后面的不可达代码里仍有引用，不会触发 -Wunused-variable。
     *
     * 这处隐藏的收益是检测方能看到一次 setxattr 的真实返回值，很有限；
     * 代价却是整条 shell 链断掉。其余三处隐藏不受影响。
     */
    goto call_orig;

    if (likely(current_uid().val < 10000) || strcmp(name, XATTR_NAME_SELINUX))
        goto call_orig;'''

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
        print('ERROR: my_inode_setxattr 的锚点出现 %d 次（期望 1）' % n)
        return 1
    s = s.replace(OLD, NEW, 1)
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)
    print('%s: inode_setxattr 已改为无条件放行' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())
