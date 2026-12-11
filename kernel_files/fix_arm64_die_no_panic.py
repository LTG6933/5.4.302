#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fix_arm64_die_no_panic.py —— 让 arm64 的 die() 不因 panic_on_oops 把 oops 升级成 panic。

背景
----
SUSFS 在 5.4 上崩在 vfs_getattr / filldir 这类进程上下文里，产生的是 oops。
arm64 的 die()（arch/arm64/kernel/traps.c）收尾时有：

    oops_exit();

    if (in_interrupt())
        panic("Fatal exception in interrupt");
    if (panic_on_oops)
        panic("Fatal exception");

panic_on_oops 编译期是 0（CONFIG_PANIC_ON_OOPS 未设），但 Android 的 init 会往
/proc/sys/kernel/panic_on_oops 写 1——用户那台正常运行的 5.15 机器实测就是 1。
于是 oops 每次都被升级成 panic，而 panic() 会 local_irq_disable + smp_send_stop，
UFS 的完成中断永远不来，mtdoops 一个字节都写不进去。

曾经用 fix_panic_on_oops.py 把 sysctl 权限位改成 0444 来挡 init 的写入。
问题是：init 的 write 会拿到 EACCES，它后续行为无法验证——可能只记一行错就继续，
也可能因此卡住或重启。而这一点恰恰无法靠日志区分，因为日志本身就是坏的。

处置
----
改 die() 里这一处判断：oops 不再升级为 panic，走 make_task_dead(SIGSEGV)，
崩溃进程被杀、内核继续跑，oops 经由 schedule_work 写进 sda15。

in_interrupt() 那条保留原样：中断上下文的 oops 继续 panic，这是对的，不能放。

于是 init 照常写 1、sysctl 行为完全正常，只是内核在进程态 oops 时不采取 panic。

幂等：已改过则跳过。
用法: python3 fix_arm64_die_no_panic.py arch/arm64/kernel/traps.c
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import sys

OLD = (
    '\tif (panic_on_oops)\n'
    '\t\tpanic("Fatal exception");\n'
)

NEW = (
    '\t/*\n'
    '\t * 不因 panic_on_oops 把进程态 oops 升级成 panic。\n'
    '\t * panic() 会 local_irq_disable + smp_send_stop，UFS 完成中断不再到达，\n'
    '\t * mtdoops 在 panic 路径上根本写不进 sda15，崩溃现场永远丢失。\n'
    '\t * 这里让 oops 正常收尾、由 make_task_dead 杀掉当前进程，\n'
    '\t * 日志通过 schedule_work 落盘。中断上下文的 panic 保持不变。\n'
    '\t */\n'
)

MARK = '不因 panic_on_oops 把进程态 oops 升级成 panic'


def patch(path):
    try:
        with io.open(path, encoding='utf-8') as f:
            s = f.read()
    except FileNotFoundError:
        print('ERROR: 找不到文件 %s' % path)
        return 1
    except OSError as e:
        print('ERROR: 读取 %s 失败: %s' % (path, e))
        return 1

    if MARK in s:
        print('已打过: %s 里 die() 已不升级 panic' % path)
        return 0

    cnt = s.count(OLD)
    if cnt != 1:
        print('ERROR: %s 里 %r 出现 %d 次，预期 1 次，拒绝改写'
              % (path, OLD, cnt))
        return 1

    s = s.replace(OLD, NEW, 1)

    # 保留 in_interrupt 那条；确认它还在
    if 'panic("Fatal exception in interrupt")' not in s:
        print('ERROR: 改写后 in_interrupt 分支不见了，放弃')
        return 1
    if 'if (panic_on_oops)' in s:
        print('ERROR: 改写后仍有 panic_on_oops 判断，放弃')
        return 1

    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(s)

    print('已让 arm64 die() 不升级 panic: %s' % path)
    return 0


def main():
    if len(sys.argv) != 2:
        print('用法: %s <arch/arm64/kernel/traps.c>' % sys.argv[0])
        return 2
    return patch(sys.argv[1])


if __name__ == '__main__':
    sys.exit(main())