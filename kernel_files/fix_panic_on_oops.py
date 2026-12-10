#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 kernel/sysctl.c 里 panic_on_oops 的权限从 0644 改成 0444。

为什么要改：

  CONFIG_PANIC_ON_OOPS 编译期是 not set，panic_on_oops 初始值为 0，
  但 Android 的 init 会往 /proc/sys/kernel/panic_on_oops 写 1。

  于是 SUSFS 一次空指针解引用：
    oops  ->  panic_on_oops=1 把它升级成 panic
    panic() 第 26 行 local_irq_disable()
    panic() 第 92 行 smp_send_stop()
    panic() 第 110 行 kmsg_dump -> mtdoops_write(1) -> mtd_panic_write

  整个 dump 在中断关闭、其它 CPU 已停的上下文里跑，
  UFS 的完成中断永远不来，submit_bio 下去以后没有回音，
  不管死等还是等超时，sda15 里一个字节都写不进去。

  把 sysctl 的 mode 改成 0444，init 的写入会被 EACCES 拒掉，
  panic_on_oops 就钉在 0 上，oops 不升级、不关中断，
  走 schedule_work + writeback 那条已经验证过能落盘的路径。

用法：
  python3 fix_panic_on_oops.py kernel/sysctl.c
"""

import io
import sys

KEY_TAB = '.procname\t= "panic_on_oops"'
KEY_SPC = '.procname = "panic_on_oops"'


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

    idx = s.find(KEY_TAB)
    if idx < 0:
        idx = s.find(KEY_SPC)
    if idx < 0:
        print('ERROR: %s 里找不到 panic_on_oops 条目' % path)
        return 1

    line_start = s.rfind('\n', 0, idx) + 1
    close = s.find('}', idx)
    if close < 0:
        print('ERROR: panic_on_oops 条目没有右花括号')
        return 1
    block_end = s.find('\n', close)
    if block_end < 0:
        block_end = len(s)
    block = s[line_start:block_end]

    if '0444' in block:
        print('已打过: %s 里 panic_on_oops 已经是只读' % path)
        return 0
    if '0644' not in block:
        print('ERROR: panic_on_oops 条目里找不到 0644：')
        print(block)
        return 1
    if block.count('0644') != 1:
        print('ERROR: panic_on_oops 条目里 0644 出现 %d 次，不确定改哪个'
              % block.count('0644'))
        return 1

    new_block = block.replace('0644', '0444', 1)
    s = s[:line_start] + new_block + s[block_end:]

    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(s)

    print('已把 panic_on_oops 改成只读 0444: %s' % path)
    return 0


def main():
    if len(sys.argv) != 2:
        print('用法: %s <path/to/kernel/sysctl.c>' % sys.argv[0])
        return 2
    return patch(sys.argv[1])


if __name__ == '__main__':
    sys.exit(main())