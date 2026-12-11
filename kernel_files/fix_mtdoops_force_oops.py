#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fix_mtdoops_force_oops.py —— 让 mtdoops 无条件记录 oops，不再看 dump_oops。

背景（odin 实测）
-----------------
5.4 的 drivers/mtd/mtdoops.c 里，mtdoops_do_dump() 开头有：

    /* Only dump oopses if dump_oops is set */
    if (reason == KMSG_DUMP_OOPS && !dump_oops)
        return;

dump_oops 是 module_param（默认 1），命令行必须写 mtdoops.dump_oops=N 才会被
解析——裸名 dump_oops=1 匹配不上。

而小米的 bootloader 在 cmdline 末尾固定追加：

    block2mtd.block2mtd=/dev/block/sda15,2097152
    mtdoops.mtddev=0
    mtdoops.record_size=2097152
    mtdoops.dump_oops=0

内核按出现顺序解析，同一参数后者覆盖前者。boot.img 里的 cmdline 由
prepare_cmdline() 插在中间，永远排在 bootloader 追加项之前，所以
mtdoops.dump_oops=1 无论怎么写都争不过末尾那个 0。

结论：oops 这一整类 dump 被永久关闭，SUSFS 崩多少次都不会进 mtdoops_write，
sda15 读出来只有历史的 WARN，没有事故现场。

处置
----
删掉这个判断，让 KMSG_DUMP_OOPS 也走 dump。panic 本来就无条件写，不受影响。
代价只是多占记录槽位；odin 的 sda15 是 2MiB、record_size 也是 2MiB，
本来就只有一条记录做环形覆盖。

幂等：已改过则跳过。
用法: python3 fix_mtdoops_force_oops.py drivers/mtd/mtdoops.c
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import sys

# 待替换的原文（含注释），按 5.4.302 真实文件的实际缩进
OLD = (
    '\t/* Only dump oopses if dump_oops is set */\n'
    '\tif (reason == KMSG_DUMP_OOPS && !dump_oops)\n'
    '\t\treturn;\n'
)

# 兼容注释被改过、只剩判断两行的情况
OLD_NO_COMMENT = (
    '\tif (reason == KMSG_DUMP_OOPS && !dump_oops)\n'
    '\t\treturn;\n'
)

NEW = (
    '\t/*\n'
    '\t * 无条件记录 oops：bootloader 在 cmdline 末尾固定传\n'
    '\t * mtdoops.dump_oops=0，而内部 cmdline 插在其前，永远覆盖不了，\n'
    '\t * 导致 oops 这一整类 dump 被永久关闭。这里直接放开。\n'
    '\t */\n'
)

MARK = '无条件记录 oops'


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
        print('已打过: %s 里 oops 已无条件记录' % path)
        return 0

    if s.count(OLD) == 1:
        s = s.replace(OLD, NEW, 1)
    elif s.count(OLD_NO_COMMENT) == 1:
        s = s.replace(OLD_NO_COMMENT, NEW, 1)
    else:
        print('ERROR: %s 里找不到唯一的 dump_oops 拦截点' % path)
        print('       注释版出现 %d 次, 无注释版出现 %d 次'
              % (s.count(OLD), s.count(OLD_NO_COMMENT)))
        return 1

    # 校验：改完不能再有拦截判断
    if 'KMSG_DUMP_OOPS && !dump_oops' in s:
        print('ERROR: 改写后仍残留拦截判断，放弃')
        return 1

    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(s)

    print('已让 mtdoops 无条件记录 oops: %s' % path)
    return 0


def main():
    if len(sys.argv) != 2:
        print('用法: %s <drivers/mtd/mtdoops.c>' % sys.argv[0])
        return 2
    return patch(sys.argv[1])


if __name__ == '__main__':
    sys.exit(main())