#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""post_stable_fix.py —— stable 补丁"部分应用"之后的一致性修补。

odin 树与 mainline 差异大，补丁按文件拆开单独应用后，会出现这种状态：
A 文件的补丁应用了，B 函数的补丁跳过了，两边接口对不上。

目前已知两处：

1) newidle_balance（5.4.301 的 sched 补丁）
   - kernel/sched/sched.h  声明被删       （补丁应用了）
   - kernel/sched/fair.c   调用/定义没改名（补丁跳过了）
   结果：调用点找不到声明，clang 报 implicit declaration。
   做法：在 fair.c 的 #include "sched.h" 之后补一行 extern。

2) qdisc_warn_nonwc（5.4.302 的 net/sched 补丁）
   - include/net/pkt_sched.h 变成 static inline 定义（补丁应用了）
   - net/sched/sch_api.c     旧的函数实现没被删（补丁跳过了）
   结果：同名函数重复定义，clang 报 redefinition。
   做法：删掉 sch_api.c 里那份实现，让头文件的 inline 生效。

用法: python3 post_stable_fix.py <kernel_root>
退出码: 0 正常（含"无需处理"）, 1 出错, 2 参数错误
"""

import io
import os
import re
import sys

FAIR_EXTERN = 'extern int newidle_balance(struct rq *this_rq, struct rq_flags *rf);'

RE_NONWC_SIG = re.compile(
    r'\nvoid qdisc_warn_nonwc\(const char \*txt, struct Qdisc \*qdisc\)\s*\n?\{'
)


def strip_func(s, sig_re):
    """从签名处删掉整个函数体（按花括号配对，支持嵌套）。"""
    m = sig_re.search(s)
    if not m:
        return s, 0
    start = m.start()
    i = s.find('{', m.end() - 1)
    if i < 0:
        return s, 0
    depth = 0
    j = i
    while j < len(s):
        c = s[j]
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                break
        j += 1
    if depth != 0:
        return s, 0
    end = j + 1
    while end < len(s) and s[end] == '\n':
        end += 1
    return s[:start] + '\n' + s[end:], 1


def read(path):
    return io.open(path, encoding='utf-8', errors='surrogateescape').read()


def write(path, s):
    io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)


def fix_fair(root):
    path = os.path.join(root, 'kernel/sched/fair.c')
    if not os.path.isfile(path):
        print('  fair.c 不存在，跳过')
        return 0
    s = read(path)
    if 'newidle_balance' not in s:
        print('  fair.c 已无 newidle_balance，无需处理')
        return 0
    if 'sched_balance_newidle' in s:
        print('  fair.c 已完整应用改名补丁，无需处理')
        return 0
    if 'extern int newidle_balance' in s:
        print('  fair.c 已有前置声明，无需处理')
        return 0

    anchor = '#include "sched.h"\n'
    if anchor not in s:
        print('  ERROR: fair.c 找不到 #include "sched.h" 锚点')
        return 1
    s = s.replace(anchor, anchor + '\n' + FAIR_EXTERN + '\n', 1)
    write(path, s)
    print('  fair.c: 补回 newidle_balance 前置声明')
    return 0


def fix_sch_api(root):
    path = os.path.join(root, 'net/sched/sch_api.c')
    hdr = os.path.join(root, 'include/net/pkt_sched.h')
    if not os.path.isfile(path):
        print('  sch_api.c 不存在，跳过')
        return 0

    s = read(path)
    if 'qdisc_warn_nonwc' not in s:
        print('  sch_api.c 已无 qdisc_warn_nonwc，无需处理')
        return 0

    hdr_has_inline = False
    if os.path.isfile(hdr):
        h = read(hdr)
        hdr_has_inline = 'static inline void qdisc_warn_nonwc' in h

    if not hdr_has_inline:
        print('  pkt_sched.h 未提供 inline 版本，保留 sch_api.c 的实现')
        return 0

    s2, n = strip_func(s, RE_NONWC_SIG)
    if n == 0:
        print('  ERROR: sch_api.c 里找到 qdisc_warn_nonwc 但没匹配到函数体')
        for i, line in enumerate(s.split('\n'), 1):
            if 'qdisc_warn_nonwc' in line:
                print('    %d: %s' % (i, line.rstrip()))
        return 1
    write(path, s2)
    print('  sch_api.c: 删除 %d 处重复的 qdisc_warn_nonwc 实现（改用头文件 inline）' % n)
    return 0


def main():
    if len(sys.argv) != 2:
        print('用法: post_stable_fix.py <kernel_root>')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: 目录不存在: %s' % root)
        return 1

    rc = 0
    print('=== 补丁后一致性修复 ===')
    for fn in (fix_fair, fix_sch_api):
        r = fn(root)
        if r != 0:
            rc = r
    return rc


if __name__ == '__main__':
    sys.exit(main())