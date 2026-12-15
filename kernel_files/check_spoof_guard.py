#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查 syscall_event_bridge.c 里所有 case CMD_SUSFS_SET_UNAME 分支
是否都被 #ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME 包住。

为什么需要这个检查
------------------
susfs_set_uname() 的定义和声明都在 #ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME 里。
defconfig 把这一项关掉之后（本项目为了不伪装 uname，明确关闭），
任何没有被同一个 #ifdef 包住的调用都会变成链接期 undefined symbol，
编译直接失败。

这个文件里有两处 case CMD_SUSFS_SET_UNAME，分属两个分发器：
    ksu_hook_susfs_prctl()   由 fix_susfs_prctl_dispatch.py 注入
    susfs_dispatch_cmd()     由 fix_susfs_reboot_magic.py 注入
两处都必须受保护。

为什么不用 awk
--------------
最初用一个记录行号的 awk：
    /#ifdef .../{d=NR} /case .../{c=NR} /#endif/{if(d&&c&&d<c){n++}}
这个写法有漏洞：遇到不相关的 #endif（属于别的 #ifdef 块）时 d 没有清零，
于是后面某个裸 case 会跟更早的一个 ifdef 行号做成「d<c」的假配对，
误判成已保护。实测构造反例时它确实报通过。

这里改成真正的栈式解析：逐个 token 维护嵌套栈，判断每个 case 语句
出现时，栈里是否存在一个 CONFIG_KSU_SUSFS_SPOOF_UNAME 的条件帧。
"""
import io
import os
import re
import sys

TARGET_FILE = 'drivers/kernelsu/hook/syscall_event_bridge.c'
CASE_PAT = 'case CMD_SUSFS_SET_UNAME'
GUARD = 'CONFIG_KSU_SUSFS_SPOOF_UNAME'
EXPECT_CASES = 2

# 条件编译指令
DIRECTIVE = re.compile(r'^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b\s*(.*)$')


def scan(path):
    """返回 (case 总数, 未受保护的 case 行号列表)。"""
    with io.open(path, encoding='utf-8', errors='replace') as f:
        text = f.read()

    stack = []          # 每个元素是一个条件帧：(kind, 条件表达式原文)
    total = 0
    unguarded = []

    for lineno, line in enumerate(text.split('\n'), 1):
        m = DIRECTIVE.match(line)
        if m:
            kind, expr = m.group(1), m.group(2).strip()
            if kind in ('ifdef', 'ifndef', 'if'):
                stack.append((kind, expr))
            elif kind == 'endif':
                if stack:
                    stack.pop()
            # elif / else 不改变栈深度，条件表达式本身不影响我们的判断，
            # 因为我们要找的是「是否处在 SPOOF_UNAME 的条件块内」，
            # 处在 #else 分支里同样算在这个块内。
            continue

        if CASE_PAT in line:
            total += 1
            inside = any(GUARD in expr for _kind, expr in stack)
            if not inside:
                unguarded.append(lineno)

    return total, unguarded


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(root, TARGET_FILE)

    if not os.path.isfile(path):
        print('ERROR: 缺文件 %s' % path)
        return 1

    total, unguarded = scan(path)

    print('  %s' % TARGET_FILE)
    print('    case CMD_SUSFS_SET_UNAME 共 %d 处（期望 %d）' % (total, EXPECT_CASES))

    ok = True
    if total != EXPECT_CASES:
        print('    ERROR: 分支数不对。prctl 分发器与 reboot 分发器应各注入一处，')
        print('           少一处说明某个脚本没跑或者锚点失配。')
        ok = False

    if unguarded:
        print('    ERROR: 以下行的分支没有 #ifdef %s 保护：' % GUARD)
        for ln in unguarded:
            print('           第 %d 行' % ln)
        print('           CONFIG 关掉后 susfs_set_uname() 没有定义，链接会失败。')
        ok = False

    if ok:
        print('    两个分支都已条件保护，CONFIG 关掉也不会链接失败')
        return 0
    return 1


if __name__ == '__main__':
    sys.exit(main())