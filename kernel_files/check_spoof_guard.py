#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查 syscall_event_bridge.c 里所有 SUSFS 分发 case 是否都被对应的
#ifdef CONFIG_... 包住。

为什么需要这个检查
------------------
fs/susfs.c 里每个 susfs_* 处理函数的定义都在自己的 #ifdef 内。defconfig
把某一项关掉之后，任何没有被同一个 #ifdef 包住的调用都会变成链接期
undefined symbol，编译直接失败。

本项目明确关掉了 CONFIG_KSU_SUSFS_ENABLE_LOG（管理器里「日志记录支持」
那一项要彻底不存在），所以 susfs_enable_log() 不会编译。分发器里调用它的
两处必须各自受保护，否则一定链接失败。

这个文件里每个 case 出现两次，分属两个分发器：
    ksu_hook_susfs_prctl()   由 fix_susfs_prctl_dispatch.py 注入
    susfs_dispatch_cmd()     由 fix_susfs_reboot_magic.py 注入
两处都必须受保护。

不做检查的四项
--------------
susfs_set_avc_log_spoofing / susfs_get_enabled_features /
susfs_show_variant / susfs_show_version
这四者在 fs/susfs.c 里没有 #ifdef 包裹，永远编译，不存在链接风险。

为什么不用 awk
--------------
最初用一个记录行号的 awk：
    /#ifdef .../{d=NR} /case .../{c=NR} /#endif/{if(d&&c&&d<c){n++}}
这个写法有漏洞：遇到不相关的 #endif（属于别的 #ifdef 块）时 d 没有清零，
于是后面某个裸 case 会跟更早的一个 ifdef 行号做成「d<c」的假配对，
误判成已保护。实测构造反例时它确实报通过。

这里改成真正的栈式解析：逐个 token 维护嵌套栈，判断每个 case 语句
出现时，栈里是否存在对应的条件帧。
"""
import io
import os
import re
import sys

TARGET_FILE = 'drivers/kernelsu/hook/syscall_event_bridge.c'

# (case 标签, 必须处在的条件编译帧, 期望出现次数)
# 每个 case 在 prctl 与 reboot 两个分发器里各一处，所以期望 2。
CHECKS = (
    ('case CMD_SUSFS_ADD_SUS_PATH',                  'CONFIG_KSU_SUSFS_SUS_PATH',                    2),
    ('case CMD_SUSFS_ADD_SUS_PATH_LOOP',             'CONFIG_KSU_SUSFS_SUS_PATH',                    2),
    ('case CMD_SUSFS_SET_SUS_PATH_UID_FILTER',       'CONFIG_KSU_SUSFS_SUS_PATH',                    2),
    ('case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS','CONFIG_KSU_SUSFS_SUS_MOUNT',                   2),
    ('case CMD_SUSFS_ADD_SUS_KSTAT',                 'CONFIG_KSU_SUSFS_SUS_KSTAT',                   2),
    ('case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY',      'CONFIG_KSU_SUSFS_SUS_KSTAT',                   2),
    ('case CMD_SUSFS_UPDATE_SUS_KSTAT',              'CONFIG_KSU_SUSFS_SUS_KSTAT',                   2),
    ('case CMD_SUSFS_SET_UNAME',                     'CONFIG_KSU_SUSFS_SPOOF_UNAME',                 2),
    ('case CMD_SUSFS_ENABLE_LOG',                    'CONFIG_KSU_SUSFS_ENABLE_LOG',                  2),
    ('case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG',     'CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG', 2),
    ('case CMD_SUSFS_ADD_OPEN_REDIRECT',             'CONFIG_KSU_SUSFS_OPEN_REDIRECT',               2),
    ('case CMD_SUSFS_ADD_SUS_MAP',                   'CONFIG_KSU_SUSFS_SUS_MAP',                     2),
    ('case CMD_SUSFS_SET_PRIORITY_UID_FILTER',       'CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER',         2),
)

DIRECTIVE = re.compile(r'^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b\s*(.*)$')
CASE_RE = re.compile(r'\bcase\s+(CMD_SUSFS_\w+)\s*:')
_BY_LABEL = set(pat for pat, _g, _n in CHECKS)


def scan(path):
    """栈式解析，返回 {case 标签: [(行号, 该行所处的条件帧列表), ...]}。"""
    with io.open(path, encoding='utf-8', errors='replace') as f:
        text = f.read()

    stack = []              # 每个元素是条件表达式原文
    hits = {}

    for lineno, line in enumerate(text.split('\n'), 1):
        m = DIRECTIVE.match(line)
        if m:
            kind, expr = m.group(1), m.group(2).strip()
            if kind in ('ifdef', 'ifndef', 'if'):
                stack.append(expr)
            elif kind == 'endif':
                if stack:
                    stack.pop()
            # elif / else 不改变栈深度。处在 #else 分支里同样算在这个块内，
            # 因为两种分支下该 CONFIG 都影响这段代码是否编译。
            continue

        # 必须精确匹配 case 标签，不能用子串：
        # 'case CMD_SUSFS_ADD_SUS_PATH' 是 'case CMD_SUSFS_ADD_SUS_PATH_LOOP'
        # 的前缀，用 in 判断会把后者也算进前者，导致前者数成 4、后者数成 0。
        # 同理 ADD_SUS_KSTAT 与 ADD_SUS_KSTAT_STATICALLY。
        m2 = CASE_RE.search(line)
        if m2:
            label = 'case ' + m2.group(1)
            if label in _BY_LABEL:
                hits.setdefault(label, []).append((lineno, list(stack)))

    return hits


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(root, TARGET_FILE)

    if not os.path.isfile(path):
        print('ERROR: 缺文件 %s' % path)
        return 1

    hits = scan(path)
    print('  %s' % TARGET_FILE)

    ok = True
    printed = set()
    for pat, guard, expect in CHECKS:
        rows = hits.get(pat, [])
        label = pat.replace('case ', '')
        if len(rows) != expect:
            print('    ERROR: %s 出现 %d 处（期望 %d）' % (label, len(rows), expect))
            print('           少一处说明某个分发器没注入，或者脚本锚点失配。')
            ok = False
            continue
        bad = [ln for ln, fr in rows if guard not in fr]
        if bad:
            print('    ERROR: %s 有 %d 处没有 #ifdef %s 保护：第 %s 行'
                  % (label, len(bad), guard, ', '.join(str(x) for x in bad)))
            print('           CONFIG 关掉后该处理函数没有定义，链接会失败。')
            ok = False
        elif guard not in printed:
            printed.add(guard)

    if ok:
        print('    %d 个 case 全部 %d 处、都在对应 #ifdef 内' % (len(CHECKS), 2))
        print('    关掉其中任何一个 CONFIG 都不会链接失败')
        return 0
    return 1


if __name__ == '__main__':
    sys.exit(main())
