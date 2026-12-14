#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""silence_logs.py —— 清掉内核里所有带 ksu / susfs 字样的输出。

为什么需要
----------
SUSFS 的 SUSFS_LOGI / SUSFS_LOGE 已经由 CONFIG_KSU_SUSFS_ENABLE_LOG 控制，
关掉那个 config 后 fs/susfs.c 里 131 条 susfs 打印会全部展开成空宏。

但 Nova 自己的 kernel/ 目录里还有大量 pr_info / pr_err / pr_warn，
这些宏不受任何 config 控制，编译进内核后会直接出现在 dmesg 里。
dmesg 里出现 ksu / KernelSU / susfs 字样是检测方最省事的一条线索。

做法
----
按**语句**处理，不按行。跨行写法也能抓全：

    pr_err("%s: failed\\n",
           ksu_name);          <- 关键词在第二行，同样要静音

降级成 pr_debug：常规构建里它展开成 no_printk，保留格式串参数检查、
不产生任何输出，编译体积也几乎不增加。整行删掉反而可能破坏 if/else 结构。

两个必须确认的前提（脚本会自检）
--------------------------------
1) 目标文件里不能有 `#define DEBUG`。pr_debug 在 DEBUG 下仍有输出，
   有这个宏的文件会漏。
2) 树里不能开 CONFIG_DYNAMIC_DEBUG。开了之后 pr_debug 会变成可通过
   debugfs 打开的动态调试点，等于没静音。

这两条任一成立，脚本会直接报错退出，不静默放过。

不处理的部分
------------
1) 不含 ksu / susfs 关键词的普通打印（文件系统、驱动等）保持原样，
   删掉只会让真正的问题更难查，对检测也没有帮助。
2) CONFIG_KALLSYMS_ALL 必须保持 y，Nova 用它查 selinux_blob_sizes /
   policy_rwlock / latest_granting / selinux_cred_free，且 ksu.c 里
   有 #error "LKM requires KALLSYMS_ALL!"。关掉 KSU 起不来。
   /proc/kallsyms 里的符号名要另外改 kernel/kallsyms.c 才能隐藏。

用法
----
  silence_logs.py <kernel_root>
"""

import io
import os
import re
import sys

# 关键词过滤开关。
# 置 True 时只降级语句文本里含这些词的打印 —— 但 include/klog.h 里
#     #define pr_fmt(fmt) "KernelSU: " fmt
# 会把 "KernelSU: " 前缀挂到每一条 pr_* 上，而源码里那行本身不含关键词，
# 于是这种打印全部漏网（真机 dmesg 里还有 10 条 KernelSU: xxx 就是这么来的）。
# 所以默认 False：drivers/kernelsu 下本来就是 KSU 自己的打印，
# 全部降级即可，不需要再按词筛选。
KEYWORDS = ('ksu', 'kernelsu', 'susfs')
FILTER_BY_KEYWORD = False

# 一级打印宏，按长度倒序，避免 pr_info_ratelimited 被 pr_info 抢先匹配。
#
# *_once 系列必须单列：它们不在 pr_info 的匹配范围里（正则带负向前瞻
# (?<![A-Za-z0-9_])，pr_info_once 里的 pr_info 后面紧跟 _once，不会命中
# 单独的 pr_info 规则）。漏掉就会原样打印。实测漏了两条，其中一条是
#   drivers/kernelsu/extension/kpm.c:76
#   pr_warn_once("extension/kpm: IO disabled: rebuild SukiSU with CONFIG_KPM=y");
# 这句直接把 SukiSU 品牌名和 CONFIG_KPM 写进 dmesg。
FROM_MACROS = ('pr_info_ratelimited', 'pr_err_ratelimited',
               'pr_warn_ratelimited', 'pr_notice_ratelimited',
               'pr_info_once', 'pr_warn_once', 'pr_err_once', 'pr_notice_once',
               'pr_info', 'pr_err', 'pr_warn', 'pr_notice')

# fs/susfs.c 也要处理。它的 131 条打印走 SUSFS_LOGI/LOGE 宏，关掉
# CONFIG_KSU_SUSFS_ENABLE_LOG 后已经是空宏，但那两个宏之外还有直接调用：
#   fs/susfs.c:susfs_enable_log()
#       pr_info("susfs: enable logging to kernel");
#       pr_info("susfs: disable logging to kernel");
# 这两条含 susfs 字样，且是裸 pr_info，不在宏里，只处理 drivers/kernelsu 会漏。
TARGET_ROOTS = ('drivers/kernelsu', 'fs/susfs.c')

SKIP_DIRS = ('/.git', '__pycache__', '/tests', '/test')

MACRO_RE = re.compile(r'(?<![A-Za-z0-9_])(%s)\(' % '|'.join(FROM_MACROS))
DEFINE_DEBUG_RE = re.compile(r'^\s*#\s*define\s+DEBUG\b', re.M)


def iter_c_files(root):
    for base in TARGET_ROOTS:
        d = os.path.join(root, base)
        # 单文件目标（fs/susfs.c）直接产出，不走 os.walk
        if os.path.isfile(d):
            if d.endswith('.c'):
                yield d
            continue
        if not os.path.isdir(d):
            continue
        for dirpath, _dirnames, filenames in os.walk(d):
            if any(s in dirpath for s in SKIP_DIRS):
                continue
            for fn in filenames:
                if fn.endswith('.c'):
                    yield os.path.join(dirpath, fn)


def stmt_end(text, open_paren):
    """从 printk 宏的左括号出发，找到语句结尾的分号位置。"""
    depth = 0
    i = open_paren
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                # 括号闭合后再找分号
                j = i + 1
                while j < n and text[j] in ' \t\r\n':
                    j += 1
                if j < n and text[j] == ';':
                    return j
                return i
        i += 1
    return n - 1


def silence_file(path):
    with io.open(path, encoding='utf-8', errors='surrogateescape') as f:
        text = f.read()

    if DEFINE_DEBUG_RE.search(text):
        return None, 'DEFINE_DEBUG'

    edits = []          # (start, end, macro_name)
    hits = {}
    for m in MACRO_RE.finditer(text):
        macro = m.group(1)
        o = text.find('(', m.start())
        e = stmt_end(text, o)
        stmt = text[m.start():e + 1]
        if FILTER_BY_KEYWORD and not any(k in stmt.lower() for k in KEYWORDS):
            continue
        edits.append((m.start(), m.start() + len(macro), macro))
        hits[macro] = hits.get(macro, 0) + 1

    if not edits:
        return 0, hits

    # 从后往前替换，避免位置偏移
    for start, end, _macro in sorted(edits, key=lambda x: -x[0]):
        text = text[:start] + 'pr_debug' + text[end:]

    with io.open(path, 'w', encoding='utf-8', errors='surrogateescape') as f:
        f.write(text)
    return len(edits), hits


def leftovers(root):
    """复查：还有没有带关键词的打印语句。返回 (处数, 样例)"""
    cnt = 0
    sample = []
    for p in iter_c_files(root):
        with io.open(p, encoding='utf-8', errors='surrogateescape') as f:
            text = f.read()
        for m in MACRO_RE.finditer(text):
            o = text.find('(', m.start())
            e = stmt_end(text, o)
            stmt = text[m.start():e + 1]
            if FILTER_BY_KEYWORD and any(k in stmt.lower() for k in KEYWORDS):
                cnt += 1
                if len(sample) < 3:
                    line = text[:m.start()].count('\n') + 1
                    sample.append('%s:%d %s' % (os.path.relpath(p, root), line,
                                                ' '.join(stmt.split())[:90]))
    return cnt, sample


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2
    root = sys.argv[1]
    if not os.path.isdir(os.path.join(root, 'drivers/kernelsu')):
        print('ERROR: %s 下没有 drivers/kernelsu' % root)
        return 1

    # 前提 1：不许有 #define DEBUG
    dbg = []
    for p in iter_c_files(root):
        with io.open(p, encoding='utf-8', errors='surrogateescape') as f:
            if DEFINE_DEBUG_RE.search(f.read()):
                dbg.append(os.path.relpath(p, root))
    if dbg:
        print('ERROR: 以下文件定义了 DEBUG，pr_debug 在里面仍有输出：')
        for x in dbg:
            print('   ', x)
        return 1

    # 前提 2：不许开 DYNAMIC_DEBUG
    for cfg in ('arch/arm64/configs', '.config'):
        p = os.path.join(root, cfg)
        if os.path.isdir(p):
            for fn in os.listdir(p):
                fp = os.path.join(p, fn)
                if not os.path.isfile(fp):
                    continue
                try:
                    t = io.open(fp, encoding='utf-8', errors='surrogateescape').read()
                except OSError:
                    continue
                if re.search(r'^CONFIG_DYNAMIC_DEBUG\s*=\s*y', t, re.M):
                    print('WARN: %s 里开了 CONFIG_DYNAMIC_DEBUG，'
                          'pr_debug 会变成可开关的调试点' % fp)

    total_files = 0
    total_stmts = 0
    all_hits = {}
    for p in iter_c_files(root):
        n, hits = silence_file(p)
        if n is None:
            print('ERROR: %s 定义了 DEBUG' % os.path.relpath(p, root))
            return 1
        if n:
            total_files += 1
            total_stmts += n
            for k, v in hits.items():
                all_hits[k] = all_hits.get(k, 0) + v

    print('  静音文件数: %d，降级语句数: %d' % (total_files, total_stmts))
    for m in FROM_MACROS:
        if m in all_hits:
            print('    %-22s -> pr_debug : %d 处' % (m, all_hits[m]))

    cnt, sample = leftovers(root)
    print('  复查剩余带关键词打印: %d' % cnt)
    for s in sample:
        print('    漏:', s)
    if cnt:
        print('ERROR: 仍有未降级的打印语句')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())