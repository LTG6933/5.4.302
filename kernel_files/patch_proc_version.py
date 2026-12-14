#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_proc_version.py —— 把运行时 utsname 钉成固定值。

只改一个文件：init/version.c 的 init_uts_ns。

改完之后这些全部跟着变：
    cat /proc/version               读 utsname()->release / ->version
    cat /proc/sys/kernel/version    读 utsname()->version
    cat /proc/sys/kernel/ostype     不受影响（sysname 没动）
    dmesg | head                    不受影响（那是 linux_banner，见下）
    内核内 utsname()->release       固定值

为什么不碰 fs/proc/version.c
----------------------------
它的实现是
    seq_printf(m, linux_proc_banner, utsname()->sysname,
               utsname()->release, utsname()->version);
三个参数全部来自 utsname()，也就是 init_uts_ns.name。
把 init_uts_ns 那一对字段换掉，/proc/version 自然就是固定串，
不需要再动 proc 层，少改一个文件就少一个出错面。

为什么不改 Makefile / UTS_RELEASE
---------------------------------
include/generated/utsrelease.h 里的 UTS_RELEASE 被 kernel/module.c 的
same_magic() 用来比 vendor 模块的 vermagic。整个换掉之后 camera.ko
那批模块全部 -ENOEXEC，lsmod 空，相机起不来。
本脚本只替换 init_uts_ns 里那两个初始化项，
UTS_RELEASE / UTS_VERSION 两个宏本身原样保留，
vermagic 继续按真实值 5.4.302-11509ce9-g62792d2b61f7 比对。

linux_banner 这一处不在范围内
------------------------------
init/version.c 下面还有个
    const char linux_banner[] = "Linux version " UTS_RELEASE " (" ...
它是编译期拼进 .rodata 的常量，dmesg 开头那行 Linux version 5.4.302-...
就是它。要改得连 UTS_RELEASE 一起动，而那会打掉 vermagic。
所以 dmesg 里仍然显示真实版本，这是刻意的，留着排查时能分辨编的哪一版。

幂等：命中 KSU_FIXED_UTSNAME 标记则跳过。
"""

import io
import os
import re
import sys

RELEASE = "5.4.233-qgki-gef02e3e868c2"
VERSION = "#1 SMP PREEMPT Thu Apr 25 09:57:23 UTC 2024"
MARK = "KSU_FIXED_UTSNAME"


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    p = os.path.join(root, "init", "version.c")
    if not os.path.isfile(p):
        print("  ERROR: 缺 %s" % p)
        return 1

    s = io.open(p, "r", encoding="utf-8", errors="surrogateescape").read()

    if MARK in s:
        print("  init/version.c 已是目标形态，跳过")
        return 0

    if "init_uts_ns" not in s:
        print("  ERROR: init/version.c 里找不到 init_uts_ns")
        return 1

    # .release	= UTS_RELEASE,   （真实树是 TAB 对齐）
    s, n1 = re.subn(
        r"\.release(\s*)=(\s*)UTS_RELEASE(\s*),",
        lambda m: '.release%s=%s"%s",%s/* %s */'
        % (m.group(1), m.group(2), RELEASE, m.group(3), MARK),
        s,
        count=1,
    )
    if n1 == 0:
        print("  ERROR: init_uts_ns 的 .release 没匹配到")
        print("  以下是 init_uts_ns 附近的实际内容，据此调整匹配：")
        idx = s.find("init_uts_ns")
        print(s[max(0, idx - 80):idx + 500])
        return 1

    s, n2 = re.subn(
        r"\.version(\s*)=(\s*)UTS_VERSION(\s*),",
        lambda m: '.version%s=%s"%s",%s/* %s */'
        % (m.group(1), m.group(2), VERSION, m.group(3), MARK),
        s,
        count=1,
    )
    if n2 == 0:
        print("  ERROR: init_uts_ns 的 .version 没匹配到")
        print("  以下是 init_uts_ns 附近的实际内容，据此调整匹配：")
        idx = s.find("init_uts_ns")
        print(s[max(0, idx - 80):idx + 500])
        return 1

    # 断言：sysname / nodename / machine / domainname 四个字段必须还是宏，
    # 只允许 release 和 version 被换掉。
    for keep in (".sysname", ".nodename", ".machine", ".domainname"):
        if keep not in s:
            print("  ERROR: %s 字段丢了，替换逻辑动到了不该动的地方" % keep)
            return 1

    io.open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)
    print("  init/version.c: init_uts_ns.release / .version 已钉死")
    print("  release = %s" % RELEASE)
    print("  version = %s" % VERSION)
    print("  UTS_RELEASE / UTS_VERSION 宏未改动，vermagic 不受影响")
    return 0


if __name__ == "__main__":
    sys.exit(main())