#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
固定 /proc/version 与 /proc/sys/kernel/{osrelease,version} 的显示值，
一个字都不碰 init_uts_ns。

背景（#166 实测结论）
----------------------
之前那版改的是 init/version.c 里的 init_uts_ns：

    .release = UTS_RELEASE   →   .release = "5.4.233-qgki-gef02e3e868c2"
    .version = UTS_VERSION   →   .version = "#1 SMP PREEMPT ..."

编译能过，Image 也出得来，但刷进去卡开机第一屏，
不重启也不 panic —— 说明内核活着，是 userspace 卡住了。

原因：init_uts_ns 不是「给用户看的字符串」，它是内核全局的 uname 数据源。
改掉它之后，vendor 那批 .ko 在 init 里用 utsname()->release 读到的版本
变成假的 5.4.233-qgki-gef02e3e868c2，和它们编译时的
5.4.302-11509ce9-g62792d2b61f7 对不上，模块直接拒绝初始化。
驱动起不来，就是卡第一屏。

所以这一版换成三个出口分别处理，全部只动「显示」，不动数据源：

    出口                          改法
    uname() 系统调用              SUSFS 的 my_uname hook（susfs builtin 已经在做）
    /proc/version                 fs/proc/version.c 里两个实参换成字面量
    /proc/sys/kernel/osrelease    保持真实值（下面说明为什么不改）
    /proc/sys/kernel/version      保持真实值

init_uts_ns 保持原样，内核内部和 vendor 模块读到的仍是真实版本。
uname 命令和 /proc 那几个文件显示固定值。
两套值各走各的路，互不干扰。

为什么不改 kernel/utsname_sysctl.c
----------------------------------
那个文件的 uts_kern_table 里 .data 不能换成别的地址。它的读取路径是：

    static void *get_uts(struct ctl_table *table)
    {
            char *which = table->data;
            struct uts_namespace *uts_ns = current->nsproxy->uts_ns;
            which = (which - (char *)&init_uts_ns) + (char *)uts_ns;
            return which;
    }

它把 .data 相对 &init_uts_ns 的偏移量，加到当前 uts namespace 的地址上。
一旦 .data 指向独立数组，这个偏移就没有意义，算出的地址落在无关内存里，
紧接着 memcpy(tmp_data, get_uts(table), 65) 就是越界读，开机路径直接崩。

所以那两个 .data 必须原样指向 init_uts_ns.name.*。
代价是 /proc/sys/kernel/osrelease 和 version 显示真实值，
这两个文件平时没人查，uname 命令和 /proc/version 都是固定值，够用。

改哪些文件
----------
    fs/proc/version.c           两个实参改字面量

init/version.c 和 kernel/utsname_sysctl.c 完全不动。

如果树里还是上一版的改法（init_uts_ns 被换成字面量），
本脚本会先把它恢复成宏。

用法: python3 patch_proc_version.py <kernel_root>
退出码: 0 成功, 1 失败
"""

import io
import os
import re
import sys

RELEASE = '5.4.233-qgki-gef02e3e868c2'
VERSION = '#1 SMP PREEMPT Thu Apr 25 09:57:23 UTC 2024'

MARK_PROC = 'KSU_FIXED_PROC_VERSION'
MARK_REVERT = 'KSU_UTS_REVERTED'

PROC_CANDIDATES = ['fs/proc/version.c', 'proc/version.c']
INIT_CANDIDATES = ['init/version.c', 'version.c']


def find(root, cands):
    for c in cands:
        p = os.path.join(root, c)
        if os.path.isfile(p):
            return p
    return None


def revert_init_uts_ns(root):
    """把上一版改过的 init_uts_ns 恢复成宏。没改过就什么都不做。"""
    p = find(root, INIT_CANDIDATES)
    if not p:
        print('  WARN: 找不到 init/version.c，跳过恢复')
        return 0
    s = io.open(p, 'r', encoding='utf-8', errors='surrogateescape').read()
    if RELEASE not in s and VERSION not in s:
        print('  init/version.c: 本来就是宏，无需恢复')
        return 0
    n1 = n2 = 0
    s, n1 = re.subn(
        r'\.release(\s*)=(\s*)"%s"(\s*),' % re.escape(RELEASE),
        lambda m: '.release%s=%sUTS_RELEASE,%s/* %s */' % (m.group(1), m.group(2), m.group(3), MARK_REVERT),
        s, count=1)
    s, n2 = re.subn(
        r'\.version(\s*)=(\s*)"%s"(\s*),' % re.escape(VERSION),
        lambda m: '.version%s=%sUTS_VERSION,%s/* %s */' % (m.group(1), m.group(2), m.group(3), MARK_REVERT),
        s, count=1)
    if n1 == 0 and n2 == 0:
        print('  WARN: init/version.c 里没找到上一版写入的字面量，原样保留')
        return 0
    io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('  init/version.c: init_uts_ns 已恢复为 UTS_RELEASE / UTS_VERSION（改了 %d + %d 处）' % (n1, n2))
    print('    init_uts_ns 是内核全局 uname 数据源，vendor 模块在 init 里读它判断版本。')
    print('    改掉它，模块读到的版本和编译时不符，会拒绝初始化，表现是卡第一屏。')
    return 0


def patch_proc_version(root):
    p = find(root, PROC_CANDIDATES)
    if not p:
        print('  ERROR: 找不到 fs/proc/version.c')
        return 1
    s = io.open(p, 'r', encoding='utf-8', errors='surrogateescape').read()
    if MARK_PROC in s:
        print('  fs/proc/version.c: 已是目标形态，跳过')
        return 0
    # 策略 1：整条 seq_printf 精确匹配（最干净）
    old = re.search(
        r'seq_printf\(m,\s*linux_proc_banner,\s*utsname\(\)->sysname,\s*utsname\(\)->release,\s*utsname\(\)->version\);',
        s)
    if old:
        new = ('seq_printf(m, linux_proc_banner,\n'
               '\t\tutsname()->sysname,\n'
               '\t\t"%s",\t/* %s */\n'
               '\t\t"%s");\t/* %s */' % (RELEASE, MARK_PROC, VERSION, MARK_PROC))
        s = s[:old.start()] + new + s[old.end():]
        io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
        print('  fs/proc/version.c: /proc/version 的 release / version 两个实参改成字面量')
        print('    utsname() 本身没动，内核内部读到的仍是真实版本')
        return 0

    # 策略 2：找不到整条就退化为「只换两个实参」
    # 这样即使 odin 树里这段被改过写法（多空格、换行位置、加注释），也能命中。
    n1 = n2 = 0
    s, n1 = re.subn(r'utsname\(\)\s*->\s*release',
                    '"%s"\t/* %s */' % (RELEASE, MARK_PROC), s, count=1)
    s, n2 = re.subn(r'utsname\(\)\s*->\s*version',
                    '"%s"\t/* %s */' % (VERSION, MARK_PROC), s, count=1)
    if n1 and n2:
        io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
        print('  fs/proc/version.c: 用退化策略替换了两个实参（各 %d 处）' % max(n1, n2))
        print('    这段写法与 GKI 标准形态不同，已按 utsname()->release / ->version 定位')
        return 0

    # 两条都不中：把实际内容打出来，方便按真实写法调整
    print('  ERROR: fs/proc/version.c 里没能定位到 release / version 实参')
    print('  两种策略都没命中，实际内容如下：')
    idx = s.find('version_proc_show')
    if idx < 0:
        print(s[:600])
    else:
        print(s[max(0, idx - 40):idx + 500])
    return 1
    new = ('seq_printf(m, linux_proc_banner,\n'
           '\t\tutsname()->sysname,\n'
           '\t\t"%s",\t/* %s */\n'
           '\t\t"%s");\t/* %s */' % (RELEASE, MARK_PROC, VERSION, MARK_PROC))
    s = s[:old.start()] + new + s[old.end():]
    io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('  fs/proc/version.c: /proc/version 的 release / version 两个实参改成字面量')
    print('    utsname() 本身没动，内核内部读到的仍是真实版本')
    return 0


MARK_BANNER = 'KSU_FIXED_BANNER'


def patch_linux_banner(root):
    """
    把 linux_banner 里的版本串也换成固定值。

    为什么这条也要改：dmesg 第一行就是 linux_banner。如果 uname 显示
    5.4.233-qgki-gef02e3e868c2，而 dmesg 第一行还是 5.4.302-11509ce9-g62792d2b61f7，
    两个值摆在一起一对，伪装立刻暴露。

    为什么改它不影响模块加载：
        linux_banner 是 init/version.c 里拼出来的**字符串常量**，
        VERMAGIC_STRING 是 include/linux/vermagic.h 里用 UTS_RELEASE **宏**拼的，
        两者来源不同。这里只换 linux_banner 的字符串字面量，
        UTS_RELEASE 宏一个字没动，vermagic 仍是
        5.4.302-11509ce9-g62792d2b61f7，vendor 模块照样能加载。

    同样不碰 init_uts_ns：它的 .release 仍然指向 UTS_RELEASE。
    """
    p = find(root, INIT_CANDIDATES)
    if not p:
        print('  WARN: 找不到 init/version.c，dmesg 第一行会显示真实版本')
        return 0
    s = io.open(p, 'r', encoding='utf-8', errors='surrogateescape').read()
    if MARK_BANNER in s:
        print('  init/version.c: linux_banner 已是固定值，跳过')
        return 0

    m = re.search(
        r'const\s+char\s+linux_banner\[\]\s*=\s*\n?\s*"Linux version "\s*UTS_RELEASE(.*?)UTS_VERSION\s*"\\n";',
        s, re.S)
    if not m:
        print('  WARN: init/version.c 里没匹配到 linux_banner 的拼接形态，保持真实版本')
        idx = s.find('linux_banner')
        if idx >= 0:
            print(s[max(0, idx - 30):idx + 260])
        return 0

    mid = m.group(1)
    replacement = ('const char linux_banner[] =\n'
                   '\t"Linux version " "%s"' % RELEASE) + mid + ('"%s" "\\n";\t/* %s */' % (VERSION, MARK_BANNER))
    s = s[:m.start()] + replacement + s[m.end():]
    io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('  init/version.c: linux_banner 已换成固定值')
    print('    UTS_RELEASE / UTS_VERSION 两个宏没动，vermagic 仍是真实值')
    return 0


MARK_SYSCTL = 'KSU_FIXED_UTSNAME_SYSCTL'
SYSCTL_CANDIDATES = ['kernel/utsname_sysctl.c', 'utsname_sysctl.c']


def patch_sysctl_display(root):
    """
    /proc/sys/kernel/osrelease 和 version 的显示伪装。

    不能改 uts_kern_table 里的 .data。那个文件的 get_uts() 是这样做地址换算的：

        which = table->data;
        uts_ns = current->nsproxy->uts_ns;
        which = (which - (char *)&init_uts_ns) + (char *)uts_ns;
        return which;

    它把 .data 相对 &init_uts_ns 的偏移量加到当前 namespace 上。
    .data 一旦换成独立数组，偏移就没意义，算出的地址落在无关内存里，
    紧接着 memcpy(tmp_data, get_uts(table), 65) 就是越界读，开机路径直接崩。

    正确的位置在 proc_do_uts_string() 里：它已经把 get_uts() 的结果
    memcpy 到本地 tmp_data，之后才交给 proc_dostring()。
    在 up_read(&uts_sem) 和 proc_dostring() 之间插一段判断，
    读的时候把 tmp_data 覆盖掉。get_uts() 照常调用，地址换算不变。

    只处理 !write，写路径完全不动，init 往 panic_on_oops 之类写值不受影响。
    """
    p = find(root, SYSCTL_CANDIDATES)
    if not p:
        print('  WARN: 找不到 kernel/utsname_sysctl.c，osrelease/version 会显示真实值')
        return 0
    s = io.open(p, 'r', encoding='utf-8', errors='surrogateescape').read()
    if MARK_SYSCTL in s:
        print('  kernel/utsname_sysctl.c: 已是目标形态，跳过')
        return 0

    old = ('\tdown_read(&uts_sem);\n'
           '\tmemcpy(tmp_data, get_uts(table), sizeof(tmp_data));\n'
           '\tup_read(&uts_sem);\n'
           '\tr = proc_dostring(&uts_table, write, buffer, lenp, ppos);')
    if old not in s:
        print('  ERROR: utsname_sysctl.c 里没匹配到 proc_do_uts_string 的读取段')
        idx = s.find('proc_do_uts_string')
        print(s[max(0, idx - 40):idx + 700])
        return 1

    inject = ('\tdown_read(&uts_sem);\n'
              '\tmemcpy(tmp_data, get_uts(table), sizeof(tmp_data));\n'
              '\tup_read(&uts_sem);\n'
              '\t/* %s\n'
              '\t * 只在读路径替换显示内容。get_uts() 已经在上面正常调用过，\n'
              '\t * 它依赖 .data 相对 &init_uts_ns 的偏移量来定位字段，\n'
              '\t * 这里不动 .data、不动 init_uts_ns，只覆盖拷出来的副本。\n'
              '\t * 写路径（init 往这些文件写值的场景）一律放过。\n'
              '\t */\n'
              '\tif (!write) {\n'
              '\t\tif (table->procname) {\n'
              '\t\t\tif (!strcmp(table->procname, "osrelease"))\n'
              '\t\t\t\tstrscpy(tmp_data, "%s", sizeof(tmp_data));\n'
              '\t\t\telse if (!strcmp(table->procname, "version"))\n'
              '\t\t\t\tstrscpy(tmp_data, "%s", sizeof(tmp_data));\n'
              '\t\t}\n'
              '\t}\n'
              '\tr = proc_dostring(&uts_table, write, buffer, lenp, ppos);') % (
                  MARK_SYSCTL, RELEASE, VERSION)

    s = s.replace(old, inject, 1)

    # strcmp / strscpy 需要 <linux/string.h>。这个文件原本没有直接包含它，
    # 靠其他头文件间接带进来不够稳，显式补一行。
    if '#include <linux/string.h>' not in s:
        a = '#include <linux/uts.h>'
        if a in s:
            s = s.replace(a, a + '\n#include <linux/string.h>', 1)
        else:
            a2 = '#include <linux/utsname.h>'
            s = s.replace(a2, a2 + '\n#include <linux/string.h>', 1)

    io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('  kernel/utsname_sysctl.c: osrelease / version 的读路径已伪装')
    print('    get_uts() 照常调用，.data 与 init_uts_ns 都没动')
    return 0


def main():
    if len(sys.argv) < 2:
        print('用法: python3 patch_proc_version.py <kernel_root>')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: %s 不是目录' % root)
        return 2

    print('=== 1) 先把上一版对 init_uts_ns 的改动撤掉 ===')
    rc = revert_init_uts_ns(root)
    if rc:
        return rc

    print('=== 2) /proc/version ===')
    rc = patch_proc_version(root)
    if rc:
        return rc

    print('=== 3) /proc/sys/kernel/osrelease 与 version 的显示 ===')
    rc = patch_sysctl_display(root)
    if rc:
        return rc

    print('=== 4) dmesg 第一行的 linux_banner ===')
    rc = patch_linux_banner(root)
    if rc:
        return rc

    print()
    print('  显示值: release = %s' % RELEASE)
    print('  显示值: version = %s' % VERSION)
    print('  init_uts_ns 未改动，vendor 模块在 init 里读到的仍是真实 '
          '5.4.302-11509ce9-g62792d2b61f7')
    print('  uname 命令由 SUSFS 的 my_uname hook 负责，与本脚本无关')
    return 0


if __name__ == '__main__':
    sys.exit(main())