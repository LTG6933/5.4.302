#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""补 MODULE_ARCH_VERMAGIC "aarch64"，让内核 vermagic 第二段与 vendor 模块对齐。

背景
----
原移植内核下 lsmod 有一百多个模块，camera 占 10326016 B、被 27 个模块依赖；
自编内核刷进去 lsmod 只有一个表头，手动 insmod 任何 .ko 都返回
    insmod: failed to load ...: Exec format error
且 dmesg 里一条相关报错都查不到。

vendor 的 camera.ko 的 .modinfo 里是
    vermagic=5.4.302-qgki-odin-QiuChenly SMP preempt mod_unload modversions aarch64
本文件已验：ELF64、小端、ET_REL、EM_AARCH64、节表 50 项、.modinfo 存在、
this_module 节存在、__versions 节存在，文件本身没有任何问题。

kernel/module.c 的 same_magic() 在模块带 modversions 时 has_crcs 为真，
用 strcspn(amagic, " ") 跳掉 UTS_RELEASE 那一段，只比后面这一段：

  include/linux/vermagic.h
    UTS_RELEASE " "
    MODULE_VERMAGIC_SMP            <- CONFIG_SMP=y          => "SMP "
    MODULE_VERMAGIC_PREEMPT        <- CONFIG_PREEMPT=y      => "preempt "
    MODULE_VERMAGIC_MODULE_UNLOAD  <- CONFIG_MODULE_UNLOAD  => "mod_unload "
    MODULE_VERMAGIC_MODVERSIONS    <- CONFIG_MODVERSIONS    => "modversions "
    MODULE_ARCH_VERMAGIC           <- 本文件要补的这一项
    MODULE_RANDSTRUCT_PLUGIN

前四项对应的 config 在 odin_other_defconfig 里全为 y，都能拼出来。
MODULE_ARCH_VERMAGIC 在本树里只有 vermagic.h 顶部的兜底
    #ifndef MODULE_ARCH_VERMAGIC
    #define MODULE_ARCH_VERMAGIC ""
    #endif
一处实际定义都搜不到，内核 vermagic 少末尾的 aarch64，
strcmp 一失败 load_module 返回 -ENOEXEC，用户态显示 Exec format error。
这个错误名极易被误读成文件格式坏，实际是字符串差一截。

三种情形分别处理
----------------
1. 已有 #define MODULE_ARCH_VERMAGIC "aarch64"  -> 已达标，跳过
2. 已有 #define MODULE_ARCH_VERMAGIC ""（或别的值） -> 原地改写成 "aarch64"
3. 没有任何实际定义 -> 追加 #ifndef 保护块
情形 2 必须原地改写：只追加 #ifndef 块的话，前面的定义已经生效，
后面的 #ifndef 整块被预处理跳过，补丁等于没打。
"""

import io
import os
import re
import sys

MARK = 'KSU_MODULE_ARCH_VERMAGIC_AARCH64'

BLOCK = """
/* %s
 * vendor 模块的 vermagic 末尾是 "modversions aarch64"，这里的 aarch64
 * 只能来自 MODULE_ARCH_VERMAGIC。本树先前查不到实际定义，
 * vermagic.h 的兜底把这一项展开成空串，内核串比模块短一截，
 * same_magic() 的 strcmp 失败，load_module 返回 -ENOEXEC。
 */
#ifndef MODULE_ARCH_VERMAGIC
#define MODULE_ARCH_VERMAGIC "aarch64"
#endif
""" % MARK

CANDIDATES = [
    'arch/arm64/include/asm/module.h',
    'include/linux/vermagic.h',
]

# 匹配实际定义行，捕获等号右边的内容
RE_DEF = re.compile(r'^([ \t]*#[ \t]*define[ \t]+MODULE_ARCH_VERMAGIC[ \t]+)(.+?)([ \t]*(?:/\*.*?\*/)?[ \t]*)$',
                    re.M)


def patch_file(rel, root):
    p = os.path.join(root, rel)
    if not os.path.isfile(p):
        return None
    with io.open(p, encoding='utf-8', errors='replace') as f:
        s = f.read()

    m = RE_DEF.search(s)
    if m:
        cur = m.group(2).strip()
        if cur.strip('"') == 'aarch64':
            print('%s: 已是 "aarch64"，跳过' % rel)
            return 'ok-unchanged'
        # 情形 2：原地改写
        new_line = m.group(1) + '"aarch64" /* %s */' % MARK
        s2 = s[:m.start()] + new_line + s[m.end():]
        with io.open(p, 'w', encoding='utf-8') as f:
            f.write(s2)
        print('%s: 原定义 %s 改写为 "aarch64"' % (rel, cur))
        return 'ok-rewritten'

    if MARK in s:
        print('%s: 已有标记 %s，跳过' % (rel, MARK))
        return 'ok-unchanged'

    # 情形 3：追加保护块
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s.rstrip('\n') + '\n' + BLOCK)
    print('%s: 追加 MODULE_ARCH_VERMAGIC "aarch64"' % rel)
    return 'ok-appended'


def main(root='.'):
    for rel in CANDIDATES:
        r = patch_file(rel, root)
        if r:
            return 0
    sys.stderr.write('ERROR: arch/arm64/include/asm/module.h 与 '
                     'include/linux/vermagic.h 都不存在\n')
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else '.'))
