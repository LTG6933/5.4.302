#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_kpm_builtin_macro.py —— 给内置构建补上 CONFIG_KPM=1。

问题
----
kernel/extension/kpm.c 的两个入口都靠 C 宏 CONFIG_KPM 分流：

    int ksu_extension_kpm_get(u32 id, u64 *value)
    {
    #ifdef CONFIG_KPM
        *value = sukisu_kpm_bridge(SUKISU_KPM_PROBE, ...) == SUKISU_KPM_ABI_VERSION;
    #else
        *value = 0;
    #endif
    }

    int ksu_extension_kpm_io(u32 id, void __user *raw)
    {
    #ifdef CONFIG_KPM
        return do_kpm(raw);
    #else
        pr_warn_once("extension/kpm: IO disabled: rebuild SukiSU with CONFIG_KPM=y\\n");
        return -EOPNOTSUPP;
    #endif
    }

而这个宏只在 kernel/Kbuild 里这一处定义：

    ifdef KBUILD_EXTMOD
    ifeq ($(CONFIG_KPM),y)
    ccflags-y += -DCONFIG_KPM=1
    endif
    ...
    endif

KBUILD_EXTMOD 只有把 KSU 编成外部 .ko 时才非空。我们是
CONFIG_KSU=y 编进 vmlinux，这一支永远不执行，所以：

  - get 恒返回 0（界面显示「不支持」）
  - io 恒返回 -EOPNOTSUPP（ksud 报 os error 95）

而同一文件下面那个 ifeq ($(CONFIG_KPM),y) 块确实编了
extension/kpm/kpm.o、compact.o、super_access.o（bridge 和符号导出都在），
只是漏了给它们定义宏。

处置
----
在那个 ifeq 块里补一行 ccflags-y += -DCONFIG_KPM=1。
补上之后 get 才会真的去探测 bridge，行为与 LKM 构建一致。

补充说明：bridge 走 KernelPatch 的 ABI v2，靠 hook __arm64_sys_truncate
做传输端点。那头的接收者是 kpm-lkm 模块，不在本仓库内。
所以补完这个宏，KPM 是否 Available 取决于是否加载了 kpm-lkm；
没加载时 get 返回 0 属于正确行为，不是本补丁的缺陷。

幂等：命中 KSU_KPM_BUILTIN_MACRO 标记则跳过。

用法: python3 fix_kpm_builtin_macro.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_KPM_BUILTIN_MACRO'
KBUILD = 'drivers/kernelsu/Kbuild'

ANCHOR = 'kernelsu-objs += extension/kpm/super_access.o\n'

ADD = (
    '# %s\n'
    '# 内置构建（CONFIG_KSU=y）下 KBUILD_EXTMOD 为空，上面那段\n'
    '# -DCONFIG_KPM=1 不会执行，extension/kpm.c 的两个入口会落到 no-op：\n'
    '# get 恒 0、io 返回 -EOPNOTSUPP（ksud 报 os error 95）。\n'
    '# 这里给内置模式补上同一个宏。\n'
    'ccflags-y += -DCONFIG_KPM=1\n'
) % MARK


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2

    root = sys.argv[1]
    p = os.path.join(root, KBUILD)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1

    with io.open(p, encoding='utf-8') as f:
        s = f.read()

    if MARK in s:
        print('%s: 已打过，跳过' % KBUILD)
        return 0

    n = s.count(ANCHOR)
    if n != 1:
        print('ERROR: 锚点出现 %d 次（期望 1），拒绝改写' % n)
        return 1

    s = s.replace(ANCHOR, ANCHOR + ADD, 1)

    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)

    print('%s: 已给内置 KPM 补 -DCONFIG_KPM=1' % KBUILD)
    return 0


if __name__ == '__main__':
    sys.exit(main())