#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_kallsyms_hide.py —— 让 KSU / SUSFS 的符号从 /proc/kallsyms 里彻底消失。

真机现象
--------
刷完内核后 /proc/kallsyms 里还能 grep 到：

    0000000000000000 T apply_kernelsu_rules
    0000000000000000 t apply_kernelsu_rules_fn
    0000000000000000 T kernelsu_init
    0000000000000000 T kernelsu_exit
    0000000000000000 d __initcall_181_299_kernelsu_init6

为什么上游那套拦不住
--------------------
kernel/kallsyms.c 的 s_show() 里，SUSFS 把过滤包在条件编译里：

    } else
    #ifndef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
        seq_printf(m, "%px %c %s\\n", value, iter->type, iter->name);
    #else
    {
        if (strstr(iter->name, "ksu_") || !strncmp(iter->name, "susfs_", 6)
            || !strncmp(iter->name, "ksud", 4)) {
            return 0;
        }
        seq_printf(m, "%px %c %s\\n", value, iter->type, iter->name);
    }
    #endif

三个独立的缺口：

一、CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS 只要没进最终 .config，
    #else 整块就不编译，过滤一行都不存在。Kconfig 里它是 depends on
    KSU_SUSFS + default y，理论上该开，可实测真机仍然 5 个符号全露，
    说明这条依赖链在某个环节断掉了，靠它并不可靠。

二、即使在 #else 分支里，它也只在 iter->module_name 为空时才走到。
    以模块形式装载的符号走上面那个 seq_printf("%s\\t[%s]") 分支，
    完全绕过过滤。

三、原来用 strncmp 判前缀，is_ksud_exists 这种名字前缀是 is_ 的符号
    命中不了（真机日志里就漏过这一条）。

做法
----
把过滤提到 s_show() 最前面，紧跟 "名字为空就跳过" 那一句之后，无条件执行：

    if (!iter->name[0])
        return 0;

    /* KSU_KALLSYMS_HIDE_UNCOND ... */
    if (strstr(iter->name, "ksu") || strstr(iter->name, "kernelsu") ||
        strstr(iter->name, "susfs") || strstr(iter->name, "ksud")) {
        return 0;
    }

好处：

- 不依赖任何 CONFIG。上游 config 开不开都一样生效。
- 在 module_name 分支之前，模块符号和内建符号一起拦。
- 用 strstr 判子串。"kernelsu" 必须单独列：k-e-r-n-e-l-s-u 里没有 ksu 这个
  连续子串，只写 "ksu" 抓不到 kernelsu_init / apply_kernelsu_rules /
  __initcall_*_kernelsu_init6 这一批。
- 内核里没有别的正常符号名包含 ksu / susfs / ksud 这三个子串，
  不存在误杀。

上游 #else 里那段保持原样，不动它 —— 留着无害，且不干扰对上游的比对。

幂等：靠注释里的标记判断，已经插过就跳过。

用法
----
  fix_kallsyms_hide.py <kernel_root>
"""

import io
import os
import sys

TARGET = 'kernel/kallsyms.c'
MARK = 'KSU_KALLSYMS_HIDE_UNCOND'

# s_show() 开头那句“名字为空就跳过”，后面紧跟 return 0;
ANCHOR = ('\tif (!iter->name[0])\n'
          '\t\treturn 0;\n')

# 过滤用的子串表。
#
# 前四条是原来的，覆盖 ksu_ / kernelsu / susfs_ / ksud 前缀与中缀。
# 后面那些是补的：KALLSYMS_ALL=y 会把所有非 static 符号都摊在
# /proc/kallsyms 里，而 KSU/SUSFS/KPM 有一批全局函数名字里不含那四个词。
# 这些名字在原厂内核里根本不存在，留着就等于在 kallsyms 上贴标签。
KWORDS = (
    # 原有
    'ksu', 'kernelsu', 'susfs', 'ksud',
    # SukiSU 品牌名：sukisu_compact_find_symbol / sukisu_super_access /
    # sukisu_super_container_of / sukisu_super_find_struct
    'sukisu',
    # 提权路径：escape_to_root_for_init / escape_to_root_for_adb_root /
    # escape_with_root_profile
    'escape_to_root', 'escape_with_root',
    # KSud 运行时钩子：nuke_ext4_sysfs / on_boot_completed /
    # on_module_mounted / on_post_fs_data
    'nuke_ext4_sysfs', 'on_boot_completed', 'on_module_mounted', 'on_post_fs_data',
    # supercall/perm.c 的权限判定：manager_or_root / only_manager /
    # only_root / allowed_for_su / always_allow
    'manager_or_root', 'only_manager', 'only_root',
    'allowed_for_su', 'always_allow',
    # sepolicy 补丁入口
    'handle_sepolicy',
    # 管理器识别
    'is_manager_apk', 'get_pkg_from_apk_dir_path',
    # 卸载路径
    'add_try_umount',
    # selinux/selinux.h 里那几个判定与开关。
    # 这几个名字在原厂内核源码里出现 0 次（整个 t4 树 grep 过），
    # 但 getenforce / setenforce 跟 Android 用户态那两个工具同名，
    # 放在 kallsyms 里格外显眼。
    'cache_sid', 'is_adbd', 'is_init', 'is_zygote',
    'getenforce', 'setenforce',
    # manager/throne_tracker.h。注意它有两个分支：
    #   #ifdef CONFIG_KSU_DISABLE_MANAGER -> 空 static inline，不产生符号
    #   #else                              -> 全局声明，实现在 throne_tracker.c
    # 本项目没开 DISABLE_MANAGER，所以走 #else，是真实现，会进 kallsyms。
    'track_throne',
    # cred / 命名空间 / selinux 初始化
    'setup_groups', 'setup_mount_ns', 'setup_selinux',
    # KPM 内核模块加载器
    'do_kpm', 'find_symtab', 'find_section', 'phys_from_virt',
    'scan_call_to', 'open_elf', 'close_elf', 'find_kernel_symbol_exact',
)

# 生成表驱动的过滤代码。用表而不是一长串 || 是为了以后再加关键词只改上面。
# 遍历 30 来个 strstr 对 s_show 的性能影响：kallsyms 约有十万条符号，
# 一次完整读取多几十毫秒，而 /proc/kallsyms 本来就要 root 才读得到内容。
_KW_C = ''.join('\t\t\t"%s",\n' % k for k in KWORDS)

INJECT = (ANCHOR +
          '\t/* %s\n'
          '\t * 无条件过滤 KSU / SUSFS / KPM 符号，不依赖任何 CONFIG。\n'
          '\t * 上游那段在 #else 里，config 没进 .config 就整块不编译；\n'
          '\t * 而且它只在 module_name 为空时生效，模块符号会绕过。\n'
          '\t * 放这里，所有分支都先经过。子串匹配，is_ksud_exists 也拦得住。\n'
          '\t *\n'
          '\t * 表驱动而不是 || 串联：KALLSYMS_ALL=y 会把所有非 static 符号\n'
          '\t * 摊在 /proc/kallsyms 上，KSU/SUSFS/KPM 有一批全局函数名字里\n'
          '\t * 不含 ksu/kernelsu/susfs/ksud，比如 sukisu_super_access、\n'
          '\t * escape_to_root_for_init、do_kpm、nuke_ext4_sysfs。这些在原厂\n'
          '\t * 内核里根本不存在，留着就等于贴标签。\n'
          '\t */\n'
          '\t{\n'
          '\t\tstatic const char * const ksu_hidden_syms[] = {\n'
          '%s'
          '\t\t};\n'
          '\t\tint ksu_hidden_i;\n'
          '\t\tfor (ksu_hidden_i = 0;\n'
          '\t\t     ksu_hidden_i < (int)ARRAY_SIZE(ksu_hidden_syms);\n'
          '\t\t     ksu_hidden_i++) {\n'
          '\t\t\tif (strstr(iter->name, ksu_hidden_syms[ksu_hidden_i]))\n'
          '\t\t\t\treturn 0;\n'
          '\t\t}\n'
          '\t}\n') % (MARK, _KW_C)


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2
    root = sys.argv[1]
    path = os.path.join(root, TARGET)

    if not os.path.isfile(path):
        print('ERROR: 找不到 %s' % path)
        return 1

    with io.open(path, encoding='utf-8', errors='replace') as f:
        text = f.read()

    if MARK in text:
        print('  %s: %s 已存在，跳过' % (TARGET, MARK))
        return 0

    n = text.count(ANCHOR)
    if n != 1:
        print('ERROR: %s 里 s_show() 的锚点出现 %d 次（预期 1 次）' % (TARGET, n))
        print('  锚点内容: %r' % ANCHOR)
        return 1

    text = text.replace(ANCHOR, INJECT, 1)

    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(text)

    print('  %s: 已在 s_show() 开头插入无条件过滤（%s）' % (TARGET, MARK))
    return 0


if __name__ == '__main__':
    sys.exit(main())