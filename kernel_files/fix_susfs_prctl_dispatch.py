#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_prctl_dispatch.py —— 把 SUSFS 2.4.0 的 prctl 入口接到 Nova 3.x 上。

问题
----
SUSFS 2.4.0 的 fs/susfs.c 只提供 16 个处理函数，形如：

    void susfs_add_sus_path(void __user **user_info);

本身没有任何分发器。命令号定义在 include/linux/susfs_def.h：

    #define SUSFS_MAGIC 0xFAFAFAFA
    #define CMD_SUSFS_ADD_SUS_PATH 0x55550
    ...

ksud 通过 prctl(SUSFS_MAGIC, cmd, arg) 调用内核。老版 KernelSU 在
kernel/ksu.c 的 prctl 钩子里有 switch(cmd) 分发。

而 Nova 3.0.0 把 SUSFS 改成 LKM 模型，内核侧只剩一个空的 extension
stub（dmesg 里那句 "registered handler for susfs"），prctl 分发器整个
没有。后果：

  - susfs_init() 从来不被调用，dmesg 看不到 "susfs is initialized"
  - ksud 每条 susfs 命令都进不了内核，管理器判定 SUSFS 不支持

处置
----
1) 在 kernel/hook/syscall_event_bridge.c 末尾追加 ksu_hook_susfs_prctl()，
   非 SUSFS_MAGIC 的 prctl 原样回退到 ksu_syscall_table[orig_nr](regs)，
   不干扰系统正常 prctl。
2) 在 kernel/hook/syscall_event_bridge.h 里声明该函数。
3) 在 kernel/core/init.c 的 kernelsu_init() 收尾处调用 susfs_init()
   并注册 __NR_prctl 钩子。

Nova 的 marked 判定是 uid==0 && is_task_ksu_domain()，ksud 运行在
u:r:ksu:s0 且 uid 0，正好落在拦截范围内；普通 app 不受影响。

幂等：命中 KSU_SUSFS_PRCTL_DISPATCH 标记则跳过。

用法:
  python3 fix_susfs_prctl_dispatch.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SUSFS_PRCTL_DISPATCH'

BRIDGE_C = 'drivers/kernelsu/hook/syscall_event_bridge.c'
BRIDGE_H = 'drivers/kernelsu/hook/syscall_event_bridge.h'
INIT_C = 'drivers/kernelsu/core/init.c'

DISPATCH = r'''
/* ==== KSU_SUSFS_PRCTL_DISPATCH ====
 * SUSFS 2.4.0 的命令分发器。Nova 3.x 没有 prctl 入口，这里补上。
 * 非 SUSFS_MAGIC 的 prctl 一律回退到原始 syscall 表项，不影响系统。
 */
#ifdef CONFIG_KSU_SUSFS
#include <linux/errno.h>
#include <linux/susfs_def.h>

#ifdef CONFIG_KSU_SUSFS_SUS_PATH
extern void susfs_add_sus_path(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
extern void susfs_add_sus_path_loop(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
extern void susfs_set_sus_path_uid_filter(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
extern void susfs_set_hide_sus_mnts_for_non_su_procs(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
extern void susfs_set_uname(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
extern void susfs_enable_log(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
extern void susfs_add_sus_kstat(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
extern void susfs_update_sus_kstat(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
extern void susfs_set_cmdline_or_bootconfig(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
extern void susfs_add_open_redirect(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
extern void susfs_add_sus_map(void __user **user_info);
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
extern void susfs_set_priority_uid_filter(void __user **user_info);
#endif
extern void susfs_set_avc_log_spoofing(void __user **user_info);
extern void susfs_get_enabled_features(void __user **user_info);
extern void susfs_show_variant(void __user **user_info);
extern void susfs_show_version(void __user **user_info);

long __nocfi ksu_hook_susfs_prctl(int orig_nr, const struct pt_regs *regs)
{
	unsigned long option = PT_REGS_PARM1(regs);
	unsigned long cmd = PT_REGS_PARM2(regs);
	void __user *arg = (void __user *)PT_REGS_PARM3(regs);

	if (option != SUSFS_MAGIC)
		return ksu_syscall_table[orig_nr](regs);

	switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_ADD_SUS_PATH:
		susfs_add_sus_path((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_ADD_SUS_PATH_LOOP:
		susfs_add_sus_path_loop((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
		susfs_set_sus_path_uid_filter((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
		susfs_set_hide_sus_mnts_for_non_su_procs((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	case CMD_SUSFS_SET_UNAME:
		susfs_set_uname((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	case CMD_SUSFS_ENABLE_LOG:
		susfs_enable_log((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	case CMD_SUSFS_ADD_SUS_KSTAT:
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
		susfs_add_sus_kstat((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	case CMD_SUSFS_UPDATE_SUS_KSTAT:
		susfs_update_sus_kstat((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
		susfs_set_cmdline_or_bootconfig((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	case CMD_SUSFS_ADD_OPEN_REDIRECT:
		susfs_add_open_redirect((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
	case CMD_SUSFS_ADD_SUS_MAP:
		susfs_add_sus_map((void __user **)&arg);
		break;
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
		susfs_set_priority_uid_filter((void __user **)&arg);
		break;
#endif
	case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
		susfs_set_avc_log_spoofing((void __user **)&arg);
		break;
	case CMD_SUSFS_SHOW_ENABLED_FEATURES:
		susfs_get_enabled_features((void __user **)&arg);
		break;
	case CMD_SUSFS_SHOW_VARIANT:
		susfs_show_variant((void __user **)&arg);
		break;
	case CMD_SUSFS_SHOW_VERSION:
		susfs_show_version((void __user **)&arg);
		break;
	default:
		return -EINVAL;
	}
	return 0;
}
#endif /* CONFIG_KSU_SUSFS */
'''

DECL = '''
/* KSU_SUSFS_PRCTL_DISPATCH */
#ifdef CONFIG_KSU_SUSFS
long ksu_hook_susfs_prctl(int orig_nr, const struct pt_regs *regs);
#endif
'''

INIT_CALL = '''
#ifdef CONFIG_KSU_SUSFS
    /* KSU_SUSFS_PRCTL_DISPATCH */
    {
        extern void susfs_init(void);

        susfs_init();
        if (ksu_register_syscall_hook(__NR_prctl, ksu_hook_susfs_prctl))
            pr_err("failed to register susfs prctl hook\\n");
    }
#endif
'''


def read(path):
    with io.open(path, encoding='utf-8') as f:
        return f.read()


def write(path, s):
    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(s)


def patch_bridge_c(root):
    p = os.path.join(root, BRIDGE_C)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % BRIDGE_C)
        return 0
    if 'ksu_syscall_table' not in s:
        print('ERROR: %s 里没引用 ksu_syscall_table，锚点不对' % p)
        return 1
    s = s.rstrip('\n') + '\n' + DISPATCH
    write(p, s)
    print('%s: 已追加 prctl 分发器（17 个命令）' % BRIDGE_C)
    return 0


def patch_bridge_h(root):
    p = os.path.join(root, BRIDGE_H)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % BRIDGE_H)
        return 0
    # 必须插在 include guard 的 #endif 之前，否则声明落在 guard 外
    guard_end = '#endif // __KSU_H_SYSCALL_EVENT_BRIDGE'
    if s.count(guard_end) != 1:
        print('ERROR: %s 里找不到唯一的 include guard 结尾，拒绝改写' % p)
        return 1
    s = s.replace(guard_end, DECL.strip('\n') + '\n\n' + guard_end, 1)
    write(p, s)
    print('%s: 已加声明（guard 内）' % BRIDGE_H)
    return 0


def patch_init(root):
    p = os.path.join(root, INIT_C)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    s = read(p)
    if MARK in s and 'susfs_init();' in s:
        print('%s: 已打过，跳过' % INIT_C)
        return 0

    # __NR_prctl 需要 asm/unistd.h；init.c 原本没有这个头
    inc_anchor = '#include "hook/syscall_hook.h"\n'
    if '#include <asm/unistd.h>' not in s:
        if s.count(inc_anchor) != 1:
            print('ERROR: include 锚点出现 %d 次（期望 1）' % s.count(inc_anchor))
            return 1
        s = s.replace(inc_anchor,
                      inc_anchor + '#include <asm/unistd.h> /* KSU_SUSFS_PRCTL_DISPATCH */\n', 1)
        print('%s: 已补 #include <asm/unistd.h>' % INIT_C)

    # 锚点：else 分支收尾的 ksu_file_wrapper_init(); 之后的闭合括号
    anchor = '        ksu_file_wrapper_init();\n    }\n'
    n = s.count(anchor)
    if n != 1:
        print('ERROR: 锚点出现 %d 次（期望 1），拒绝改写' % n)
        return 1
    s = s.replace(anchor, '        ksu_file_wrapper_init();\n    }\n' + INIT_CALL, 1)
    write(p, s)
    print('%s: 已插入 susfs_init() 与 prctl 注册' % INIT_C)
    return 0


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2

    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: 不是目录: %s' % root)
        return 1

    rc = patch_bridge_c(root)
    if rc:
        return rc
    rc = patch_bridge_h(root)
    if rc:
        return rc
    return patch_init(root)


if __name__ == '__main__':
    sys.exit(main())