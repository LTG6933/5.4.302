#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_reboot_magic.py —— 补上 ksud 走的 reboot(2) 通道。

问题
----
ksud 的 SuSFS 调用不是 prctl，而是：

    syscall(SYS_reboot, KSU_INSTALL_MAGIC1 /*0xDEADBEEF*/,
                       SUSFS_MAGIC        /*0xFAFAFAFA*/,
                       cmd_id, &payload)

依据 SukiSU 源码 userspace/ksud/src/susfs/abi/syscall.rs。

而 Nova 3.x 的 reboot 入口（kernel/supercall/supercall.c:reboot_handler_pre）只认：

    if (magic1 == KSU_INSTALL_MAGIC1 && magic2 == KSU_INSTALL_MAGIC2)

KSU_INSTALL_MAGIC2 是 0xCAFEBABE，与 0xFAFAFAFA 不等。所以 ksud 的每次
SuSFS 调用都在这里被忽略，内核回落到真正的 reboot 实现，因 magic 无效返回
-EINVAL，payload 完全没有被填充。ksud 读回 payload.err，得到初始哨兵
ERR_CMD_NOT_SUPPORTED，于是 status 永远返回 "unsupport"。

后果：管理器 SuSFS 界面一直显示不支持，与桩模块、/proc/modules 全都无关。

处置
----
1) 在 syscall_event_bridge.c 追加独立的 susfs_dispatch_cmd()，与 prctl 那条
   路径共用同一批 susfs_* 处理函数，但保持为独立函数，不动已验证的 prctl 入口。
2) 在 syscall_event_bridge.h 里声明它。
3) 在 supercall.c 的 reboot_handler_pre 里，magic2 == SUSFS_MAGIC 时调用它。

安全性
------
ksud 忽略 syscall 返回值，只读 payload.err。所以这里只管把 payload 填好。
reboot 随后继续执行，因 magic1 不是有效 LINUX_REBOOT_CMD_* 而返回 -EINVAL，
不会触发任何重启动作。

幂等：命中 KSU_SUSFS_REBOOT_MAGIC 标记则跳过。

用法:
  python3 fix_susfs_reboot_magic.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SUSFS_REBOOT_MAGIC'

BRIDGE_C = 'drivers/kernelsu/hook/syscall_event_bridge.c'
BRIDGE_H = 'drivers/kernelsu/hook/syscall_event_bridge.h'
SUPERCALL_C = 'drivers/kernelsu/supercall/supercall.c'

DISPATCH = r'''
/* ==== KSU_SUSFS_REBOOT_MAGIC ====
 * ksud 的 SuSFS 调用走 reboot(2): reboot(0xDEADBEEF, 0xFAFAFAFA, cmd, arg)。
 * Nova 的 reboot kprobe 只认 0xCAFEBABE，这条路径上的命令全部被丢掉。
 * 这里提供一个独立的分发器，由 reboot_handler_pre 在 magic2 命中时调用。
 * 与 prctl 那条路径共用同一批 susfs_* 处理函数，两者互不干扰。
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

int __nocfi susfs_dispatch_cmd(unsigned long cmd, void __user *arg)
{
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

DECL = r'''
/* KSU_SUSFS_REBOOT_MAGIC */
#ifdef CONFIG_KSU_SUSFS
int susfs_dispatch_cmd(unsigned long cmd, void __user *arg);
#endif
'''

SUPERCALL_PATCH = r'''
#ifdef CONFIG_KSU_SUSFS
	/* KSU_SUSFS_REBOOT_MAGIC
	 * ksud 走 reboot(KSU_INSTALL_MAGIC1, SUSFS_MAGIC, cmd, payload)。
	 * Nova 原本只处理 magic2 == 0xCAFEBABE，这条分支下命令全被丢弃。
	 * ksud 忽略 syscall 返回值，只读 payload.err，所以这里负责把 payload 填好；
	 * reboot 随后因 magic1 不是有效命令返回 -EINVAL，不会真的重启。
	 */
	if (magic1 == KSU_INSTALL_MAGIC1 && magic2 == (int)SUSFS_MAGIC) {
		unsigned long s_cmd = PT_REGS_PARM3(real_regs);
		void __user *s_arg = (void __user *)PT_REGS_SYSCALL_PARM4(real_regs);
		int s_ret = susfs_dispatch_cmd(s_cmd, s_arg);

		if (s_ret)
			pr_debug("susfs reboot cmd 0x%lx err %d\n", s_cmd, s_ret);
	}
#endif
'''


def read(p):
    with io.open(p, encoding='utf-8') as f:
        return f.read()


def write(p, s):
    with io.open(p, 'w', encoding='utf-8') as f:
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
    if 'KSU_SUSFS_PRCTL_DISPATCH' not in s:
        print('ERROR: %s 里还没有 prctl 分发器，先跑 fix_susfs_prctl_dispatch.py' % BRIDGE_C)
        return 1
    s = s.rstrip('\n') + '\n' + DISPATCH
    write(p, s)
    print('%s: 已追加 reboot 分发器（17 个命令）' % BRIDGE_C)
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
    guard_end = '#endif // __KSU_H_SYSCALL_EVENT_BRIDGE'
    if s.count(guard_end) != 1:
        print('ERROR: %s 里找不到唯一的 include guard 结尾，拒绝改写' % p)
        return 1
    s = s.replace(guard_end, DECL.strip('\n') + '\n\n' + guard_end, 1)
    write(p, s)
    print('%s: 已加声明（guard 内）' % BRIDGE_H)
    return 0


def patch_supercall(root):
    p = os.path.join(root, SUPERCALL_C)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % SUPERCALL_C)
        return 0

    if '#include <linux/susfs_def.h>' not in s:
        anchor = '#include <linux/version.h>\n'
        if s.count(anchor) != 1:
            print('ERROR: include 锚点出现 %d 次（期望 1）' % s.count(anchor))
            return 1
        decl = ('\n#ifdef CONFIG_KSU_SUSFS\n'
                '#include <linux/susfs_def.h>\n'
                '/* KSU_SUSFS_REBOOT_MAGIC */\n'
                'extern int susfs_dispatch_cmd(unsigned long cmd, void __user *arg);\n'
                '#endif\n')
        s = s.replace(anchor, anchor + decl, 1)
        print('%s: 已补 susfs_def.h 与 dispatch 声明' % SUPERCALL_C)

    anchor2 = '''        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("install fd add task_work failed\\n");
        }
    }

    return 0;
}'''
    n = s.count(anchor2)
    if n != 1:
        print('ERROR: reboot_handler_pre 锚点出现 %d 次（期望 1），拒绝改写' % n)
        return 1
    repl = '''        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("install fd add task_work failed\\n");
        }
    }
''' + SUPERCALL_PATCH + '''
    return 0;
}'''
    s = s.replace(anchor2, repl, 1)
    write(p, s)
    print('%s: 已在 reboot 入口接上 SUSFS 分发' % SUPERCALL_C)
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
    return patch_supercall(root)


if __name__ == '__main__':
    sys.exit(main())
