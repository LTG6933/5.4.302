#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_uname_spoof.py —— 让 CMD_SUSFS_SET_UNAME 真正改到 uname。

背景
----
dmesg 显示：

    susfs_set_uname  set spoofed release: '4.19.157-perf-g1234567'  -> ret: 0

但 uname -r 仍是真实值。原因：susfs_set_uname() 只把字符串存进 my_uname
缓冲区并打开静态分支；真正替换返回值要靠 susfs_spoof_uname() 在 newuname
路径上被调用。而 Nova 3.x 仓库里 susfs_spoof_uname 没有任何调用点：

    grep -rn "susfs_spoof_uname" kernel/   →  空

老版 KernelSU 在 ksu.c 的 newuname 钩子里调过它，Nova 改架构时去掉了。

走过的弯路（务必保留这段说明）
------------------------------
第一版把这个联动挂在 CMD_SUSFS_SET_UNAME 分支里，调用 Nova 自己的
ksu_set_spoof_version()。那一版刷上去开机第一屏就反复重启，原因是：
reboot 的 kprobe pre_handler 里抢占是关的，而 ksu_set_spoof_version()
内部 do_spoof_version() 第一件事就是 down_write(&uts_sem)，会睡眠，
于是 BUG: scheduling while atomic -> panic -> bootloop。

对比两个函数的性质：
  ksu_set_spoof_version()  down_write(&uts_sem)   会睡眠，kprobe 里禁用
  susfs_spoof_uname()      read_seqbegin/seqretry 纯自旋，任何上下文都行

所以正确落点不是 set 的那一刻，而是 newuname 的读取路径上。

做法
----
注册 __NR_newuname 的 syscall hook：先调用原始实现拿到结果，再用
copy_from_user 取回内核刚写进用户缓冲区的 struct new_utsname，
用 susfs_spoof_uname() 原地改写 release/version，最后 copy_to_user 写回。

这条路径在正常进程上下文，copy_from_user/copy_to_user 睡眠合法；
susfs_spoof_uname() 本身不睡，两层都安全。

幂等：命中 KSU_SUSFS_UNAME_SPOOF_HOOK 标记则跳过；若检测到上一版
KSU_SUSFS_UNAME_SPOOF 留下的错误改动，先原样回退再打新补丁。

用法:
  python3 fix_susfs_uname_spoof.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SUSFS_UNAME_SPOOF_HOOK'
OLD_MARK = 'KSU_SUSFS_UNAME_SPOOF'

BRIDGE_C = 'drivers/kernelsu/hook/syscall_event_bridge.c'
BRIDGE_H = 'drivers/kernelsu/hook/syscall_event_bridge.h'
INIT_C = 'drivers/kernelsu/core/init.c'

# v152 那段错误的 SET_UNAME 分支（会 down_write，kprobe 里禁用）
BAD_CASE = '''	case CMD_SUSFS_SET_UNAME: {
		char __rel[65] = {0};
		char __ver[65] = {0};

		/* KSU_SUSFS_UNAME_SPOOF
		 * susfs_set_uname() 只把值存进缓冲区，SUSFS 的替换由
		 * susfs_spoof_uname() 在 newuname 钩子里做，而 Nova 没有那个调用点。
		 * st_susfs_uname 是 release[65] + version[65] + err(int)，
		 * susfs_set_uname() 只读这块内存，所以处理完再读一次是安全的。
		 * 拿到值后交给 Nova 自己的 ksu_set_spoof_version()，它直接改写
		 * init_uts_ns，uname 立刻反映新值。
		 */
		if (arg && !copy_from_user(__rel, (void __user *)arg, 64) &&
		    !copy_from_user(__ver, (void __user *)((char __user *)arg + 65), 64)) {
			susfs_set_uname((void __user **)&arg);
			if (__rel[0] != '\\0')
				ksu_set_spoof_version(__rel, __ver[0] != '\\0' ? __ver : NULL);
		} else {
			susfs_set_uname((void __user **)&arg);
		}
		break;
	}'''

GOOD_CASE = '''	case CMD_SUSFS_SET_UNAME:
		susfs_set_uname((void __user **)&arg);
		break;'''

HOOK = r'''
/* ==== KSU_SUSFS_UNAME_SPOOF_HOOK ====
 * susfs_set_uname() 只把值存进 my_uname 缓冲区，真正替换 uname 返回值要靠
 * susfs_spoof_uname() 在 newuname 路径上被调用。Nova 3.x 把这个调用点丢了。
 *
 * 这里注册 __NR_newuname 的 syscall hook：先跑原始实现，再取回内核刚写进
 * 用户缓冲区的 struct new_utsname，用 susfs_spoof_uname() 原地改写后写回。
 *
 * 两个关键点：
 *   1. 这条路径在正常进程上下文，copy_from_user/copy_to_user 允许睡眠；
 *   2. susfs_spoof_uname() 内部只有 read_seqbegin/read_seqretry，纯自旋不睡。
 * 千万不要改成在 reboot/prctl 的 kprobe 里调 ksu_set_spoof_version()：
 * 那个函数会 down_write(&uts_sem)，kprobe 上下文里必然 scheduling while atomic。
 */
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
#include <linux/utsname.h>
#include <linux/uaccess.h>

extern void susfs_spoof_uname(struct new_utsname *tmp);
/* DEFINE_STATIC_KEY_FALSE 在 fs/susfs.c 里，只有 set-uname 成功后才打开。
 * 这个判断必须有：susfs_spoof_uname() 内部不做任何条件判断，会无条件把
 * my_uname 覆盖进去，而 my_uname 初值是全零。开机早期 set-uname 还没跑，
 * 少了这一层就会把 uname -r 清成空字符串。 */
extern struct static_key_false susfs_is_uname_spoof_buffer_set;

long __nocfi ksu_hook_susfs_newuname(int orig_nr, const struct pt_regs *regs)
{
	struct new_utsname __user *uname_buf;
	struct new_utsname tmp;
	long ret;

	uname_buf = (struct new_utsname __user *)PT_REGS_PARM1(regs);
	ret = ksu_syscall_table[orig_nr](regs);

	if (ret == 0 && uname_buf && static_key_enabled(&susfs_is_uname_spoof_buffer_set.key)) {
		if (!copy_from_user(&tmp, uname_buf, sizeof(tmp))) {
			susfs_spoof_uname(&tmp);
			if (copy_to_user(uname_buf, &tmp, sizeof(tmp)))
				ret = -EFAULT;
		}
	}

	return ret;
}
#endif /* CONFIG_KSU_SUSFS_SPOOF_UNAME */
'''

DECL = r'''
/* KSU_SUSFS_UNAME_SPOOF_HOOK */
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
long ksu_hook_susfs_newuname(int orig_nr, const struct pt_regs *regs);
#endif
'''

REGISTER = r'''
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
    /* KSU_SUSFS_UNAME_SPOOF_HOOK
     * 把 newuname 接到 susfs_spoof_uname，让 susfsctl set-uname 真正生效。
     * 注意号宏：5.4 的 asm-generic/unistd.h 里是
     *   __SYSCALL(__NR_uname, sys_newuname)
     * 也就是 syscall 160 在源码里的名字是 __NR_uname。
     * __NR_newuname 在 Linux 源码里不存在（那是 glibc 的写法），
     * 用了会报 use of undeclared identifier '__NR_newuname'。
     */
    if (ksu_register_syscall_hook(__NR_uname, ksu_hook_susfs_newuname))
        pr_err("failed to register susfs newuname hook\n");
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

    if 'KSU_SUSFS_PRCTL_DISPATCH' not in s or 'KSU_SUSFS_REBOOT_MAGIC' not in s:
        print('ERROR: 分发器还没补全，先跑 prctl 与 reboot 两个补丁')
        return 1

    # 若上一版错误改动在，先回退（它会在 kprobe 里 down_write，必定 bootloop）
    if OLD_MARK in s:
        n = s.count(BAD_CASE)
        if n != 2:
            print('ERROR: 待回退的 SET_UNAME 分支出现 %d 处（期望 2），拒绝改写' % n)
            return 1
        s = s.replace(BAD_CASE, GOOD_CASE)
        # 顺便去掉上一版加的 include（uts_spoof.h 现在不需要）
        s = s.replace('/* KSU_SUSFS_UNAME_SPOOF */\n#include <linux/uaccess.h>\n#include "feature/uts_spoof.h"\n\n', '')
        print('%s: 已回退上一版会导致 bootloop 的 uname 联动' % BRIDGE_C)

    s = s.rstrip('\n') + '\n' + HOOK
    write(p, s)
    print('%s: 已追加 newuname 钩子' % BRIDGE_C)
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
        print('ERROR: %s 里找不到唯一的 include guard 结尾' % p)
        return 1
    s = s.replace(guard_end, DECL.strip('\n') + '\n\n' + guard_end, 1)
    write(p, s)
    print('%s: 已加钩子声明（guard 内）' % BRIDGE_H)
    return 0


def patch_init(root):
    p = os.path.join(root, INIT_C)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % INIT_C)
        return 0

    # __NR_uname 需要 asm/unistd.h（prctl 那步可能已经补过）
    if '#include <asm/unistd.h>' not in s:
        anchor = '#include "hook/syscall_hook.h"\n'
        if s.count(anchor) != 1:
            print('ERROR: include 锚点出现 %d 次（期望 1）' % s.count(anchor))
            return 1
        s = s.replace(anchor, anchor + '#include <asm/unistd.h>\n', 1)
        print('%s: 已补 #include <asm/unistd.h>' % INIT_C)

    # 挂在 susfs 的 prctl 注册之后
    anchor2 = '''        if (ksu_register_syscall_hook(__NR_prctl, ksu_hook_susfs_prctl))
            pr_err("failed to register susfs prctl hook\\n");
    }
#endif
'''
    n = s.count(anchor2)
    if n != 1:
        print('ERROR: prctl 注册块锚点出现 %d 次（期望 1），拒绝改写' % n)
        return 1
    s = s.replace(anchor2, anchor2 + REGISTER, 1)
    write(p, s)
    print('%s: 已注册 newuname 钩子' % INIT_C)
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
