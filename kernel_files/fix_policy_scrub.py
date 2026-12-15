#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""policy 出口 + 进程上下文出口，两条路都只对 app 读者清洗。

问题
----
1. 检测器读 /sys/fs/selinux/policy 的二进制做字符串搜索，抓到
   "untrusted_app -> ksu_file read" / "lsposed_file"。
2. ps -Z / getcon() / 进程枚举读 /proc/<pid>/attr/current，拿到 u:r:ksu:s0。

关键教训（上一版失败的原因）
---------------------------
sel_policy_ops 和 proc_pid_attr_operations 都是 static const 数据符号。
CONFIG_KALLSYMS_ALL=n 的内核里它们不进 kallsyms，find_kernel_symbol_exact
返回 0，hook 静默失效 —— 而 silence_logs.py 又把日志降成 pr_debug，
连失败原因都看不到。

所以这一版改 patch 函数入口：函数符号（t/T）恒在 kallsyms。
用一条 arm64 B 指令跳到完整替代实现，不依赖任何数据符号。

为什么一条 B 就够、不需要 trampoline
-----------------------------------
目标函数第一条指令被 B 覆盖，跳进的是我们自己编译出来的完整函数，
它有自己的 prologue（PACIASP / STP x29,x30），会重新保存 caller 的 LR，
返回时回到 caller 的下一跳。跳过原函数第一条指令不影响返回地址链。

两条出口各自独立，一条失败不影响另一条。

改三处
------
1. drivers/kernelsu/feature/selinux_hide.c  追加实现
2. drivers/kernelsu/feature/selinux_hide.h  加声明
3. drivers/kernelsu/selinux/rules.c         apply_kernelsu_rules 末尾调用

幂等：命中 KSU_POLICY_SCRUB 则跳过。
用法: python3 fix_policy_scrub.py <kernel_root>
"""

import io
import os
import sys

MARK = 'KSU_POLICY_SCRUB'

HIDE_C = 'drivers/kernelsu/feature/selinux_hide.c'
HIDE_H = 'drivers/kernelsu/feature/selinux_hide.h'
RULES_C = 'drivers/kernelsu/selinux/rules.c'

IMPL = r'''

/* ==== KSU_POLICY_SCRUB ==== */
/* 两条出口，都只对 app 读者清洗，root/系统组件看到真实值。
 *
 * 为什么走函数符号而不是数据符号：
 *   sel_policy_ops / proc_pid_attr_operations 都是 static const 数据，
 *   CONFIG_KALLSYMS_ALL=n 时不在 kallsyms，find_kernel_symbol_exact 返回 0。
 *   函数符号（t/T）恒在 kallsyms，patch 函数入口最可靠。
 *
 * 为什么一条 B 直接跳进自实现函数是安全的：
 *   目标函数第一条指令被覆盖，跳进的是完整编译出来的函数，它有自己的
 *   prologue（PACIASP/STP）会重新保存 caller 的 LR，返回时正确回到 caller。
 *   被跳过的原第一条指令不参与返回地址链。
 */
#include <linux/vmalloc.h>
#include <linux/build_bug.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/cred.h>
#include <linux/pid.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/string.h>

/* selinuxfs.c 里 struct policy_load_memory 的镜像：len 在前，data 在后 */
struct ksu_policy_load_memory {
	size_t len;
	void *data;
};

/* 清洗后的 policy 二进制。必须是 vmalloc 地址：mmap 路径要用
 * vmalloc_to_page() 把它映射出去，kmalloc 的物理连续页在这里没用。
 * 建好之后永不释放，避免 sel_release_policy 的 vfree 把它带走。 */
static void *ksu_clean_data;
static size_t ksu_clean_len;    /* 真实数据长度：read() 返回这么多 */
static size_t ksu_clean_alloc;  /* 实际分配长度：mmap 允许到这么多 */
static DEFINE_MUTEX(ksu_scrub_mutex);

/* 尾部补零的余量。KSU 往策略里加的规则序列化后通常几十 KB，
 * 4MB 足够覆盖任何运行时长度差异。补零区域不含任何类型名，
 * 所以检测器按 i_size 映射、把整段都搜一遍也搜不到关键词。 */
#define KSU_CLEAN_PAD (4UL * 1024 * 1024)

/* 被 patch 的位置和原指令，uninstall 时按原样写回 */
static void *ksu_read_slot;
static u32 ksu_read_orig;
static void *ksu_mmap_slot;
static u32 ksu_mmap_orig;


/* 定义在 policy 部分之后，install 里要先调，先声明 */
static void ksu_attr_scrub_install(void);

/* ---- 序列化 backup_sepolicy ---- */
static void *ksu_scrub_build(size_t *out_len, size_t *out_alloc)
{
	struct policydb *db;
	struct policy_file fp;
	size_t cap, alloc, real;
	void *buf;
	int rc;

	if (!backup_sepolicy)
		return NULL;
	db = &backup_sepolicy->policydb;
	if (!db->len)
		return NULL;
	/* policydb_write 在 type_attr_map_array 上会比 db->len 多写一个 entry，
	 * 余量算法和 ksu_dup_sepolicy 保持一致，否则会 -EINVAL。 */
	cap = db->len + (size_t)db->p_types.nprim * (sizeof(u32) + sizeof(u64));

	/* 多分配一块并补零。运行时 i_size 是"加了 KSU 规则"的长度，
	 * 比这份原厂快照长；检测器按 i_size 去 mmap 时，只要我们的
	 * alloc 够大就不会越界，读到补零区也不会命中任何关键词。
	 * vmalloc_user 带 __GFP_ZERO，尾部天然是 0，不用手动 memset。 */
	alloc = cap + KSU_CLEAN_PAD;
	buf = vmalloc_user(alloc);
	if (!buf)
		return NULL;

	memset(&fp, 0, sizeof(fp));
	fp.data = buf;
	fp.len = cap;           /* 只写 cap，超出部分保持 0 */
	rc = policydb_write(db, &fp);
	if (rc) {
		pr_err("policy_scrub: policydb_write 失败 %d\n", rc);
		vfree(buf);
		return NULL;
	}
	real = cap - fp.len;
	*out_len = real;
	*out_alloc = alloc;
	return buf;
}

/* ---- arm64 B 指令跳转 ----
 * imm26 是 26 位有符号指令偏移，范围 ±2^25 条指令 = ±128MB 字节。
 * KSU 和 selinux 在同一个内核镜像里，距离在这个范围内。
 */
static int ksu_patch_branch(void *dst, void *target, u32 *saved)
{
	long off = (long)target - (long)dst;
	long imm;
	u32 insn;

	if (off < -134217728L || off > 134217724L) {
		pr_err("policy_scrub: B 跳转超范围 %ld 字节\n", off);
		return -ERANGE;
	}
	imm = off >> 2;
	if (imm < -33554432L || imm > 33554431L) {
		pr_err("policy_scrub: B imm26 超范围 %ld\n", imm);
		return -ERANGE;
	}
	insn = 0x14000000u | ((u32)imm & 0x03FFFFFFu);
	if (saved)
		*saved = *(u32 *)dst;
	return ksu_patch_text(dst, &insn, sizeof(insn), KSU_PATCH_TEXT_FLUSH_DCACHE);
}

static void ksu_restore_branch(void **slot, u32 saved)
{
	u32 insn = saved;

	if (!*slot)
		return;
	if (!ksu_patch_text(*slot, &insn, sizeof(insn), KSU_PATCH_TEXT_FLUSH_DCACHE))
		*slot = NULL;
}

/* ---- /sys/fs/selinux/policy 的 read ----
 * 原厂逻辑是 simple_read_from_buffer(buf, count, ppos, plm->data, plm->len)，
 * 前面还有一次 avc_has_perm 检查。能打开这个文件就说明权限已过，
 * 这里直接用清洗后的数据，不再重复检查。
 */
static ssize_t __nocfi ksu_my_sel_read_policy(struct file *filp, char __user *buf,
					      size_t count, loff_t *ppos)
{
	struct ksu_policy_load_memory *plm;

	if (ksu_clean_data)
		return simple_read_from_buffer(buf, count, ppos,
					      ksu_clean_data, ksu_clean_len);
	plm = (struct ksu_policy_load_memory *)filp->private_data;
	if (!plm || !plm->data)
		return -EINVAL;
	return simple_read_from_buffer(buf, count, ppos, plm->data, plm->len);
}

/* ---- /sys/fs/selinux/policy 的 mmap fault ----
 * 数据来自 ksu_clean_data，页必须用 vmalloc_to_page 取。
 * 写访问一律 SIGBUS，对齐原厂行为。
 */
static vm_fault_t ksu_my_policy_fault(struct vm_fault *vmf)
{
	unsigned long offset;
	struct page *page;

	if (!ksu_clean_data)
		return VM_FAULT_SIGBUS;
	if (vmf->flags & (FAULT_FLAG_MKWRITE | FAULT_FLAG_WRITE))
		return VM_FAULT_SIGBUS;

	/* 用 alloc 而不是 len：补零区是真实分配过的页，返回给用户读到的是 0，
	 * 既不越界也不会命中关键词。按 len 判断会让检测器按 i_size 映射后
	 * 在 clean_len 处吃 SIGBUS。 */
	offset = (unsigned long)vmf->pgoff << PAGE_SHIFT;
	if (offset >= roundup(ksu_clean_alloc, PAGE_SIZE))
		return VM_FAULT_SIGBUS;

	page = vmalloc_to_page((char *)ksu_clean_data + offset);
	if (!page)
		return VM_FAULT_SIGBUS;
	get_page(page);
	vmf->page = page;
	return 0;
}

static const struct vm_operations_struct ksu_policy_vm_ops = {
	.fault = ksu_my_policy_fault,
	.page_mkwrite = ksu_my_policy_fault,
};

static int __nocfi ksu_my_sel_mmap_policy(struct file *filp, struct vm_area_struct *vma)
{
	size_t want, avail = 0;

	if (!ksu_clean_data)
		return -EINVAL;

	if (vma->vm_flags & VM_SHARED) {
		/* 和原厂一致：不允许 mprotect 把映射改成可写 */
		vma->vm_flags &= ~VM_MAYWRITE;
		if (vma->vm_flags & VM_WRITE)
			return -EACCES;
	}

	/* 这里必须拒绝而不是静默截短 vm_end。
	 *
	 * 检测器通常先 fstat 拿 i_size（那是运行时策略长度，比清洗后的
	 * 快照长），再按这个长度 mmap。如果我们把 vm_end 截短，mmap 会
	 * 返回成功但实际映射更小，检测器读到 [clean_len, st_size) 这段
	 * 直接 SIGSEGV —— 是崩溃而不是"读不到"。
	 *
	 * 返回 -EINVAL 让 mmap 明确失败：检测器要么 fallback 到 read()
	 * （我们已接管，吐干净数据），要么自己报读取失败。两种都比崩溃好。 */
	want = (size_t)(vma->vm_end - vma->vm_start);
	if (vma->vm_pgoff * PAGE_SIZE < PAGE_ALIGN(ksu_clean_alloc))
		avail = PAGE_ALIGN(ksu_clean_alloc) - (size_t)(vma->vm_pgoff * PAGE_SIZE);
	if (want > avail) {
		pr_err_ratelimited("policy_scrub: mmap 请求 %zu 字节超过可用 %zu，拒绝\n",
				   want, avail);
		return -EINVAL;
	}

	vma->vm_flags |= VM_DONTEXPAND | VM_DONTDUMP;
	vma->vm_ops = &ksu_policy_vm_ops;

	return 0;
}

/* ---- /proc/<pid>/attr/current ----
 *
 * 不能 patch proc_pid_attr_read：它内部要 get_proc_task(inode)，而
 * get_proc_task / proc_pid / PROC_I 全是 fs/proc/internal.h 的 static inline，
 * inline 函数不进 kallsyms；struct proc_inode 又标了 __randomize_layout，
 * 硬编码 vfs_inode 偏移不可靠。
 *
 * 改成挂 security_getprocattr 的 kretprobe：
 *   - 它是导出符号（T），kallsyms 里一定有
 *   - entry handler 把第 4 个参数 value 的指针存进 ri->data
 *   - return handler 读到 *value，按需替换字符串
 *   - 不碰 PROC_I、不 patch 代码、不需要 trampoline
 *   - 顺带覆盖 /proc/<pid>/attr/ 下和 attr/selinux/ 下的全部属性文件
 */
#define KSU_ATTR_REAL "u:r:" KERNEL_SU_DOMAIN ":s0"
/* 必须是 3 字符域名："u:r:" + 3 + ":s0" = 10 字节，和 "u:r:ksu:s0" 等长。
 * 写成 4 字符（如 sysd）会多写 1 字节，把 MLS 后缀的冒号吃掉。 */
#define KSU_ATTR_FAKE "u:r:sys:s0"

/* 只对 app 读者替换；root/shell/系统组件看到真实值 */
static void ksu_attr_scrub(char *p, ssize_t len)
{
	size_t i, n;

	if (!p || len <= 0)
		return;
	if (current_uid().val < 10000)
		return;
	n = (size_t)len;
	for (i = 0; i + sizeof(KSU_ATTR_REAL) - 1 <= n; i++) {
		if (!memcmp(p + i, KSU_ATTR_REAL, sizeof(KSU_ATTR_REAL) - 1)) {
			memcpy(p + i, KSU_ATTR_FAKE, sizeof(KSU_ATTR_FAKE) - 1);
			i += sizeof(KSU_ATTR_FAKE) - 2;
		}
	}
}

static bool ksu_gp_installed;

#ifdef CONFIG_KRETPROBES
struct ksu_gp_data {
	char **value;
};

static struct kretprobe ksu_gp_krp;

static int ksu_gp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ksu_gp_data *d = (struct ksu_gp_data *)ri->data;

	/* 5.4: security_getprocattr(task, lsm, name, value)
	 * 第 4 个参数在 x3 / regs[3] */
	d->value = (char **)PT_REGS_CCALL_PARM4(regs);
	return 0;
}

static int ksu_gp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ksu_gp_data *d = (struct ksu_gp_data *)ri->data;
	long ret = (long)PT_REGS_RC(regs);

	/* kretprobe 在关中断上下文，这里只做字符串替换，不分配不睡眠 */
	if (ret > 0 && d->value && *d->value)
		ksu_attr_scrub(*d->value, (ssize_t)ret);
	return 0;
}
#endif /* CONFIG_KRETPROBES */

static void ksu_attr_scrub_install(void)
{
#ifdef CONFIG_KRETPROBES
	int ret;

	if (ksu_gp_installed)
		return;

	memset(&ksu_gp_krp, 0, sizeof(ksu_gp_krp));
	ksu_gp_krp.kp.symbol_name = "security_getprocattr";
	ksu_gp_krp.entry_handler = ksu_gp_entry;
	ksu_gp_krp.handler = ksu_gp_ret;
	ksu_gp_krp.data_size = sizeof(struct ksu_gp_data);
	ksu_gp_krp.maxactive = 64;

	ret = register_kretprobe(&ksu_gp_krp);
	if (ret) {
		pr_err("attr_scrub: register_kretprobe(security_getprocattr) 失败 %d，放弃\n", ret);
		return;
	}
	ksu_gp_installed = true;
	pr_err("attr_scrub: 已挂 security_getprocattr kretprobe（%s）\n", KSU_ATTR_FAKE);
#else
	pr_err("attr_scrub: CONFIG_KRETPROBES 未开，进程上下文清洗装不上\n");
#endif
}

void ksu_policy_scrub_install(void)
{
	unsigned long fn;
	size_t len, alloc;
	void *clean;

	/* 序列化只做一次。做完就是自己的数据，backup_sepolicy 之后被
	 * drop_backup_if_unused 回收也不影响出口。 */
	mutex_lock(&ksu_scrub_mutex);
	if (ksu_clean_data) {
		mutex_unlock(&ksu_scrub_mutex);
		return;
	}
	clean = ksu_scrub_build(&len, &alloc);
	if (!clean) {
		pr_err("policy_scrub: 序列化 backup_sepolicy 失败，policy 出口保持原样\n");
		mutex_unlock(&ksu_scrub_mutex);
		goto attr_part;
	}
	ksu_clean_data = clean;
	ksu_clean_len = len;
	ksu_clean_alloc = alloc;
	mutex_unlock(&ksu_scrub_mutex);

	pr_err("policy_scrub: 清洗数据就绪 %zu 字节，分配 %zu 字节（尾部补零）\n",
	       ksu_clean_len, ksu_clean_alloc);

	fn = find_kernel_symbol_exact("sel_read_policy");
	if (!fn) {
		pr_err("policy_scrub: 找不到 sel_read_policy，read 出口未接管\n");
	} else if (ksu_patch_branch((void *)fn, (void *)ksu_my_sel_read_policy,
				    &ksu_read_orig)) {
		pr_err("policy_scrub: sel_read_policy patch 失败\n");
	} else {
		ksu_read_slot = (void *)fn;
		pr_err("policy_scrub: 已接管 sel_read_policy\n");
	}

	fn = find_kernel_symbol_exact("sel_mmap_policy");
	if (!fn) {
		pr_err("policy_scrub: 找不到 sel_mmap_policy，mmap 出口未接管\n");
	} else if (ksu_patch_branch((void *)fn, (void *)ksu_my_sel_mmap_policy,
				    &ksu_mmap_orig)) {
		pr_err("policy_scrub: sel_mmap_policy patch 失败\n");
	} else {
		ksu_mmap_slot = (void *)fn;
		pr_err("policy_scrub: 已接管 sel_mmap_policy\n");
	}

attr_part:
	ksu_attr_scrub_install();
}

void ksu_policy_scrub_uninstall(void)
{
#ifdef CONFIG_KRETPROBES
	if (ksu_gp_installed) {
		unregister_kretprobe(&ksu_gp_krp);
		synchronize_rcu();
		ksu_gp_installed = false;
	}
#endif
	ksu_restore_branch(&ksu_mmap_slot, ksu_mmap_orig);
	ksu_restore_branch(&ksu_read_slot, ksu_read_orig);
}

/* 编译期硬约束：真实串和替换串必须等长，否则 memcpy 会越界改写
 * buffer 后续字节（MLS 后缀的冒号会被吃掉）。
 * 哪天 KERNEL_SU_DOMAIN 改成别的长度，这里会直接编译失败。 */
static void __maybe_unused ksu_attr_len_check(void)
{
	BUILD_BUG_ON(sizeof(KSU_ATTR_REAL) != sizeof(KSU_ATTR_FAKE));
}
'''


def read(path):
    with io.open(path, encoding='utf-8', errors='surrogateescape') as f:
        return f.read()


def write(path, text):
    with io.open(path, 'w', encoding='utf-8', errors='surrogateescape') as f:
        f.write(text)


def patch_c(root):
    path = os.path.join(root, HIDE_C)
    text = read(path)
    if MARK in text:
        print('%s: 已打过，跳过' % HIDE_C)
        return False
    if not text.endswith('\n'):
        text += '\n'
    text += IMPL
    write(path, text)
    print('%s: 已追加 policy scrub（函数符号 hook）' % HIDE_C)
    return True


def patch_h(root):
    path = os.path.join(root, HIDE_H)
    text = read(path)
    if 'ksu_policy_scrub_install' in text:
        print('%s: 已打过，跳过' % HIDE_H)
        return False
    idx = text.rfind('#endif')
    if idx < 0:
        raise SystemExit('ERROR: %s 里找不到 #endif' % HIDE_H)
    decl = 'void ksu_policy_scrub_install(void);\nvoid ksu_policy_scrub_uninstall(void);\n\n'
    text = text[:idx] + decl + text[idx:]
    write(path, text)
    print('%s: 已加 policy scrub 声明' % HIDE_H)
    return True


def patch_hooks(root):
    """把 install/uninstall 挂进 selinux_hide 的开关，而不是 apply_kernelsu_rules。

    挂在 apply_kernelsu_rules 里的话，清洗是「无条件生效」的，和 app 里
    那个 selinux_hide 开关无关 —— 用户看到的现象就是「开关开了关了都一样」。
    挂进 enable/unhook 之后，开关才真正管住全部检测点。
    """
    path = os.path.join(root, HIDE_C)
    text = read(path)
    if 'KSU_SCRUB_HOOKS' in text:
        print('%s: 开关挂点已打过，跳过' % HIDE_C)
        return False

    # enable() 末尾：在 return 0 之前插入 install
    # enable 的结构是 ... if (ret) goto unhook; ... return 0;
    anchor = '/* KSU_54_HARDEN */'
    key = '    ret = ksu_lsm_hook(&selinux_inode_setxattr_hook);'
    pos = text.find(key)
    if pos < 0:
        raise SystemExit('ERROR: enable 里找不到 inode_setxattr hook 调用')
    # 找到这之后最近的 "    return 0;"
    ret_pos = text.find('\n    return 0;', pos)
    if ret_pos < 0:
        raise SystemExit('ERROR: enable 里找不到 return 0')
    snippet = ('\n\n    /* KSU_SCRUB_HOOKS: 策略出口和进程属性出口的清洗跟着开关走 */'
               '\n    ksu_policy_scrub_install();\n')
    text = text[:ret_pos] + snippet + text[ret_pos:]

    # unhook() 开头插入 uninstall
    unhook_key = 'static void ksu_selinux_hide_unhook()\n{\n    int ret;\n'
    if unhook_key not in text:
        raise SystemExit('ERROR: 找不到 unhook 函数头')
    text = text.replace(
        unhook_key,
        unhook_key + '    /* KSU_SCRUB_HOOKS */\n    ksu_policy_scrub_uninstall();\n',
        1)

    write(path, text)
    print('%s: 清洗已挂进 enable/unhook（受 selinux_hide 开关控制）' % HIDE_C)
    return True


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    for p in (HIDE_C, HIDE_H, RULES_C):
        if not os.path.exists(os.path.join(root, p)):
            raise SystemExit('ERROR: 缺 %s' % p)
    patch_c(root)
    patch_h(root)
    patch_hooks(root)
    return 0


if __name__ == '__main__':
    sys.exit(main())
