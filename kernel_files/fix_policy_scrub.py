#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_policy_scrub.py —— 让 /sys/fs/selinux/policy 吐出 KSU 改规则之前的原厂策略。

问题
----
检测器读 /sys/fs/selinux/policy 的二进制，在里面做字符串搜索，抓到的
"untrusted_app -> ksu_file read"、"untrusted_app -> lsposed_file read"
来自 apply_kernelsu_rules() 往 policydb 里加的条目。逐条改名只能治标：
KSU 以后加任何新规则都会再冒出来。

做法
----
1. apply_kernelsu_rules() 里已经有 backup_sepolicy —— 那是 KSU 改规则之前
   ksu_dup_sepolicy(old_pol) 做出来的完整副本，不含 ksu 域、ksu_file、
   lsposed_file，也不含任何 KSU 规则。
2. sel_policy_ops 是 selinuxfs 里 "policy" 这个节点的 file_operations，
   非 static，符号在 kallsyms 里。把它的 .open 换成自己的实现。
3. 原厂 open 会调 security_read_policy() 序列化运行时 policydb 填进
   filp->private_data（struct policy_load_memory { size_t len; void *data; }）。
   我们在这之后把 plm->data / plm->len 换成 backup_sepolicy 的序列化结果，
   vfree 掉原来那份运行时策略，并同步 i_size。
4. read 和 mmap 都从 plm 取数据，所以换一处全部生效。

运行时策略完全不动：su、模块、SUSFS 全部照原样。只改回给用户态的那份二进制。

副作用
------
/sys/fs/selinux/policy 看到的是"加规则前"的视图。依赖它做判断的工具
（sesearch、部分安全软件）会看到旧策略，但内核实际执行的仍然是新策略。

幂等：命中 KSU_POLICY_SCRUB 则跳过。

用法:
  python3 fix_policy_scrub.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_POLICY_SCRUB'

HIDE_C = 'drivers/kernelsu/feature/selinux_hide.c'
HIDE_H = 'drivers/kernelsu/feature/selinux_hide.h'
RULES_C = 'drivers/kernelsu/selinux/rules.c'

# ---------------------------------------------------------------- 实现代码

IMPL = r'''

/* ==== KSU_POLICY_SCRUB ==== */
/* 让 /sys/fs/selinux/policy 吐回 KSU 改规则之前的原厂策略。
 *
 * 检测器读这份二进制做字符串搜索，抓的是 policydb 里的类型名、域名和 allow
 * 规则。ksu_file / lsposed_file / u:r:ksu:s0 全部来自 apply_kernelsu_rules()
 * 往策略里加的条目。把整份 policy 换成加规则之前的快照，KSU 以后加多少新规则
 * 都不会再出现在 /sys/fs/selinux/policy 里 —— 不用逐条改名。
 *
 * 运行时策略完全不动：su、模块、SUSFS 全部照原样。只改回给用户态的那一份。
 */
#include <linux/vmalloc.h>
#include <linux/build_bug.h>

/* selinuxfs.c 里 struct policy_load_memory 的镜像：len 在前，data 在后 */
struct ksu_policy_load_memory {
	size_t len;
	void *data;
};

static int (*ksu_orig_open_policy)(struct inode *, struct file *);
static void *ksu_scrub_slot;
static DEFINE_MUTEX(ksu_scrub_mutex);

/* 定义在 policy 部分之后，install 里要先调，先声明 */
static void ksu_attr_scrub_install(void);

static void *ksu_scrub_build(size_t *out_len)
{
	struct policydb *db;
	struct policy_file fp;
	size_t cap, real;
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
	buf = vmalloc_user(cap);
	if (!buf)
		return NULL;
	memset(&fp, 0, sizeof(fp));
	fp.data = buf;
	fp.len = cap;
	rc = policydb_write(db, &fp);
	if (rc) {
		pr_warn("policy_scrub: policydb_write: %d\n", rc);
		vfree(buf);
		return NULL;
	}
	real = cap - fp.len;
	*out_len = real;
	return buf;
}

static int ksu_my_open_policy(struct inode *inode, struct file *filp)
{
	struct ksu_policy_load_memory *plm;
	void *clean;
	size_t clean_len;
	int ret;

	ret = ksu_orig_open_policy(inode, filp);
	if (ret || !filp->private_data)
		return ret;

	mutex_lock(&ksu_scrub_mutex);
	clean = ksu_scrub_build(&clean_len);
	mutex_unlock(&ksu_scrub_mutex);
	if (!clean)
		return ret;

	plm = (struct ksu_policy_load_memory *)filp->private_data;
	vfree(plm->data);
	plm->data = clean;
	plm->len = clean_len;
	/* sel_open_policy 已经按运行时长度写过 i_size，换长度之后必须跟着改，
	 * 否则 stat 出来的 size 和实际可读字节数对不上。 */
	inode_lock(inode);
	i_size_write(inode, clean_len);
	inode_unlock(inode);
	return ret;
}

void ksu_policy_scrub_install(void)
{
	struct file_operations *fops;
	unsigned long addr;
	void *my;
	int ret;

	if (ksu_scrub_slot)
		return;

	/* boot_completed 时 ksu_selinux_hide_drop_backup_if_unused() 会把
	 * backup_sepolicy 回收并置 NULL（前提是 keep_backup 为假）。
	 * policy 出口每次 open 都要用它做序列化，所以这里把 keep_backup 顶住，
	 * 让那份快照活到关机。它只占一份策略大小的内存。 */
	ksu_selinux_hide_keep_backup = true;

	if (!backup_sepolicy) {
		pr_warn("policy_scrub: 没有 backup sepolicy，policy 出口仍是运行时策略\n");
		return;
	}

	addr = find_kernel_symbol_exact("sel_policy_ops");
	if (!addr) {
		pr_warn("policy_scrub: 找不到 sel_policy_ops\n");
		return;
	}

	fops = (struct file_operations *)addr;
	if (!fops->open) {
		pr_warn("policy_scrub: sel_policy_ops.open 为空\n");
		return;
	}
	ksu_orig_open_policy = fops->open;

	my = ksu_my_open_policy;
	ret = ksu_patch_text(&fops->open, &my, sizeof(my), KSU_PATCH_TEXT_FLUSH_DCACHE);
	if (ret) {
		pr_err("policy_scrub: patch_text 失败: %d\n", ret);
		ksu_orig_open_policy = NULL;
		return;
	}
	ksu_scrub_slot = &fops->open;
	pr_info("policy_scrub: 已接管 /sys/fs/selinux/policy\n");

	/* 第二条路：进程上下文出口。和 policy 互相独立，
	 * 一条失败不影响另一条。 */
	ksu_attr_scrub_install();
}

/* ---- /proc/<pid>/attr/current 出口清洗 ----
 *
 * ps -AZ / getcon() / 检测器枚举进程，全部走这条：
 *   /proc/<pid>/attr/current -> proc_pid_attr_read
 *     -> security_getprocattr(task, lsm, "current", &p)
 *     -> p = "u:r:ksu:s0"
 *     -> simple_read_from_buffer(buf, count, ppos, p, length)
 *
 * 这里只改"回给 app 的那一份"：app 读到 u:r:sysd:s0，
 * root 和系统组件读到真实值。内核内部的域、策略、模块依赖全部原样，
 * 所以 ksud 的 unload、LSPosed 的自身判定都不受影响。
 *
 * u:r:ksu:s0 和 u:r:sys:s0 都是 10 字节，同长度替换，
 * buffer 长度不变，ppos 不用修正。
 */
#define KSU_ATTR_REAL "u:r:" KERNEL_SU_DOMAIN ":s0"
/* 必须是 3 字符域名："u:r:" + 3 + ":s0" = 10 字节，
 * 和 "u:r:ksu:s0" 等长。写成 4 字符（如 sysd）会多写 1 字节，
 * 把 MLS 后缀的冒号吃掉。 */
#define KSU_ATTR_FAKE "u:r:sys:s0"

static ssize_t (*ksu_orig_attr_read)(struct file *, char __user *, size_t, loff_t *);
static void *ksu_attr_slot;

static ssize_t ksu_my_attr_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	char tmp[64];
	ssize_t ret;
	size_t i;

	ret = ksu_orig_attr_read(file, buf, count, ppos);
	if (ret <= 0 || ret >= (ssize_t)sizeof(tmp))
		return ret;

	/* root 和系统进程看真实值，只有 app 侧的读取被替换 */
	if (current_uid().val < 10000)
		return ret;

	if (copy_from_user(tmp, buf, ret))
		return ret;
	tmp[ret] = '\0';
	if (!strstr(tmp, KSU_ATTR_REAL))
		return ret;

	for (i = 0; i + sizeof(KSU_ATTR_REAL) - 1 <= (size_t)ret; i++) {
		if (!memcmp(tmp + i, KSU_ATTR_REAL, sizeof(KSU_ATTR_REAL) - 1)) {
			memcpy(tmp + i, KSU_ATTR_FAKE, sizeof(KSU_ATTR_FAKE) - 1);
			i += sizeof(KSU_ATTR_FAKE) - 2;
		}
	}

	if (copy_to_user(buf, tmp, ret))
		return -EFAULT;
	return ret;
}

static void ksu_attr_scrub_install(void)
{
	struct file_operations *fops;
	unsigned long addr;
	void *my;
	int ret;

	if (ksu_attr_slot)
		return;

	/* 编译期硬约束：真实串和替换串必须等长，否则 memcpy 会越界改写
	 * buffer 后续字节（MLS 后缀的冒号会被吃掉）。
	 * 哪天 KERNEL_SU_DOMAIN 改成别的长度，这里会直接编译失败。 */
	BUILD_BUG_ON(sizeof(KSU_ATTR_REAL) != sizeof(KSU_ATTR_FAKE));

	addr = find_kernel_symbol_exact("proc_pid_attr_operations");
	if (!addr) {
		pr_warn("policy_scrub: 找不到 proc_pid_attr_operations\n");
		return;
	}
	fops = (struct file_operations *)addr;
	if (!fops->read) {
		pr_warn("policy_scrub: proc_pid_attr_operations.read 为空\n");
		return;
	}
	ksu_orig_attr_read = fops->read;
	my = ksu_my_attr_read;
	ret = ksu_patch_text(&fops->read, &my, sizeof(my), KSU_PATCH_TEXT_FLUSH_DCACHE);
	if (ret) {
		pr_err("policy_scrub: attr read patch 失败: %d\n", ret);
		ksu_orig_attr_read = NULL;
		return;
	}
	ksu_attr_slot = &fops->read;
	pr_info("policy_scrub: 已接管 /proc/<pid>/attr/current\n");
}

void ksu_policy_scrub_uninstall(void)
{
	void *orig;

	if (ksu_attr_slot) {
		orig = ksu_orig_attr_read;
		if (!ksu_patch_text(ksu_attr_slot, &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE))
			ksu_attr_slot = NULL;
	}
	if (!ksu_scrub_slot)
		return;
	orig = ksu_orig_open_policy;
	if (!ksu_patch_text(ksu_scrub_slot, &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE))
		ksu_scrub_slot = NULL;
}
'''

DECL = r'''
/* KSU_POLICY_SCRUB */
void ksu_policy_scrub_install(void);
void ksu_policy_scrub_uninstall(void);
'''

# rules.c 里的插入点：mutex_unlock 之后、函数结束之前。
# 放在 out_unlock 之后而不是 reset_avc_cache 之前，early return 也能走到。
RULES_OLD = '''out_unlock:
    mutex_unlock(&selinux_state.policy_mutex);
}
'''
RULES_NEW = '''out_unlock:
    mutex_unlock(&selinux_state.policy_mutex);
    /* KSU_POLICY_SCRUB */
    ksu_policy_scrub_install();
}
'''

RULES_INCLUDE_OLD = '#include "selinux.h"\n'
RULES_INCLUDE_NEW = '#include "selinux.h"\n#include "feature/selinux_hide.h"\n'


def read(p):
    return io.open(p, 'r', encoding='utf-8', errors='surrogateescape').read()


def write(p, s):
    io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)


def patch_hide_c(root):
    p = os.path.join(root, HIDE_C)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p, file=sys.stderr)
        return 1
    t = read(p)
    if MARK in t:
        print('%s: 已打过，跳过' % HIDE_C)
        return 0
    write(p, t.rstrip('\n') + '\n' + IMPL + '\n')
    print('%s: 已追加 policy scrub（hook sel_policy_ops.open）' % HIDE_C)
    return 0


def patch_hide_h(root):
    p = os.path.join(root, HIDE_H)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p, file=sys.stderr)
        return 1
    t = read(p)
    if MARK in t:
        print('%s: 已打过，跳过' % HIDE_H)
        return 0
    anchor = '#endif'
    i = t.rfind(anchor)
    if i < 0:
        print('ERROR: %s 里没有 #endif' % HIDE_H, file=sys.stderr)
        return 1
    write(p, t[:i] + DECL + '\n' + t[i:])
    print('%s: 已加声明' % HIDE_H)
    return 0


def patch_rules(root):
    p = os.path.join(root, RULES_C)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p, file=sys.stderr)
        return 1
    t = read(p)

    if 'feature/selinux_hide.h' not in t:
        if t.count(RULES_INCLUDE_OLD) != 1:
            print('ERROR: rules.c include 锚点不唯一', file=sys.stderr)
            return 1
        t = t.replace(RULES_INCLUDE_OLD, RULES_INCLUDE_NEW, 1)

    if MARK not in t:
        if t.count(RULES_OLD) != 1:
            print('ERROR: apply_kernelsu_rules 末尾锚点不唯一（找到 %d 处）'
                  % t.count(RULES_OLD), file=sys.stderr)
            return 1
        t = t.replace(RULES_OLD, RULES_NEW, 1)
        print('%s: 已在 apply_kernelsu_rules 末尾接上 policy scrub' % RULES_C)
    else:
        print('%s: 已打过，跳过' % RULES_C)
    write(p, t)
    return 0


def main():
    if len(sys.argv) != 2:
        print('用法: python3 fix_policy_scrub.py <kernel_root>', file=sys.stderr)
        return 2
    root = sys.argv[1]
    for fn in (patch_hide_c, patch_hide_h, patch_rules):
        rc = fn(root)
        if rc:
            return rc
    return 0


if __name__ == '__main__':
    sys.exit(main())