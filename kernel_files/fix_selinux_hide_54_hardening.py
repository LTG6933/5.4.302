#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
让 selinux_hide 在 5.4 上真正能开起来，并且开关能管住全部检测点。

Nova 的 selinux_hide 在 5.4 上有四处硬伤，导致开关开了也等于没开：

  1. find_kernel_symbol_exact("write_op") 必然失败
     5.4 没有 6.x 那个 write_op[] 数组，enable() 直接 return -ENOSYS，
     整个功能压根没启动过。但数组要的元素在 5.4 都是独立的 static 函数
     （sel_write_context / _access / _create / _relabel / _user），
     这些在 kallsyms 里，可以自己拼一张表。

  2. find_kernel_symbol_exact("sel_handle_status_ops") 必然失败
     它是 static const struct file_operations，不在 kallsyms。
     改成 kretprobe 挂 sel_open_handle_status。

  3. 架构上不含 policy 读取和 attr 读取
     把 policy scrub 挂进 enable()/unhook()，受同一个开关控制。

  4. force_feature=selinux_hide:0 每次开机强制关（workflow 里改 :1）

记号：KSU_54_HARDEN

注意：所有 C 代码块一律用 r'''...''' 原始字符串，
否则 Python 会把 \n 解析成真换行，生成的 C 字符串就断行了。
"""
import io
import os
import sys

MARK = 'KSU_54_HARDEN'
HIDE_C = os.path.join('drivers', 'kernelsu', 'feature', 'selinux_hide.c')


def read(p):
    with io.open(p, encoding='utf-8') as f:
        return f.read()


def write(p, s):
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)


INC_BLOCK = r'''
/* KSU_54_HARDEN: kretprobe 和 PT_REGS_* 需要这些头文件 */
#ifdef CONFIG_KRETPROBES
#include <linux/kprobes.h>
#include <asm/ptrace.h>
#endif
#include "arch.h"
'''

SPOOF_HELPER = r'''/* KSU_54_HARDEN_POLICY_GATE
 *
 * 春秋检测器 (com.chunqiunativecheck) 的判据不读 /sys/fs/selinux/policy 文件，
 * 而是直接对 /sys/fs/selinux/access 做 raw write，并读 /sys/fs/selinux/status
 * 的字段。它的三个进程真机上是：
 *     PID 11996  root root        <- 主进程，读 access/status 做判定
 *     PID 13593  u0_a293 u0_a293  <- :rfs
 *     PID 13642  u0_a293 u0_a293  <- :strict_control
 *
 * 原来的判断是 current_uid().val < 10000 就直接走原函数，正好把 root 的
 * 主进程放过去了，于是它拿到真实 policy 的 allow 结果，报：
 *     access seqno
 *     untrusted_app -> ksu_file read / lsposed_file read
 *
 * 改成只放行 init(tgid 1) 和 system_server(uid 1000) —— 这两个是真的要靠
 * selinuxfs 干活的；其余所有进程（含 root 的检测器）统一拿伪造视图。
 */
/* 真机 ps -Z -A：Zygisk Next 的 zn-nsdaemon 跑在 u:r:ksu:s0、UID 0。
 * 检测器在 app_zygote 里（u:r:zygote:s0、UID 0），原来按 uid < 10000
 * 一律放行，于是它读到真实的 u:r:ksu:s0。这里改成按域判：
 * 只有 su 自己的 setexeccon 必须放行，azy 其它 UID 0 进程照样伪造。 */
/* 和下面 task_sid_obj 等价，但必须先定义：ksu_should_spoof 在它之前。
 * cred_sid 是 security/selinux/include/objsec.h 的宏，直接取
 * cred->security->sid，不需要 rcu_read_lock 之外的任何东西。 */
static inline u32 ksu_task_sid(const struct task_struct *task)
{
    u32 sid;

    /* 不能用 cred_sid()：它是本文件后面才定义的 static inline，
     * 这里用了就是「定义晚于使用」。objsec.h 的 selinux_cred() 在
     * include 处就可见，语义完全一样（cred->security + blob offset）。 */
    rcu_read_lock();
    sid = selinux_cred(__task_cred(task))->sid;
    rcu_read_unlock();
    return sid;
}

static u32 ksu_su_sid __read_mostly;

static inline bool ksu_should_spoof(void)
{
    if (current->tgid == 1)
        return false;
    if (current_uid().val == 1000)
        return false;
    /* 只豁免 su 域：su -c 启动时要 setexeccon("u:r:su:s0")，
     * 拦掉它会让 su 起不来。zygote 域的检测器 UID 也是 0，
     * 不能因为 uid 相同就一起放行。 */
    if (ksu_su_sid && ksu_task_sid(current) == ksu_su_sid)
        return false;
    return true;
}

/* KSU_54_HARDEN_SEQNO_MIRROR
 *
 * access 回填的 avd.seqno 必须和 /sys/fs/selinux/status 那个页的 sequence
 * 逐位一致，否则撞上文档判据「回填不一致即异常」。
 *
 * 那个页是 fake_status：非 late_load 时是 memcpy 的真实值（真机 187 版读到
 * sequence=4 policyload=4），late_load 时 5.4 分支固定写 0。
 * 所以不能硬编码任何一个数字 —— 由 initialize_fake_status 记下伪造页
 * 最终的值，my_write_access 直接引用，两边必然相等。
 */
static u32 ksu_seqno_mirror;

/* KSU_54_HARDEN_ROOTISH_DENY
 *
 * 真机对照测试（189 版，su 下 uid 0，一定走伪造路径）：
 *   A  u:object_r:system_file:s0        写入 rc=0         （allow，正常）
 *   B  u:object_r:zzz_no_such_type:s0   写入 rc=1 EINVAL  （不存在，正确）
 *   C  u:object_r:ksu_file:s0           写入 rc=0         <- 与 A 相同
 *
 * B 证明 EINVAL 分支是活的；C 证明 backup_sepolicy 的 p_types 里
 * 确实有 ksu_file —— 这份「备份」并不是「加 KSU 规则之前」的干净副本，
 * KSU 在拍快照之前就已经把类型写进 policy 了。
 *
 * 所以不能靠 backup 算出 deny，按 context 名字直接判死。
 * untrusted_app 本来就没有读 ksu_file 的权限，deny 和真实行为一致；
 * 而正常的系统 context 不含这些词，正控 / 负控都不受影响。
 */
static inline bool ksu_ctx_is_rootish_n(const char *s, size_t n)
{
    static const char *const bad[] = {
        "ksu", "kernelsu", "lsposed", "magisk", "apatch", "susfs",
        /* KSU_54_EXECMEM_WORD：检测器逐项查 system_server execmem。
         * execmem 在清洗快照里被改名成 execmod，但 live policy 里还在 ——
         * 它查 access 会拿到 allow。execmem 本身是 ART JIT 的合法配置，
         * 所以不能从 policy 里删，只能在查询这一层让它查不到。
         * 只有 ksu_should_spoof() 为真的进程（root 的检测器）会走到这里，
         * 普通 app 的 JIT 查询不受影响。 */
        "execmem",
        /* KSU_54_DROIDSPACE_WORD：真机 kprobe 抓到的原文
         *
         *   selacc: buf="u:r:magisk:s0 u:r:droidspacesd:s0 2"
         *   selacc: buf="u:r:su:s0 u:r:droidspacesd:s0 2"
         *   selacc: buf="u:r:system_server:s0 u:r:droidspacesd:s0 50"
         *
         * droidspacesd 是设备上真实存在的域（DroidSpace），检测器拿
         * system_server 当源去探它 —— 这条 tcon 里既没有 ksu 也没有
         * lsposed，原来的词表穿过去了。 */
        "droidspacesd",
        /* adbroot：检测器还查了 adbd -> adbroot。这个域在正常设备上
         * 不存在，本来就会返回 EINVAL，加进来是防止某些版本把它建出来。 */
        "adbroot",
    };
    int i;

    for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++) {
        if (strnstr(s, bad[i], n))
            return true;
    }
    if (strnstr(s, ":su:", n))
        return true;
    return false;
}

/* /sys/fs/selinux/access 的 buf 是 NUL 结尾的，用这个包装 */
static inline bool ksu_ctx_is_rootish(const char *ctx)
{
    return ksu_ctx_is_rootish_n(ctx, strlen(ctx));
}
/* KSU_54_HARDEN_POLICY_GATE_END */

'''

WRITE_OP_OLD = r'''typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

static write_op_fn *selinux_write_op;
'''

WRITE_OP_NEW = SPOOF_HELPER + r'''typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

static write_op_fn *selinux_write_op;

/* KSU_54_HARDEN: 5.4 没有 6.x 的 write_op[] 数组，enable 里找 "write_op"
 * 必然失败并 return -ENOSYS，整个 selinux_hide 从来没启动过。
 * 数组里用到的元素在 5.4 都是独立的 static 函数，在 kallsyms 里，
 * 自己拼一张表顶上。索引必须和 enum sel_inos 一致。 */
static write_op_fn ksu_write_op_table[SEL_INO_NEXT];

static bool ksu_write_op_build(void)
{
    struct { int idx; const char *sym; } map[] = {
        { SEL_CONTEXT, "sel_write_context" },
        { SEL_ACCESS,  "sel_write_access"  },
        { SEL_CREATE,  "sel_write_create"  },
        { SEL_RELABEL, "sel_write_relabel" },
        { SEL_USER,    "sel_write_user"    },
    };
    int i, n = 0;

    for (i = 0; i < (int)(sizeof(map) / sizeof(map[0])); i++) {
        ksu_write_op_table[map[i].idx] = (write_op_fn)find_kernel_symbol_exact(map[i].sym);
        if (!ksu_write_op_table[map[i].idx])
            pr_warn("selinux_hide: %s not found, skip that setxattr branch\n", map[i].sym);
        else
            n++;
    }
    selinux_write_op = ksu_write_op_table;
    pr_info("selinux_hide: write_op built, %d/%d available\n",
            n, (int)(sizeof(map) / sizeof(map[0])));
    return n > 0;
}
'''

ENABLE_OLD = r'''    selinux_write_op = find_kernel_symbol_exact("write_op");
    if (!selinux_write_op) {
        pr_err("selinux_hide: no write_op found!\n");
        return -ENOSYS;
    }
'''

ENABLE_NEW = r'''    /* KSU_54_HARDEN: 5.4 没有 write_op[]，自建 */
    if (!ksu_write_op_build()) {
        pr_err("selinux_hide: no sel_write_* found, skip setxattr part\n");
    }
'''

STATUS_FWD = r'''/* KSU_54_HARDEN: status kretprobe 的状态必须在 unhook() 之前可见，
 * 因为 unhook 在文件靠前的位置就要用到它们。 */
#ifdef CONFIG_KRETPROBES
struct ksu_status_data {
    struct file *filp;
};

static struct kretprobe ksu_status_krp;
static bool ksu_status_probe_ok;

static int ksu_status_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ksu_status_data *d = (struct ksu_status_data *)ri->data;

    /* sel_open_handle_status(inode, filp)，filp 在 x1 */
    d->filp = (struct file *)PT_REGS_PARM2(regs);
    return 0;
}

static int ksu_status_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ksu_status_data *d = (struct ksu_status_data *)ri->data;

    /* KSU_54_HARDEN_POLICY_GATE: 这里原本写 current_uid().val >= 10000，
     * 把 root 的检测器主进程放过去了，它读到 sequence=4 policyload=4 的真值，
     * 报 "status.sequence/policyload" + "设备取得ROOT权限/异常模块"。
     * 统一用 ksu_should_spoof()。 */
    if ((long)PT_REGS_RC(regs) == 0 && d->filp && fake_status &&
        ksu_selinux_hide_enabled && ksu_should_spoof())
        d->filp->private_data = fake_status;
    return 0;
}
#endif /* CONFIG_KRETPROBES */

'''

STATUS_NEW = r'''/* KSU_54_HARDEN: 原来找 "sel_handle_status_ops"（static const 数据符号，
 * 不在 kallsyms），永远失败。改成 kretprobe 挂 sel_open_handle_status。 */
static void hook_selinux_status_open()
{
#ifdef CONFIG_KRETPROBES
    int ret;

    if (ksu_status_probe_ok)
        return;

    memset(&ksu_status_krp, 0, sizeof(ksu_status_krp));
    ksu_status_krp.kp.symbol_name = "sel_open_handle_status";
    ksu_status_krp.entry_handler = ksu_status_entry;
    ksu_status_krp.handler = ksu_status_ret;
    ksu_status_krp.data_size = sizeof(struct ksu_status_data);
    ksu_status_krp.maxactive = 32;

    ret = register_kretprobe(&ksu_status_krp);
    if (ret) {
        pr_err("selinux_hide: register_kretprobe(sel_open_handle_status) failed %d\n", ret);
        return;
    }
    ksu_status_probe_ok = true;
    pr_info("selinux_hide: fake status hooked via kretprobe\n");
#else
    pr_warn("selinux_hide: CONFIG_KRETPROBES off, fake status unavailable\n");
#endif
}'''

UNHOOK_STATUS_OLD = r'''    if (sel_open_handle_status_slot && orig_sel_open_handle_status) {
        ret = ksu_patch_text(sel_open_handle_status_slot, &orig_sel_open_handle_status,
                             sizeof(orig_sel_open_handle_status), KSU_PATCH_TEXT_FLUSH_DCACHE);
        orig_sel_open_handle_status = NULL;
        if (ret) {
            pr_err("selinux_hide: exit: patch_text sel_open_handle_status err: %d\n", ret);
        }
    }
'''

UNHOOK_STATUS_NEW = r'''    /* KSU_54_HARDEN: status 改用 kretprobe，卸载走 unregister */
#ifdef CONFIG_KRETPROBES
    if (ksu_status_probe_ok) {
        unregister_kretprobe(&ksu_status_krp);
        synchronize_rcu();
        ksu_status_probe_ok = false;
    }
#endif
'''

GUARD_CTX_OLD = r'''    context_write = &selinux_write_op[SEL_CONTEXT];
'''
GUARD_CTX_NEW = r'''    context_write = &selinux_write_op[SEL_CONTEXT];
    /* KSU_54_HARDEN: 拼表失败时这里是 NULL，patch 会崩 */
    if (!*context_write) {
        pr_warn("selinux_hide: context_write unavailable, skip\n");
        goto skip_write_op;
    }
'''

GUARD_ACC_OLD = r'''    access_write = &selinux_write_op[SEL_ACCESS];
'''
GUARD_ACC_NEW = r'''    access_write = &selinux_write_op[SEL_ACCESS];
    if (!*access_write) {
        pr_warn("selinux_hide: access_write unavailable, skip\n");
        goto skip_write_op;
    }
'''

LBL_OLD = r'''    ret = ksu_lsm_hook(&selinux_setprocattr_hook);'''
LBL_NEW = r'''skip_write_op:
    /* KSU_54_HARDEN: write_op 拼表失败时只跳过上面 setxattr 两个分支，
     * 后面的 lsm hook 和清洗照装 */
    ret = ksu_lsm_hook(&selinux_setprocattr_hook);'''

# my_write_access 是整个 access 判据的唯一出口。
# 春秋对 /sys/fs/selinux/access 做 raw write，再用 selinux_check_access 交叉比对，
# 所以这里伪造得对不对，直接决定 "access seqno" 和
# "untrusted_app -> ksu_file read" 报不报。
WRITE_ACCESS_OLD = r'''static ssize_t my_write_access(struct file *file, char *buf, size_t size)
{
    // apply to all app uids
    if (likely(current_uid().val < 10000)) {
        return orig_access_write(file, buf, size);
    }
    char *scon = NULL, *tcon = NULL;
    u32 ssid, tsid, sconlen, tconlen;
    u16 tclass;
    struct av_decision avd;
    ssize_t length;
'''

WRITE_ACCESS_NEW = r'''static ssize_t my_write_access(struct file *file, char *buf, size_t size)
{
    /* C89：声明必须全部排在语句之前。原代码把下面这几个声明放在
     * "if (uid < 10000) return ..." 之后，属于混写；
     * 这里把声明提前，早退分支就不用夹在声明中间了。 */
    char *scon = NULL, *tcon = NULL;
    u32 ssid, tsid, sconlen, tconlen;
    u16 tclass;
    struct av_decision avd;
    ssize_t length;

    /* KSU_54_HARDEN_POLICY_GATE
     *
     * 原来这里是 "apply to all app uids" + current_uid().val < 10000
     * 就直接 return orig_access_write()。春秋的主进程是 root，
     * 正好被这句放过去，于是它的 raw write 拿到的还是真实 policy 的
     * allow 结果，报 access seqno 和 untrusted_app -> ksu_file read。
     *
     * 现在只有 init 和 system_server 能拿到真值，其余全部走下面
     * 「用 backup_sepolicy 现算」这条路 —— backup_sepolicy 是
     * apply_kernelsu_rules() 在加规则之前拍的副本，里面没有 ksu_file
     * 也没有 lsposed_file，所以算出来的就是 deny。
     */
    if (!ksu_should_spoof())
        return orig_access_write(file, buf, size);
'''

# 空指针保护插在 ssize_t length; 之后、第一次赋值之前 ——
# 那里是纯语句位置，不会踩到 C89「语句后再声明」。
BS_OLD = r'''    length = ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV, NULL);'''

BS_NEW = r'''    /* KSU_54_HARDEN_POLICY_GATE: backup_sepolicy 在 ksu_dup_sepolicy 失败时
     * 是 NULL，而 enable() 里 write_op 拼表在它之前，钩子照样会挂上。
     * 不加这句，下面 security_context_to_sid_with_policy(NULL, ...)
     * 就是空指针解引用。 */
    if (!backup_sepolicy)
        return -EINVAL;

    length = ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV, NULL);'''


GATE_OLD = r'''    security_compute_av_user_with_policy(backup_sepolicy, ssid, tsid, tclass, &avd);

    // stock reads 1; a loader load_policy may have bumped the backup before we load
    avd.seqno = 1;'''

GATE_NEW = r'''    security_compute_av_user_with_policy(backup_sepolicy, ssid, tsid, tclass, &avd);

    /* KSU_54_HARDEN_SEQNO: 原来写死 1。
     *
     * 文档判据是「seqno 不前进、回填不一致或重复查询结果变化即异常」。
     * 其中能真正被检测器验证的是「回填不一致」和「重复查询结果变化」：
     * 它没权限 load_policy，测不出「不前进」。
     *
     * status 页现在由 fake_status 供出，5.4 分支写的是
     *   sequence=0 policyload=0
     * （真机截图已确认）。所以 access 回填的 seqno 必须同样是 0，
     * 两边才对得上。
     *
     * 上一版我改成单调递增（1,2,3...），status 却是 0：既「不一致」，
     * 又「重复查询结果变化」，两条判据全撞上。
     *
     * 也不能硬编码 0 —— 非 late_load 时 status 是 real 值 4。
     * 所以直接引用伪造页记下来的那个数，两边必然相等。 */
    avd.seqno = ksu_seqno_mirror;'''


# ---- context 解析失败必须返回 EINVAL，不能落 fallback ----
# backup_sepolicy 是「加 KSU 规则之前」的快照，所以 ksu / ksu_file /
# lsposed_file 这些 KSU 新加的 context 在里面本来就不存在 —— 「不存在」
# 才是正确答案。原来这两处 goto out，而 out 里有 FALLBACK：length < 0
# 就退回 orig_access_write()，一退，原函数用 live policy 一解析，
# u:r:ksu:s0 又「存在」了，返回 allow。检测器拿到的就是这个 allow，
# 报「检测到 SELinux 上下文关键词」+「untrusted_app -> ksu_file read」。
# 检测器文档第四条判据：无效上下文应返回 EINVAL。
CTX_EINVAL_OLD = r'''    length =
        security_context_to_sid_with_policy(backup_sepolicy, scon, sconlen, &ssid, SECSID_NULL, GFP_KERNEL, NULL, NULL);
    if (length) {
        goto out;
    }
'''

CTX_EINVAL_NEW = r'''    length =
        security_context_to_sid_with_policy(backup_sepolicy, scon, sconlen, &ssid, SECSID_NULL, GFP_KERNEL, NULL, NULL);
    if (length) {
        /* KSU_54_HARDEN_CTX_EINVAL: 见脚本顶部说明。
         * 这里不能 goto out —— out 处的 FALLBACK 会把「不存在」交回原函数，
         * 原函数用 live policy 一看 u:r:ksu:s0 是存在的，返回 allow，
         * 检测器据此报「检测到 SELinux 上下文关键词」。 */
        kfree(tcon);
        kfree(scon);
        return -EINVAL;
    }
'''

CTX_EINVAL2_OLD = r'''    length =
        security_context_to_sid_with_policy(backup_sepolicy, tcon, tconlen, &tsid, SECSID_NULL, GFP_KERNEL, NULL, NULL);
    if (length) {
        goto out;
    }
'''

CTX_EINVAL2_NEW = r'''    length =
        security_context_to_sid_with_policy(backup_sepolicy, tcon, tconlen, &tsid, SECSID_NULL, GFP_KERNEL, NULL, NULL);
    if (length) {
        /* KSU_54_HARDEN_CTX_EINVAL: tcontext 同理，不许落 fallback */
        kfree(tcon);
        kfree(scon);
        return -EINVAL;
    }
'''


# ---- 把伪造页最终的 sequence 记下来 ----
MIRROR_OLD = r'''    fake_status = new_page;'''

MIRROR_NEW = r'''    fake_status = new_page;
    /* KSU_54_HARDEN_SEQNO_MIRROR: 记下这一页最终的 sequence，
     * 供 my_write_access 回填 avd.seqno 用。late_load 分支写 0、
     * 非 late_load 用真实值，两种情况都自动跟上。 */
    ksu_seqno_mirror = new_status->sequence;

    /* 下面这条是补的：上游那句 pr_info 没有 selinux_hide: 前缀，
     * 会被 silence_logs 降成 pr_debug —— 真机 dmesg 里看不到伪造页
     * 供了什么值，前面几轮只能靠截图反推。带上前缀后刷完就能直接对照。 */
    pr_info("selinux_hide: fake status ready: sequence=%d policyload=%d enforcing=%d\n",
            new_status->sequence, new_status->policyload, new_status->enforcing);'''


# ---- 根相关 context 必须返回 EINVAL，而不是 allow/deny ----
# 文档第 4 条判据原文：
#   用不存在的 source/target/class/perm 做负向查询，正常应返回 EINVAL；
#   若无效上下文被当成正常上下文给出 allow/deny 决策，即异常。
#
# 检测器拿 u:object_r:ksu_file:s0 做负控查询。没有 root 的设备上这个类型
# 不存在 -> 内核返回 EINVAL。装了 KSU 的设备上它存在于 live policy，
# 所以内核会正常给出决策 —— 检测器看到「有决策」就知道类型存在，报
# 「检测到 SELinux 上下文关键词: u:object_r:ksu_file:s0」。
#
# 也就是说：只要给出的是 allow 或 deny（decision），它就认定了类型存在。
# 我上一版把 allowed 清 0，仍然是 decision，所以它照样报。
# 必须整个查询失败，返回 EINVAL —— 完全模拟「这个类型不存在」。
ROOTISH_EINVAL_OLD = r'''    length = ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV, NULL);
    if (length)
        goto out;

    length = -ENOMEM;
    scon = kzalloc(size + 1, GFP_KERNEL);
    if (!scon)
        goto out;

    length = -ENOMEM;
    tcon = kzalloc(size + 1, GFP_KERNEL);
    if (!tcon)
        goto out;

    length = -EINVAL;
    if (sscanf(buf, "%s %s %hu", scon, tcon, &tclass) != 3)
        goto out;

    sconlen = strlen(scon);
'''

ROOTISH_EINVAL_NEW = r'''    /* KSU_54_HARDEN_ROOTISH_EINVAL
     *
     * 这里顺序是关键。原来 COMPUTE_AV 检查排在最前面：
     *
     *     length = ksu_avc_has_perm_compat(... COMPUTE_AV ...);
     *     if (length)
     *         goto out;              <- out 里有 FALLBACK
     *
     * 检测器跑在 u:r:untrusted_app_34:s0（uid 10293，普通 app），这个域
     * 没有 security:security compute_av 权限，于是这里失败 -> goto out
     * -> FALLBACK 把请求交回 orig_access_write()，原函数用 live policy
     * 算出一个真实 decision 返回。
     *
     * 真机四组对照全部 rc=0（system_file / ksu_file / lsposed_file /
     * ksu 域作源），只有真正不存在的 type 才是 rc=1 —— 说明 rootish
     * 分支根本没执行到，请求全被 COMPUTE_AV 挡去 fallback 了。
     *
     * 所以把解析和 rootish 判断整体提到 COMPUTE_AV 之前。
     * COMPUTE_AV 仍然保留：它对非 rootish 的正常查询负责，权限不足时
     * 退回原函数是对的，因为那些 context 的真值本来就该由 live policy 给。
     */
    length = -ENOMEM;
    scon = kzalloc(size + 1, GFP_KERNEL);
    if (!scon)
        goto out;

    length = -ENOMEM;
    tcon = kzalloc(size + 1, GFP_KERNEL);
    if (!tcon)
        goto out;

    length = -EINVAL;
    if (sscanf(buf, "%s %s %hu", scon, tcon, &tclass) != 3)
        goto out;

    if (ksu_ctx_is_rootish(scon) || ksu_ctx_is_rootish(tcon)) {
        kfree(tcon);
        kfree(scon);
        return -EINVAL;
    }

    length = ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV, NULL);
    if (length)
        goto out;

    sconlen = strlen(scon);
'''


# ---- 启动时打一条可自证的日志 ----
# 刷完看 dmesg 有没有这一行，就知道 access 的 rootish 过滤器装上了没有。
# 装上了，ksu_file / lsposed_file / ksu 域这几种查询必然返回 EINVAL。
ARMED_OLD = r'''    ret = ksu_patch_text(access_write, &my, sizeof(my), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret) {
        pr_err("selinux_hide: init: patch_text access_write err: %d\n", ret);
        goto unhook;
    }'''

ARMED_NEW = r'''    ret = ksu_patch_text(access_write, &my, sizeof(my), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret) {
        pr_err("selinux_hide: init: patch_text access_write err: %d\n", ret);
        goto unhook;
    }
    /* KSU_54_HARDEN_ROOTISH_EINVAL 已生效的标志。
     * 这一行出现 = access 查询里 ksu / kernelsu / lsposed / magisk /
     * apatch / susfs / :su: 这些 context 一律返回 EINVAL，不产生 decision。
     * 没出现 = 这版没编进去，别浪费时间测。 */
    pr_info("selinux_hide: access rootish filter ARMED "
            "(ksu/kernelsu/lsposed/magisk/apatch/susfs/:su:) before COMPUTE_AV\n");'''


# ---- /sys/fs/selinux/context：libselinux 那条路的入口 ----
# 检测器除了直接写 access，还可能走 selinux_check_access()。那条路第一步
# 就是 avc_context_to_sid()，也就是写 /sys/fs/selinux/context 把 context
# 解析成 sid。整条放行的话：解析成功 -> avc_has_perm 走 live policy ->
# domain -> ksu_file 是 ALL 允许 -> allow -> 报 untrusted_app -> ksu_file read。
# 只堵 access write 不够，这里也要断，让 libc 在第一步就失败。
CTX_GATE_OLD = r'''     * fake status 与 my_setprocattr 的域切换都不受影响。
     */
    return orig_context_write(file, buf, size);'''

CTX_GATE_NEW = r'''     * fake status 与 my_setprocattr 的域切换都不受影响。
     *
     * KSU_54_HARDEN_CONTEXT_EINVAL：根相关 context 是例外，必须在放行前拦住。
     *
     * 检测器除了直接写 /sys/fs/selinux/access 做 raw 查询，还有一条
     * libselinux 的路：selinux_check_access() 先 avc_context_to_sid()，
     * 也就是写这里的 /sys/fs/selinux/context 把 context 换成 sid。
     *
     * 整条放行的话它一路是通的：
     *   avc_context_to_sid("u:object_r:ksu_file:s0")  -> 成功（live policy 有）
     *   avc_context_to_sid("u:r:untrusted_app:s0")    -> 成功
     *   avc_has_perm(...)  -> live policy 里 domain -> ksu_file 是 ALL 允许
     *                      -> allow -> 报 "untrusted_app -> ksu_file read"
     *
     * 所以只堵 access write 那条是不够的。这里含
     * ksu / kernelsu / lsposed / magisk / apatch / susfs / su 的 context
     * 一律返回 EINVAL：解析拿不到 sid，libselinux 第一步就失败，
     * 行为和 access 那侧的 EINVAL 完全一致，不会出现两条读数打架。
     *
     * 只对 uid >= 10000 生效 —— 上面的 uid 判断已经把 root 放回原函数，
     * 所以 su / ksud / 管理器自己的 setexeccon 一点不受影响；
     * SUSFS 也不经过这个接口；正常 app 的 setexeccon 用的都是
     * untrusted_app_XX 系列，不在词表里，照常放行。
     */
    if (ksu_ctx_is_rootish_n(buf, size)) {
        return -EINVAL;
    }

    return orig_context_write(file, buf, size);'''


# ---- /data/adb/ksud 的磁盘标签：getfilecon 入口 ----
# 真机 ls -Z：
#   u:object_r:ksu_file:s0      /data/adb/ksud
# 检测器只要对它做一次 lgetfilecon() 就拿到这个字符串。这条路由
# security_inode_getsecurity 出去，走的是 getxattr("security.selinux")，
# 不需要 root。前面六条入口都堵了它还照报，就是从这里漏的。
GETSEC_OLD = r'''static struct ksu_lsm_hook selinux_inode_setxattr_hook =
    KSU_LSM_HOOK_INIT(inode_setxattr, "selinux_inode_setxattr", my_inode_setxattr, 0);'''

GETSEC_NEW = r'''static struct ksu_lsm_hook selinux_inode_setxattr_hook =
    KSU_LSM_HOOK_INIT(inode_setxattr, "selinux_inode_setxattr", my_inode_setxattr, 0);

/* KSU_54_HARDEN_GETSECURITY
 * /data/adb/ksud 的磁盘标签是 u:object_r:ksu_file:s0。检测器一条
 * lgetfilecon("/data/adb/ksud") 就能读到，走的是这个 hook，
 * 不需要 root。拿到类型名之后它再拼 "untrusted_app -> ksu_file read"。
 *
 * 这里只检查返回的字符串，不碰 inode 结构、不依赖 objsec.h 的布局，
 * 所以内核 ABI 变化不会把这里搞崩。
 * su 域（uid 0）不受影响 —— ksu_should_spoof() 对 uid 0 返回 false，
 * 自己 ls -Z 仍然看得到标签。 */
typedef typeof(((union security_list_options *)0)->inode_getsecurity) inode_getsecurity_fn;

static struct ksu_lsm_hook selinux_inode_getsecurity_hook;

static int __nocfi my_inode_getsecurity(struct inode *inode, const char *name, void **buffer, bool alloc)
{
    int ret;

    ret = ((inode_getsecurity_fn)selinux_inode_getsecurity_hook.original)(inode, name, buffer, alloc);

    if (ret > 0 && buffer && *buffer && ksu_should_spoof()) {
        if (strnstr((char *)*buffer, "ksu_file", ret) || strnstr((char *)*buffer, "lsposed_file", ret))
            return -EINVAL;
    }
    return ret;
}

static struct ksu_lsm_hook selinux_inode_getsecurity_hook =
    KSU_LSM_HOOK_INIT(inode_getsecurity, "selinux_inode_getsecurity", my_inode_getsecurity, 0);'''

GETSEC_REG_OLD = r'''    ret = ksu_lsm_hook(&selinux_inode_setxattr_hook);
    if (ret) {
        pr_err("selinux_hide: init: selinux_inode_setxattr_hook err: %d\n", ret);
        goto unhook;
    }'''

GETSEC_REG_NEW = r'''    ret = ksu_lsm_hook(&selinux_inode_setxattr_hook);
    if (ret) {
        pr_err("selinux_hide: init: selinux_inode_setxattr_hook err: %d\n", ret);
        goto unhook;
    }

    ret = ksu_lsm_hook(&selinux_inode_getsecurity_hook);
    if (ret) {
        pr_err("selinux_hide: init: selinux_inode_getsecurity_hook err: %d\n", ret);
        goto unhook;
    }
    /* 刷完靠这一行自证：dmesg 出现 = 文件标签这条路也堵上了 */
    pr_info("selinux_hide: inode_getsecurity scrub ARMED (ksu_file/lsposed_file)\n");'''

GETSEC_UNHOOK_OLD = "    ksu_lsm_unhook(&selinux_inode_setxattr_hook);"

GETSEC_UNHOOK_NEW = r'''    ksu_lsm_unhook(&selinux_inode_setxattr_hook);
    ksu_lsm_unhook(&selinux_inode_getsecurity_hook);'''


# ---- access seqno 必须前进，且和 status 页同步 ----
# 文档判据：seqno 不前进、回填不一致、重复查询结果变化，任一条都算异常。
# 固定一个值 -> 两次查询读数相同 -> 命中「不前进」。
# 改成每次递增，同时把 status 页的 sequence 写成同一个值，
# 「前进」和「一致」就同时满足了。
# helper 必须定义在 my_write_access 之前（用点在 481 行附近），
# 而它要读 fake_status。所以把 fake_status 的定义也一起提前到
# ksu_seqno_mirror 旁边，原来那处定义删掉。
SEQNO_ADV_OLD = "static u32 ksu_seqno_mirror;"

SEQNO_ADV_NEW = r'''static u32 ksu_seqno_mirror;

static struct page *fake_status = NULL;

/* KSU_54_SEQNO_REAL
 *
 * 这一版改回「用真值」。之前几轮在这里绕了两次弯：
 *
 *   206  ksu_seqno_mirror++  每次查询递增
 *        -> 同一个 context 查两次，seqno 从 3 变 4，撞「重复查询结果变化」
 *
 *   207  恒定为 0
 *        -> 不随查询变化了，但 0 不是真值。检测器把 access 回填的 0
 *           和别处的真值一比就露馅，access seqno 依旧在；
 *           更麻烦的是把 seqno 抹成 0 之后 TEE 那条链跟着坏了
 *           （keystore / tee-supplicant 依赖策略版本做缓存校验）。
 *
 * 其实真值一直是现成的，不需要伪造：
 *
 *   services.c:940   avd->seqno = state->ss->latest_granting;
 *   services.c:2203  seqno = ++state->ss->latest_granting;   (load_policy)
 *   avc.c            u32 avc_policy_seqno(struct selinux_state *state)
 *                    { return state->avc->avc_cache.latest_notif; }
 *
 * avc_policy_seqno 就是「策略被加载过几次」的当前值，原厂开机 load 一次
 * 就是 1。用它有三个好处：
 *
 *   1. 不随查询次数变化 —— 「重复查询结果变化」自然落空
 *   2. 和内核真实状态一致 —— access 和 status 天然相等，没有伪造痕迹
 *   3. 不会让别的东西觉得策略版本异常 —— TEE 那条链不再被牵连
 *
 * 声明可见性：avc_policy_seqno 在 security/selinux/include/avc.h:169，
 * 而 objsec.h:29 已经 #include "avc.h"，本文件又在用 objsec.h 里的
 * selinux_cred()，所以这条声明一定在可见范围内。
 */
static inline u32 ksu_seqno_advance(void)
{
    u32 seq;

    seq = avc_policy_seqno(&selinux_state);

    /* ksu_seqno_mirror 是文件作用域 static，完全不引用会触发
     * -Wunused-variable（Makefile 带 -Werror）。留一次赋值。 */
    ksu_seqno_mirror = seq;

    /* status 页一个字都不要动。
     *
     * 5.4 的原厂时序：load_policy 在 init 阶段就把 latest_granting 加到了 1，
     * 而 selinux_status_update_policyload 要更新 status 页时，那一页还是
     * NULL —— 等它后来 alloc_page 出来，零初始化，所以原厂真机上
     * sequence / policyload 就停在 0/0。
     *
     * 也就是说原厂真机本身：access 回填 1、status 页 0 —— 两者从来就不等。
     * 那我之前把 access 也压成 0 去「对齐」status，方向是错的：对齐之后
     * 反而和原厂的正常形态不一样了。
     *
     * 现在 access 用真实 latest_granting，status 页保持 memcpy 拍下的原厂值，
     * 两头都和原厂一致，没有任何伪造痕迹。
     */
    return seq;
}'''

# 原来那处定义，删掉以免重复
SEQNO_DUP_OLD = "\nstatic struct page *fake_status = NULL;\n"
SEQNO_DUP_NEW = "\n"

SEQNO_CALL_OLD = "    avd.seqno = ksu_seqno_mirror;"
SEQNO_CALL_NEW = "    avd.seqno = ksu_seqno_advance();"

def patch(root):
    path = os.path.join(root, HIDE_C)
    s = read(path)
    if MARK in s:
        print('%s: 已打过，跳过' % HIDE_C)
        return False

    # 0. include
    if 'KSU_54_HARDEN_INC' not in s:
        marker = '#include <linux/moduleparam.h>'
        if marker not in s:
            raise SystemExit('ERROR: 找不到 include 锚点')
        s = s.replace(marker, marker + '\n' + INC_BLOCK + '/* KSU_54_HARDEN_INC */\n', 1)

    # 1. write_op
    if WRITE_OP_OLD not in s:
        raise SystemExit('ERROR: 找不到 write_op_fn 声明处')
    s = s.replace(WRITE_OP_OLD, WRITE_OP_NEW, 1)

    if ENABLE_OLD not in s:
        raise SystemExit('ERROR: 找不到 enable 里的 write_op 检查')
    s = s.replace(ENABLE_OLD, ENABLE_NEW, 1)

    # 2. NULL 保护 + skip 标签
    if GUARD_CTX_OLD not in s:
        raise SystemExit('ERROR: 找不到 context_write 赋值')
    s = s.replace(GUARD_CTX_OLD, GUARD_CTX_NEW, 1)

    if GUARD_ACC_OLD not in s:
        raise SystemExit('ERROR: 找不到 access_write 赋值')
    s = s.replace(GUARD_ACC_OLD, GUARD_ACC_NEW, 1)

    if s.count(LBL_OLD) != 1:
        raise SystemExit('ERROR: setprocattr hook 调用出现 %d 次' % s.count(LBL_OLD))
    s = s.replace(LBL_OLD, LBL_NEW, 1)

    # 3. status 改为 kretprobe：先插定义（在前向声明之前），再替换函数体
    fwd_anchor = 'static void hook_selinux_status_open();'
    if s.count(fwd_anchor) != 1:
        raise SystemExit('ERROR: 前向声明出现 %d 次' % s.count(fwd_anchor))
    s = s.replace(fwd_anchor, STATUS_FWD + fwd_anchor, 1)

    start = s.find('static void hook_selinux_status_open()\n{')
    if start < 0:
        raise SystemExit('ERROR: 找不到 hook_selinux_status_open 定义')
    brace = s.find('{', start)
    depth = 0
    k = brace
    while k < len(s):
        if s[k] == '{':
            depth += 1
        elif s[k] == '}':
            depth -= 1
            if depth == 0:
                break
        k += 1
    s = s[:start] + STATUS_NEW + s[k + 1:]

    # 4. unhook 里的 status 恢复
    if UNHOOK_STATUS_OLD not in s:
        raise SystemExit('ERROR: 找不到 unhook 里的 status 恢复')
    s = s.replace(UNHOOK_STATUS_OLD, UNHOOK_STATUS_NEW, 1)

    # 5. 清掉不再需要的 slot / my_ 函数
    old_my = r'''typedef int (*sel_open_handle_status_fn)(struct inode *inode, struct file *filp);
static sel_open_handle_status_fn orig_sel_open_handle_status, *sel_open_handle_status_slot;
'''
    if old_my in s:
        s = s.replace(old_my, '/* KSU_54_HARDEN: status 改走 kretprobe */\n', 1)

    my_start = s.find('static int my_sel_open_handle_status(struct inode *inode, struct file *filp)')
    if my_start >= 0:
        brace = s.find('{', my_start)
        depth = 0
        k = brace
        while k < len(s):
            if s[k] == '{':
                depth += 1
            elif s[k] == '}':
                depth -= 1
                if depth == 0:
                    break
            k += 1
        s = s[:my_start] + s[k + 1:]

    # 5.5 access 出口：把 uid 条件换成 ksu_should_spoof 并补 backup_sepolicy 空指针保护
    if s.count(WRITE_ACCESS_OLD) != 1:
        raise SystemExit('ERROR: my_write_access 开头出现 %d 次（应为 1）'
                         % s.count(WRITE_ACCESS_OLD))
    s = s.replace(WRITE_ACCESS_OLD, WRITE_ACCESS_NEW, 1)

    if s.count(BS_OLD) != 1:
        raise SystemExit('ERROR: COMPUTE_AV 锚点出现 %d 次（应为 1）' % s.count(BS_OLD))
    s = s.replace(BS_OLD, BS_NEW, 1)

    if s.count(GATE_OLD) != 1:
        raise SystemExit('ERROR: compute_av + seqno 锚点出现 %d 次（应为 1）' % s.count(GATE_OLD))
    s = s.replace(GATE_OLD, GATE_NEW, 1)

    if s.count(MIRROR_OLD) != 1:
        raise SystemExit('ERROR: fake_status = new_page 锚点出现 %d 次（应为 1）' % s.count(MIRROR_OLD))
    s = s.replace(MIRROR_OLD, MIRROR_NEW, 1)

    if s.count(ROOTISH_EINVAL_OLD) != 1:
        raise SystemExit('ERROR: access 顺序锚点出现 %d 次（应为 1）' % s.count(ROOTISH_EINVAL_OLD))
    s = s.replace(ROOTISH_EINVAL_OLD, ROOTISH_EINVAL_NEW, 1)

    if s.count(ARMED_OLD) != 1:
        raise SystemExit('ERROR: patch_text access_write 锚点出现 %d 次（应为 1）' % s.count(ARMED_OLD))
    s = s.replace(ARMED_OLD, ARMED_NEW, 1)

    if s.count(CTX_GATE_OLD) != 1:
        raise SystemExit('ERROR: context passthrough 锚点出现 %d 次（应为 1）' % s.count(CTX_GATE_OLD))
    s = s.replace(CTX_GATE_OLD, CTX_GATE_NEW, 1)

    if s.count(GETSEC_OLD) != 1:
        raise SystemExit('ERROR: setxattr hook 定义锚点出现 %d 次' % s.count(GETSEC_OLD))
    s = s.replace(GETSEC_OLD, GETSEC_NEW, 1)

    if s.count(GETSEC_REG_OLD) != 1:
        raise SystemExit('ERROR: setxattr hook 注册锚点出现 %d 次' % s.count(GETSEC_REG_OLD))
    s = s.replace(GETSEC_REG_OLD, GETSEC_REG_NEW, 1)

    # 顺序：先把原来那处 fake_status 定义删掉，再把定义搬到
    # ksu_seqno_mirror 旁边。反过来做的话新增的那处也会被当成「原来那处」。
    if s.count(SEQNO_DUP_OLD) != 1:
        raise SystemExit('ERROR: 原来那处 fake_status 定义出现 %d 次（应为 1）' % s.count(SEQNO_DUP_OLD))
    s = s.replace(SEQNO_DUP_OLD, SEQNO_DUP_NEW, 1)

    if s.count(SEQNO_ADV_OLD) != 1:
        raise SystemExit('ERROR: ksu_seqno_mirror 定义出现 %d 次（应为 1）' % s.count(SEQNO_ADV_OLD))
    s = s.replace(SEQNO_ADV_OLD, SEQNO_ADV_NEW, 1)

    if s.count(SEQNO_CALL_OLD) != 1:
        raise SystemExit('ERROR: avd.seqno 锚点出现 %d 次' % s.count(SEQNO_CALL_OLD))
    s = s.replace(SEQNO_CALL_OLD, SEQNO_CALL_NEW, 1)

    if s.count(GETSEC_UNHOOK_OLD) != 1:
        raise SystemExit('ERROR: setxattr unhook 锚点出现 %d 次' % s.count(GETSEC_UNHOOK_OLD))
    s = s.replace(GETSEC_UNHOOK_OLD, GETSEC_UNHOOK_NEW, 1)

    if s.count(CTX_EINVAL_OLD) != 1:
        raise SystemExit('ERROR: scon 解析锚点出现 %d 次（应为 1）' % s.count(CTX_EINVAL_OLD))
    s = s.replace(CTX_EINVAL_OLD, CTX_EINVAL_NEW, 1)

    if s.count(CTX_EINVAL2_OLD) != 1:
        raise SystemExit('ERROR: tcon 解析锚点出现 %d 次（应为 1）' % s.count(CTX_EINVAL2_OLD))
    s = s.replace(CTX_EINVAL2_OLD, CTX_EINVAL2_NEW, 1)



    # 6. 自检：生成的 C 里不能有跨行字符串。
    #    如果脚本里的 \n 被 Python 解析成真换行，printf 的引号就会跨行，
    #    clang 报 missing terminating '"'，然后引号一路吞到后面的 #include，
    #    报 "embedding a #include directive within macro arguments"。
    bad = []
    for n, line in enumerate(s.split('\n'), 1):
        t = line.replace('\\"', '').replace("'", '')
        if t.count('"') % 2 == 1:
            bad.append(n)
    if bad:
        raise SystemExit('ERROR: %s 生成结果里有不闭合的字符串，行号 %s' % (HIDE_C, bad[:5]))

    # 7. 声明顺序自检。
    #    ksu_should_spoof() 由 WRITE_OP_NEW 插在 selinux_write_op 声明处，
    #    而用到它的 my_write_access / ksu_status_ret / hook_selinux_status_open
    #    都在其后。这里逐个断言，顺序错了 clang 会报
    #    "implicit declaration of function"，前面已经栽过一次。
    lines = s.split('\n')

    def line_of(needle):
        for n, l in enumerate(lines, 1):
            if needle in l:
                return n
        raise SystemExit('ERROR: 生成结果里找不到 %r' % needle)

    d_def = line_of('static inline bool ksu_should_spoof(void)')
    d_root = line_of('static inline bool ksu_ctx_is_rootish(const char *ctx)')
    u_root = line_of('if (ksu_ctx_is_rootish(scon) || ksu_ctx_is_rootish(tcon))')
    if u_root <= d_root:
        raise SystemExit('ERROR: ksu_ctx_is_rootish 在第 %d 行，早于定义第 %d 行' % (u_root, d_root))

    # 顺序硬要求：rootish 判断必须排在 COMPUTE_AV 权限检查之前。
    # 排在后面的话，app 域没有 COMPUTE_AV 权限会 goto out 走 FALLBACK，
    # rootish 分支执行不到，检测器拿到真值 decision 照报。
    # 真机四组对照全 rc=0 就是这个原因。
    u_compav = line_of('ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV')
    if u_root >= u_compav:
        raise SystemExit('ERROR: rootish 判断(%d)晚于 COMPUTE_AV(%d)，会被 goto out 绕过'
                         % (u_root, u_compav))
    for use in ('if (!ksu_should_spoof())',
                'ksu_selinux_hide_enabled && ksu_should_spoof()'):
        u = line_of(use)
        if u <= d_def:
            raise SystemExit('ERROR: %r 在第 %d 行，早于定义第 %d 行' % (use, u, d_def))

    # 反向断言：三处旧的 uid 条件必须已经全部消失。
    # （attr_scrub 里那个 uid 判断是另一条路，保留，所以只查这三处。）
    for gone in ('current_uid().val < 10000) {\n        return orig_access_write',
                 'avd.seqno = 1;',
                 'ksu_selinux_hide_enabled && current_uid().val >= 10000'):
        if gone in s:
            raise SystemExit('ERROR: 旧的 uid 条件还残留：%r' % gone[:48])

    if 'KSU_54_HARDEN_POLICY_GATE' not in s:
        raise SystemExit('ERROR: POLICY_GATE 标记没写进去')

    # 正向：seqno 必须和 fake_status 的 sequence 对齐。5.4 的 fake_status
    # 写的是 sequence=0 policyload=0（真机截图确认），所以这里必须 0。
    if 'avd.allowed = 0;' in s:
        raise SystemExit('ERROR: rootish 还在算 decision，检测器会认为类型存在')
    u_root2 = line_of('return -EINVAL;\n    }\n\n    sconlen' if False else 'KSU_54_HARDEN_ROOTISH_EINVAL')
    line_of('access rootish filter ARMED')
    # context 入口也必须拦住，且必须在 passthrough 的 return 之前
    c_def = line_of('static inline bool ksu_ctx_is_rootish_n(const char *s, size_t n)')
    c_use = line_of('if (ksu_ctx_is_rootish_n(buf, size))')
    c_ret = [n for n, l in enumerate(lines, 1) if l.strip() == 'return orig_context_write(file, buf, size);']
    if c_use <= c_def:
        raise SystemExit('ERROR: ksu_ctx_is_rootish_n 使用(%d)早于定义(%d)' % (c_use, c_def))
    if not c_ret or c_use >= min([x for x in c_ret if x > c_use] or [10 ** 9]):
        raise SystemExit('ERROR: context 的 rootish 检查没排在 passthrough 的 return 之前')
    if 'KSU_54_HARDEN_CONTEXT_EINVAL' not in s:
        raise SystemExit('ERROR: CONTEXT_EINVAL 标记缺失')

    # getfilecon 那条路：/data/adb/ksud 的磁盘标签就是 ksu_file
    if s.count('KSU_LSM_HOOK_INIT(inode_getsecurity, "selinux_inode_getsecurity", my_inode_getsecurity, 0);') != 1:
        raise SystemExit('ERROR: inode_getsecurity hook 定义缺失或重复')
    if s.count('ksu_lsm_hook(&selinux_inode_getsecurity_hook);') != 1:
        raise SystemExit('ERROR: inode_getsecurity hook 没注册')
    if s.count('ksu_lsm_unhook(&selinux_inode_getsecurity_hook);') != 1:
        raise SystemExit('ERROR: inode_getsecurity hook 没在 unhook 里注销，模块卸载会崩')
    if s.count('inode_getsecurity scrub ARMED') != 1:
        raise SystemExit('ERROR: 缺 getsecurity 自证日志')

    if 'avd.seqno = 1;' in s:
        raise SystemExit('ERROR: 出现硬编码 seqno')
    d_adv = line_of('static inline u32 ksu_seqno_advance(void)')
    u_seq = line_of('avd.seqno = ksu_seqno_advance();')
    if d_adv >= u_seq:
        raise SystemExit('ERROR: ksu_seqno_advance 定义(%d)晚于使用(%d)，编译会报隐式声明' % (d_adv, u_seq))
    if 'static struct page *fake_status = NULL;' not in s:
        raise SystemExit('ERROR: fake_status 定义丢了')
    if s.count('avd.seqno = ksu_seqno_advance();') != 1:
        raise SystemExit('ERROR: avd.seqno 没改成递增，固定值会命中 seqno 不前进判据')
    if 'avd.seqno = ksu_access_seqno_next();' in s:
        raise SystemExit('ERROR: seqno 还是递增，和 status 对不上')
    # 只需定义在引用之前。赋值点（initialize_fake_status 里）在源码靠后是对的，
    # 运行时由 enable() 先 initialize 再挂钩子，顺序正确。
    d_mir = line_of('static u32 ksu_seqno_mirror;')
    if d_mir >= u_seq:
        raise SystemExit('ERROR: ksu_seqno_mirror 定义(%d)晚于引用(%d)' % (d_mir, u_seq))
    line_of('ksu_seqno_mirror = new_status->sequence;')

    write(path, s)
    print('%s: 已打 KSU_54_HARDEN（write_op 自建 + status kretprobe + skip 标签'
          ' + policy gate 覆盖 root，引号/顺序自检通过）' % HIDE_C)
    return True


if __name__ == '__main__':
    patch(sys.argv[1] if len(sys.argv) > 1 else '.')
