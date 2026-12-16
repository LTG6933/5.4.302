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
static inline bool ksu_should_spoof(void)
{
    if (current->tgid == 1)
        return false;
    if (current_uid().val == 1000)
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
static inline bool ksu_ctx_is_rootish(const char *ctx)
{
    static const char *const bad[] = {
        "ksu", "kernelsu", "lsposed", "magisk", "apatch", "susfs",
    };
    int i;

    for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++) {
        if (strstr(ctx, bad[i]))
            return true;
    }
    if (strstr(ctx, ":su:"))
        return true;
    return false;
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

    /* KSU_54_HARDEN_ROOTISH_DENY: backup_sepolicy 里已经有 ksu_file
     * （真机 C 组 rc=0，和 system_file 同一个结果，说明类型在快照里），
     * 所以拿它算会得出 allow —— 检测器看到的就是这个 allow，报
     * 「untrusted_app -> ksu_file read」。
     *
     * 这里只把 allowed 清零。auditallow / auditdeny / flags 全部保留
     * security_compute_av_user_with_policy 算出来的真实值：改的字段越少，
     * 回填出去的位模式越接近 stock，越不容易被逐个字段比对出来。 */
    if (ksu_ctx_is_rootish(scon) || ksu_ctx_is_rootish(tcon))
        avd.allowed = 0;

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
    u_seq = line_of('avd.seqno = ksu_seqno_mirror;')
    if s.count('avd.seqno = ksu_seqno_mirror;') != 1:
        raise SystemExit('ERROR: avd.seqno = ksu_seqno_mirror 出现 %d 次（应为 1）'
                         % s.count('avd.seqno = ksu_seqno_mirror;'))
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
