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

WRITE_OP_OLD = r'''typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

static write_op_fn *selinux_write_op;
'''

WRITE_OP_NEW = r'''typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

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

    if ((long)PT_REGS_RC(regs) == 0 && d->filp && fake_status &&
        ksu_selinux_hide_enabled && current_uid().val >= 10000)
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

    write(path, s)
    print('%s: 已打 KSU_54_HARDEN（write_op 自建 + status kretprobe + skip 标签，引号自检通过）' % HIDE_C)
    return True


if __name__ == '__main__':
    patch(sys.argv[1] if len(sys.argv) > 1 else '.')
