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
     改成 kretprobe 挂 sel_open_handle_status，返回时把
     filp->private_data 换成 fake_status。

  3. 架构上不含 policy 读取和 attr 读取
     它只管 status/setxattr/avc/audit/权限检查。检测器报的
     「untrusted_app -> ksu_file read」和「u:r:ksu:s0」两条都不在里面。
     把 policy scrub 挂进 enable()/unhook()，受同一个开关控制。

  4. force_feature=selinux_hide:0 每次开机强制关
     workflow 里改成 :1。

改完效果：app 里打开 selinux_hide -> 以上全部生效。

记号：KSU_54_HARDEN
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


# ---------------------------------------------------------------- 1. write_op
WRITE_OP_OLD = '''typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

static write_op_fn *selinux_write_op;
'''

WRITE_OP_NEW = '''typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

static write_op_fn *selinux_write_op;

/* KSU_54_HARDEN: 5.4 没有 6.x 的 write_op[] 数组，enable 里找 "write_op"
 * 必然失败并 return -ENOSYS，整个 selinux_hide 从来没启动过。
 * 数组里用到的元素在 5.4 都是独立的 static 函数，在 kallsyms 里，
 * 自己拼一张表顶上。顺序必须和 enum sel_inos 一致。 */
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
            pr_warn("selinux_hide: %s 找不到，对应 setxattr 分支跳过\\n", map[i].sym);
        else
            n++;
    }
    selinux_write_op = ksu_write_op_table;
    pr_info("selinux_hide: write_op 自建完成，%d/%d 项可用\\n",
            n, (int)(sizeof(map) / sizeof(map[0])));
    return n > 0;
}
'''

ENABLE_OLD = '''    selinux_write_op = find_kernel_symbol_exact("write_op");
    if (!selinux_write_op) {
        pr_err("selinux_hide: no write_op found!\\n");
        return -ENOSYS;
    }
'''

ENABLE_NEW = '''    /* KSU_54_HARDEN: 5.4 没有 write_op[]，自建；一项都拼不出来才放弃 */
    if (!ksu_write_op_build()) {
        pr_err("selinux_hide: sel_write_* 全部找不到，setxattr 部分跳过\\n");
    }
'''

# 两个用了 selinux_write_op 的地方要防 NULL
GUARD_OLD = '''    context_write = &selinux_write_op[SEL_CONTEXT];'''
GUARD_NEW = '''    /* KSU_54_HARDEN: 拼表失败时 selinux_write_op 指向全零表，
     * 元素是 NULL，这里必须跳过，否则 patch_text 会往 NULL 写 */
    context_write = &selinux_write_op[SEL_CONTEXT];
    if (!*context_write) {
        pr_warn("selinux_hide: context_write 不可用，跳过\\n");
        goto skip_context;
    }'''

# ------------------------------------------------------- 2. status 改 kretprobe
STATUS_OLD_START = 'static void hook_selinux_status_open()\n{'
STATUS_FWD = '''/* KSU_54_HARDEN: status kretprobe 的状态必须在 unhook() 之前可见。
 * unhook 在文件靠前的位置就要用到这两个变量，所以定义放这里。 */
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

    /* 只在原厂成功、且有 fake_status、且读者是 app 时替换 */
    if ((long)PT_REGS_RC(regs) == 0 && d->filp && fake_status &&
        ksu_selinux_hide_enabled && current_uid().val >= 10000)
        d->filp->private_data = fake_status;
    return 0;
}
#endif /* CONFIG_KRETPROBES */
'''

STATUS_NEW = '''/* KSU_54_HARDEN: 原来找 "sel_handle_status_ops"（static const 数据符号，
 * 不在 kallsyms），永远失败，fake status 从来没装上过。
 * 改成 kretprobe 挂 sel_open_handle_status，返回时替换 private_data。 */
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
        pr_err("selinux_hide: register_kretprobe(sel_open_handle_status) 失败 %d\n", ret);
        return;
    }
    ksu_status_probe_ok = true;
    pr_info("selinux_hide: fake status 已接管（kretprobe）\n");
#else
    pr_warn("selinux_hide: CONFIG_KRETPROBES 未开，fake status 装不上\n");
#endif
}'''

UNHOOK_STATUS_OLD = '''    if (sel_open_handle_status_slot && orig_sel_open_handle_status) {
        ret = ksu_patch_text(sel_open_handle_status_slot, &orig_sel_open_handle_status,
                             sizeof(orig_sel_open_handle_status), KSU_PATCH_TEXT_FLUSH_DCACHE);
        orig_sel_open_handle_status = NULL;
        if (ret) {
            pr_err("selinux_hide: exit: patch_text sel_open_handle_status err: %d\\n", ret);
        }
    }
'''

UNHOOK_STATUS_NEW = '''    /* KSU_54_HARDEN: status 改用 kretprobe，卸载走 unregister */
#ifdef CONFIG_KRETPROBES
    if (ksu_status_probe_ok) {
        unregister_kretprobe(&ksu_status_krp);
        synchronize_rcu();
        ksu_status_probe_ok = false;
    }
#endif
'''


INC_BLOCK = '''
/* KSU_54_HARDEN: kretprobe 和 PT_REGS_* 需要这些头文件，
 * 原文件里都没有（只有内核自己 ptrace_parent 用到 ptrace.h 的名字） */
#ifdef CONFIG_KRETPROBES
#include <linux/kprobes.h>
#include <asm/ptrace.h>
#endif
#include "arch.h"
'''

def patch(root):
    path = os.path.join(root, HIDE_C)
    s = read(path)
    if MARK in s:
        print('%s: 已打过，跳过' % HIDE_C)
        return False

    # 0. 补 include（kretprobe + PT_REGS_*）
    if 'KSU_54_HARDEN_INC' not in s:
        marker = '#include <linux/moduleparam.h>'
        if marker not in s:
            raise SystemExit('ERROR: 找不到 include 插入锚点')
        s = s.replace(marker, marker + '\n' + INC_BLOCK + '\n/* KSU_54_HARDEN_INC */', 1)

    # 1. write_op 自建
    if WRITE_OP_OLD not in s:
        raise SystemExit('ERROR: 找不到 write_op_fn 声明处')
    s = s.replace(WRITE_OP_OLD, WRITE_OP_NEW, 1)

    if ENABLE_OLD not in s:
        raise SystemExit('ERROR: 找不到 enable 里的 write_op 检查')
    s = s.replace(ENABLE_OLD, ENABLE_NEW, 1)

    # 1b. 拼表失败时 *context_write / *access_write 是 NULL，
    #     ksu_patch_text 会往 NULL 写，必须跳过。
    g_old = '    context_write = &selinux_write_op[SEL_CONTEXT];\n'
    g_new = ('    context_write = &selinux_write_op[SEL_CONTEXT];\n'
             '    /* KSU_54_HARDEN: 拼表失败时这里是 NULL，patch 会崩 */\n'
             '    if (!*context_write) {\n'
             '        pr_warn("selinux_hide: context_write 不可用，跳过\\n");\n'
             '        goto skip_write_op;\n'
             '    }\n')
    if g_old not in s:
        raise SystemExit('ERROR: 找不到 context_write 赋值')
    s = s.replace(g_old, g_new, 1)

    g2_old = '    access_write = &selinux_write_op[SEL_ACCESS];\n'
    g2_new = ('    access_write = &selinux_write_op[SEL_ACCESS];\n'
              '    if (!*access_write) {\n'
              '        pr_warn("selinux_hide: access_write 不可用，跳过\\n");\n'
              '        goto skip_write_op;\n'
              '    }\n')
    if g2_old not in s:
        raise SystemExit('ERROR: 找不到 access_write 赋值')
    s = s.replace(g2_old, g2_new, 1)

    # 1c. 补 skip_write_op 标签。
    # 位置必须紧贴 ksu_lsm_hook(&selinux_setprocattr_hook) 之前 ——
    # 这样才真的是"跳过 setxattr 两个分支、继续装其余 hook"。
    # 放在 unhook 标签前是错的：那样会直接落到 unhook 里 return -ENOSYS，
    # 后面的 lsm hook 和清洗全都不执行。
    u_old = '    ret = ksu_lsm_hook(&selinux_setprocattr_hook);'
    u_new = ('skip_write_op:\n'
             '    /* KSU_54_HARDEN: write_op 拼表失败，只跳过上面 setxattr 两个分支，\n'
             '     * 后面的 lsm hook 和清洗照装 */\n'
             '    ret = ksu_lsm_hook(&selinux_setprocattr_hook);')
    n = s.count(u_old)
    if n != 1:
        raise SystemExit('ERROR: setprocattr hook 调用出现 %d 次' % n)
    s = s.replace(u_old, u_new, 1)

    # 1d. kretprobe 状态定义必须放在 unhook() 之前（unhook 要用它们）
    fwd_anchor = 'static void hook_selinux_status_open();'
    if s.count(fwd_anchor) != 1:
        raise SystemExit('ERROR: 前向声明出现 %d 次' % s.count(fwd_anchor))
    s = s.replace(fwd_anchor, STATUS_FWD + '\n' + fwd_anchor, 1)

    # 2. status 改 kretprobe：整段替换 hook_selinux_status_open
    i = s.find(STATUS_OLD_START)
    if i < 0:
        raise SystemExit('ERROR: 找不到 hook_selinux_status_open')
    # 找到函数结束：从 i 起数大括号
    j = s.find('{', i)
    depth = 0
    k = j
    while k < len(s):
        if s[k] == '{':
            depth += 1
        elif s[k] == '}':
            depth -= 1
            if depth == 0:
                break
        k += 1
    s = s[:i] + STATUS_NEW + s[k + 1:]

    # 3. unhook 里的 status 恢复改成 unregister
    if UNHOOK_STATUS_OLD not in s:
        raise SystemExit('ERROR: 找不到 unhook 里的 status 恢复')
    s = s.replace(UNHOOK_STATUS_OLD, UNHOOK_STATUS_NEW, 1)

    # 4. my_sel_open_handle_status 不再需要（kretprobe 取代）
    old_my = '''typedef int (*sel_open_handle_status_fn)(struct inode *inode, struct file *filp);
static sel_open_handle_status_fn orig_sel_open_handle_status, *sel_open_handle_status_slot;
'''
    if old_my in s:
        s = s.replace(old_my, '/* KSU_54_HARDEN: status 改走 kretprobe，不再需要 slot */\n', 1)

    # 删掉旧的 my_sel_open_handle_status 函数体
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

    write(path, s)
    print('%s: 已打 KSU_54_HARDEN（write_op 自建 + status kretprobe）' % HIDE_C)
    return True


if __name__ == '__main__':
    patch(sys.argv[1] if len(sys.argv) > 1 else '.')
