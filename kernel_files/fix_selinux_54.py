#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_54.py —— 对 shirkneko 版 Nova 源码做 SELinux 的 5.4 精确改造。

这份源码（main 分支）只按 5.8+ 的 RCU 策略模型写，5.4 上没有：
    selinux_state.policy / policy_mutex / struct selinux_policy
    以及 5.9 的 filename_trans rbtree 结构

本脚本不替换文件，只做四处定点修改：
    1. selinux/rules.c      apply_kernelsu_rules / handle_sepolicy 分成两套实现
    2. selinux/sepolicy.c   add_filename_trans 换 5.4 哈希表实现；dup/destroy 加守卫
    3. selinux/sepolicy.h   dup/destroy 声明加守卫
    4. include/ksu.h        backup_sepolicy 声明加守卫

用法: fix_selinux_54.py <kernel_root>
"""

import io
import os
import sys

V58 = 329728          # 5.8.0
MARK = '/* KSU_54_SEPOLICY */'


# ---------------------------------------------------------------- 工具
def func_span(src, sig, start=0):
    """返回 (行首, 顶格 } 的换行位置)；内核风格函数结尾的 } 顶格"""
    pos = start
    while True:
        a = src.find(sig, pos)
        if a < 0:
            return None
        # 先遇到分号说明是前向声明，跳到下一处，否则会把声明区整段吞掉
        j = src.find('{', a)
        semi = src.find(';', a)
        if j < 0:
            return None
        if 0 <= semi < j:
            pos = semi + 1
            continue
        break
    ls = src.rfind('\n', 0, a) + 1
    k = src.find('\n', a)
    while True:
        nl = src.find('\n', k + 1)
        if nl < 0:
            return None
        if src[k + 1:nl].startswith('}'):
            return (ls, nl)
        k = nl


def guard(s, start_marker, end_marker, comment):
    """把 [start_marker, end_marker] 区间包进 >= 5.8 的守卫"""
    a = s.find(start_marker)
    if a < 0:
        return s, False
    b = s.find(end_marker, a)
    if b < 0:
        return s, False
    b += len(end_marker)
    ls = s.rfind('\n', 0, a) + 1
    s = (s[:ls] + '#if LINUX_VERSION_CODE >= %d /* %s */\n' % (V58, comment)
         + s[ls:b] + '\n#endif\n' + s[b:])
    return s, True


# ---------------------------------------------------------------- 1. rules.c
RULE_BEGIN = 'ksu_type(db, KERNEL_SU_DOMAIN, "domain");'
RULE_END = 'ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "sigkill");'


def fix_rules(root):
    p = os.path.join(root, 'drivers/kernelsu/selinux/rules.c')
    if not os.path.exists(p):
        print('  WARN: %s 不存在' % p)
        return
    s = io.open(p, encoding='utf-8').read()
    if 'KSU_54_RULES' in s:
        print('  rules.c: 已有 5.4 双路径，跳过')
        return

    i = s.find(RULE_BEGIN)
    j = s.find(RULE_END)
    if i < 0 or j < 0:
        print('  WARN: rules.c 里没找到规则段')
        return
    j += len(RULE_END)
    rules = s[i:j]

    sp2 = func_span(s, 'int handle_sepolicy(void __user *user_data, u64 data_len)')
    sp1 = func_span(s, 'void apply_kernelsu_rules()')
    if not sp1 or not sp2:
        print('  WARN: rules.c 里没定位到函数')
        return

    hs54 = '''
#if LINUX_VERSION_CODE < %d

struct ksu_54_hs_ctx {
    struct policydb *db;
    const u8 *payload;
    u64 data_len;
    int success_cmd_count;
    int ret;
};

static int handle_sepolicy_fn(void *data)
{
    struct ksu_54_hs_ctx *ctx = (struct ksu_54_hs_ctx *)data;
    struct sepol_batch_cursor cursor;
    struct policydb *db = ctx->db;
    int ret = 0;
    u32 cmd_index = 0;
    int success_cmd_count = 0;

    cursor.cur = ctx->payload;
    cursor.end = ctx->payload + (size_t)ctx->data_len;

    while (cursor.cur < cursor.end) {
        struct sepol_data header;
        const char *args[KSU_SEPOLICY_MAX_ARGS] = { 0 };
        int expected_argc;
        u32 arg_index;

        ret = sepol_read_cmd_header(&cursor, &header);
        if (ret < 0) {
            pr_err("sepol: failed to read cmd header #%%u.\\n", cmd_index);
            goto out;
        }

        expected_argc = sepol_expected_argc(header.cmd);
        if (expected_argc < 0 || expected_argc > KSU_SEPOLICY_MAX_ARGS) {
            ret = -EINVAL;
            pr_err("sepol: invalid cmd header #%%u.\\n", cmd_index);
            goto out;
        }

        for (arg_index = 0; arg_index < (u32)expected_argc; arg_index++) {
            ret = sepol_read_string(&cursor, &args[arg_index]);
            if (ret < 0) {
                pr_err("sepol: failed to read cmd #%%u arg #%%u.\\n",
                       cmd_index, arg_index);
                goto out;
            }
        }

        ret = apply_one_sepolicy_cmd(db, &header, args);
        if (ret < 0)
            pr_err("sepol: cmd #%%u failed, cmd=%%u subcmd=%%u.\\n",
                   cmd_index, header.cmd, header.subcmd);
        else
            success_cmd_count++;

        cmd_index++;
    }

out:
    ctx->success_cmd_count = success_cmd_count;
    ctx->ret = ret;
    return ret;
}

int handle_sepolicy(void __user *user_data, u64 data_len)
{
    struct ksu_54_hs_ctx ctx;
    u8 *payload;
    int ret;

    if (!user_data || !data_len)
        return -EINVAL;

    if (data_len > KSU_SEPOLICY_MAX_BATCH_SIZE)
        return -E2BIG;

    payload = kvmalloc((size_t)data_len, GFP_KERNEL);
    if (!payload)
        return -ENOMEM;

    if (copy_from_user(payload, user_data, (size_t)data_len)) {
        ret = -EFAULT;
        goto out_free;
    }

    if (!getenforce())
        pr_info("SELinux permissive or disabled when handle policy!\\n");

    ctx.db = &selinux_state.ss->policydb;
    ctx.payload = payload;
    ctx.data_len = data_len;
    ctx.success_cmd_count = 0;
    ctx.ret = 0;

    stop_machine(handle_sepolicy_fn, &ctx, NULL);

    selinux_state.ss->latest_granting++;
    smp_mb();
    reset_avc_cache(selinux_state.ss->latest_granting);

    ret = ctx.success_cmd_count;
    goto out_free;

out_free:
    kvfree(payload);
    return ret;
}

#endif /* < 5.8 */
''' % V58

    apply54 = '''/* KSU_54_RULES: 5.4 没有 struct selinux_policy，也不能 RCU 换策略指针。
 * 5.4 的做法是拿 selinux_state.ss->policydb 直接改，用 stop_machine
 * 保证别的 CPU 不会同时读到半成品。 */
#if LINUX_VERSION_CODE < %d

struct ksu_54_rules_ctx {
    struct policydb *db;
};

static int apply_kernelsu_rules_fn(void *data)
{
    struct policydb *db = ((struct ksu_54_rules_ctx *)data)->db;

%s
    return 0;
}

void apply_kernelsu_rules(void)
{
    struct ksu_54_rules_ctx ctx;

    if (!getenforce())
        pr_info("SELinux permissive or disabled, apply rules!\\n");

    ctx.db = &selinux_state.ss->policydb;
    stop_machine(apply_kernelsu_rules_fn, &ctx, NULL);

    selinux_state.ss->latest_granting++;
    smp_mb();
    reset_avc_cache(selinux_state.ss->latest_granting);
}

#else /* >= 5.8：原实现 */

''' % (V58, rules)

    # handle_sepolicy 先处理（位置靠后，不受前面插入影响）
    s = (s[:sp2[0]] + '#if LINUX_VERSION_CODE >= %d\n' % V58
         + s[sp2[0]:sp2[1]] + '\n#endif\n' + hs54 + s[sp2[1]:])
    # apply_kernelsu_rules
    sp1 = func_span(s, 'void apply_kernelsu_rules()')
    s = (s[:sp1[0]] + apply54 + s[sp1[0]:sp1[1]]
         + '\n#endif /* KSU_54_RULES */\n' + s[sp1[1]:])
    # backup_sepolicy 全局
    s = s.replace(
        'struct selinux_policy *backup_sepolicy;',
        '#if LINUX_VERSION_CODE >= %d\nstruct selinux_policy *backup_sepolicy;\n#endif' % V58)
    # 5.4 路径需要的头
    if 'linux/stop_machine.h' not in s:
        s = s.replace('#include <linux/lockdep.h>',
                      '#include <linux/lockdep.h>\n#include <linux/stop_machine.h>\n'
                      '#include <linux/sched.h>\n#include <linux/cpumask.h>\n'
                      '#include <linux/percpu.h>')
    io.open(p, 'w', encoding='utf-8').write(s)
    print('  rules.c: apply_kernelsu_rules / handle_sepolicy 分成 5.4 与 5.8+ 两套')


# ------------------------------------------------------------- 2. sepolicy.c
FT54 = '''/* KSU_54_SEPOLICY: 5.4 的 filename_trans 是 hashtab + 单字段 datum。
 * 5.9 换成了 rbtree + 每条 datum 自带 ebitmap(stypes) + 链表(next)，
 * 5.4 上 filename_trans_key 根本不存在，所以这里用 5.4 的结构。 */
static bool add_filename_trans(struct policydb *db, const char *s, const char *t,
                               const char *c, const char *d, const char *o)
{
    struct type_datum *src, *tgt, *def;
    struct class_datum *cls;
    struct filename_trans *new_key = NULL;
    struct filename_trans key;
    struct filename_trans_datum *trans;
    int rc;

    src = symtab_search(&db->p_types, s);
    if (src == NULL) {
        pr_warn("source type %s does not exist\\n", s);
        return false;
    }
    tgt = symtab_search(&db->p_types, t);
    if (tgt == NULL) {
        pr_warn("target type %s does not exist\\n", t);
        return false;
    }
    cls = symtab_search(&db->p_classes, c);
    if (cls == NULL) {
        pr_warn("class %s does not exist\\n", c);
        return false;
    }
    def = symtab_search(&db->p_types, d);
    if (def == NULL) {
        pr_warn("default type %s does not exist\\n", d);
        return false;
    }

    /* 5.4 的 key 比 5.7 之后多一个 stype（当前进程类型） */
    key.stype = src->value;
    key.ttype = tgt->value;
    key.tclass = cls->value;
    key.name = (char *)o;

    trans = (struct filename_trans_datum *)
        hashtab_search(db->filename_trans, &key);
    if (trans != NULL) {
        if (trans->otype != def->value) {
            pr_warn("add_filename_trans: conflicting otype, overwrite\\n");
            trans->otype = def->value;
        }
        return true;
    }

    trans = (struct filename_trans_datum *)
        kcalloc(1, sizeof(*trans), GFP_KERNEL);
    if (trans == NULL) {
        pr_err("add_filename_trans: alloc datum failed\\n");
        return false;
    }

    new_key = (struct filename_trans *)kzalloc(sizeof(*new_key), GFP_KERNEL);
    if (new_key == NULL) {
        pr_err("add_filename_trans: alloc key failed\\n");
        goto free_trans;
    }

    *new_key = key;
    new_key->name = kstrdup(key.name, GFP_KERNEL);
    if (new_key->name == NULL) {
        pr_err("add_filename_trans: kstrdup failed\\n");
        goto free_key;
    }

    trans->otype = def->value;
    rc = hashtab_insert(db->filename_trans, new_key, trans);
    if (rc) {
        pr_err("add_filename_trans: hashtab_insert failed: %d\\n", rc);
        goto free_name;
    }

    return ebitmap_set_bit(&db->filename_trans_ttypes, src->value - 1, 1) == 0;

free_name:
    kfree(new_key->name);
free_key:
    kfree(new_key);
free_trans:
    kfree(trans);
    return false;
}
'''


def fix_sepolicy(root):
    p = os.path.join(root, 'drivers/kernelsu/selinux/sepolicy.c')
    if not os.path.exists(p):
        print('  WARN: %s 不存在' % p)
        return
    s = io.open(p, encoding='utf-8').read()
    changed = []

    # 2.1 add_filename_trans 换 5.4 实现
    if 'KSU_54_SEPOLICY' not in s:
        sp = func_span(s, 'static bool add_filename_trans(struct policydb *db')
        if sp:
            s = s[:sp[0]] + FT54 + s[sp[1]:]
            changed.append('add_filename_trans 换成 5.4 哈希表实现')
        else:
            print('  WARN: sepolicy.c 没定位到 add_filename_trans')

    # 2.2 ksu_destroy_sepolicy + ksu_dup_sepolicy 加守卫
    a_d = s.find('void ksu_destroy_sepolicy(struct selinux_policy *pol)')
    if a_d >= 0 and '#if LINUX_VERSION_CODE >= %d /* dup/destroy */' % V58 in s:
        changed.append('dup/destroy 已包 >=5.8')
    elif a_d >= 0:
        a = a_d
        ls = s.rfind('\n', 0, a) + 1
        # 到 ksu_dup_sepolicy 函数结束
        sp = func_span(s, 'struct selinux_policy *ksu_dup_sepolicy(')
        if sp:
            s = (s[:ls] + '#if LINUX_VERSION_CODE >= %d /* dup/destroy */\n' % V58
                 + s[ls:sp[1]] + '\n#endif\n' + s[sp[1]:])
            changed.append('ksu_dup_sepolicy / ksu_destroy_sepolicy 包 >=5.8')

    if changed:
        io.open(p, 'w', encoding='utf-8').write(s)
        print('  sepolicy.c: %s' % '；'.join(changed))
    else:
        print('  sepolicy.c: 无需改动')


# ------------------------------------------------------------ 3. sepolicy.h
def fix_sepolicy_h(root):
    p = os.path.join(root, 'drivers/kernelsu/selinux/sepolicy.h')
    if not os.path.exists(p):
        print('  WARN: %s 不存在' % p)
        return
    s = io.open(p, encoding='utf-8').read()
    a = 'struct selinux_policy *ksu_dup_sepolicy(struct selinux_policy *old_pol);'
    if a not in s:
        print('  sepolicy.h: 无需改动')
        return
    if '#if LINUX_VERSION_CODE >= %d' % V58 in s.split(a)[0][-120:]:
        print('  sepolicy.h: 已有守卫')
        return
    s = s.replace(
        a + '\n\nvoid ksu_destroy_sepolicy(struct selinux_policy *orig);',
        '#if LINUX_VERSION_CODE >= %d\n' % V58
        + a + '\n\nvoid ksu_destroy_sepolicy(struct selinux_policy *orig);\n#endif')
    io.open(p, 'w', encoding='utf-8').write(s)
    print('  sepolicy.h: dup/destroy 声明包 >=5.8')


# --------------------------------------------------------------- 4. ksu.h
def fix_ksu_h(root):
    p = os.path.join(root, 'drivers/kernelsu/include/ksu.h')
    if not os.path.exists(p):
        print('  WARN: %s 不存在' % p)
        return
    s = io.open(p, encoding='utf-8').read()
    a = 'extern struct selinux_policy *backup_sepolicy;'
    if a not in s:
        print('  ksu.h: 无需改动')
        return
    if '#if LINUX_VERSION_CODE >= %d /* backup */' % V58 in s:
        print('  ksu.h: 已有守卫')
        return
    s = s.replace(a, '#if LINUX_VERSION_CODE >= %d /* backup */\n%s\n#endif' % (V58, a))
    io.open(p, 'w', encoding='utf-8').write(s)
    print('  ksu.h: backup_sepolicy 声明包 >=5.8')


def main():
    if len(sys.argv) < 2:
        print('用法: fix_selinux_54.py <kernel_root>')
        return 2
    root = sys.argv[1]
    fix_rules(root)
    fix_sepolicy(root)
    fix_sepolicy_h(root)
    fix_ksu_h(root)
    return 0


if __name__ == '__main__':
    sys.exit(main())