#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_54.py —— 对 shirkneko 版 Nova 的 SELinux 层做 5.4 适配。

这份源码只按 5.8+ 的 RCU 策略模型写。5.4 的差异是：
    - selinux_state 里没有 policy / policy_mutex
    - 没有 struct selinux_policy（5.8 才把 sidtab/policydb/latest_granting 收进去）
    - filename_trans 是 hashtab + 单字段 datum（5.9 才换 rbtree）

做法：不替换文件，只定点改三处
    1. sepolicy.h  给 5.4 补一个 struct selinux_policy 等价视图
    2. sepolicy.c  加视图构造函数；add_filename_trans 换 5.4 哈希表实现
    3. rules.c     apply_kernelsu_rules / handle_sepolicy 分成两套

用法: fix_selinux_54.py <kernel_root>
"""

import io
import os
import sys

V58 = 329728


def func_span(src, sig, start=0):
    """定位函数体：先跳过前向声明，再用顶格 } 判结尾"""
    pos = start
    while True:
        a = src.find(sig, pos)
        if a < 0:
            return None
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


# ============================================================ 1. sepolicy.h
POLICY_SHIM = ('#include <linux/version.h>\n'
               '\n'
               '#if LINUX_VERSION_CODE < %d\n' % V58) + '''\
/* KSU_54_POLICY_SHIM: 5.8 把 sidtab / policydb / latest_granting 收进了
 * struct selinux_policy；5.4 这三个字段散在 selinux_state.ss（selinux_ss）里。
 * 为了复用同一套备份与 context 转换逻辑，这里给 5.4 一个等价视图。
 * 它只是视图，绝不能拿去替换 selinux_state 里的指针。 */
struct selinux_policy {
	struct sidtab *sidtab;
	struct policydb policydb;
	u32 latest_granting;
};

struct selinux_policy *ksu_54_policy_view(void);
#endif

'''


def fix_sepolicy_h(root):
    p = os.path.join(root, 'drivers/kernelsu/selinux/sepolicy.h')
    if not os.path.exists(p):
        print('  WARN: sepolicy.h 不存在')
        return
    s = io.open(p, encoding='utf-8').read()
    if 'KSU_54_POLICY_SHIM' in s:
        print('  sepolicy.h: 已有 5.4 视图，跳过')
        return
    a = 'struct selinux_policy *ksu_dup_sepolicy(struct selinux_policy *old_pol);'
    if a not in s:
        print('  WARN: sepolicy.h 没找到 dup 声明')
        return
    s = s.replace(a, POLICY_SHIM + a, 1)
    io.open(p, 'w', encoding='utf-8').write(s)
    print('  sepolicy.h: 已补 5.4 的 struct selinux_policy 视图')


# =========================================================== 2. sepolicy.c
POLICY_VIEW = '#if LINUX_VERSION_CODE < %d\n' % V58 + '''\
/* KSU_54_POLICY_VIEW: 5.4 没有 selinux_state.policy 指针，
 * 用 ss 里的三个字段拼一个等价视图。做成静态的，调用方不需要释放，
 * 也不会在这次策略转换的短路径上泄漏内存。 */
struct selinux_policy *ksu_54_policy_view(void)
{
	static struct selinux_policy view;

	view.sidtab = selinux_state.ss->sidtab;
	view.policydb = selinux_state.ss->policydb;
	view.latest_granting = selinux_state.ss->latest_granting;
	return &view;
}
#endif

'''

FT54 = r'''/* KSU_54_SEPOLICY: 5.4 的 filename_trans 是 hashtab + 单字段 datum。
 * 5.9 换成了 rbtree + 每条 datum 自带 ebitmap(stypes) + 链表(next)，
 * 5.4 上 struct filename_trans_key 根本不存在，所以这里用 5.4 的结构。 */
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
        pr_warn("source type %s does not exist\n", s);
        return false;
    }
    tgt = symtab_search(&db->p_types, t);
    if (tgt == NULL) {
        pr_warn("target type %s does not exist\n", t);
        return false;
    }
    cls = symtab_search(&db->p_classes, c);
    if (cls == NULL) {
        pr_warn("class %s does not exist\n", c);
        return false;
    }
    def = symtab_search(&db->p_types, d);
    if (def == NULL) {
        pr_warn("default type %s does not exist\n", d);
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
            pr_warn("add_filename_trans: conflicting otype, overwrite\n");
            trans->otype = def->value;
        }
        return true;
    }

    trans = (struct filename_trans_datum *)
        kcalloc(1, sizeof(*trans), GFP_KERNEL);
    if (trans == NULL) {
        pr_err("add_filename_trans: alloc datum failed\n");
        return false;
    }

    new_key = (struct filename_trans *)kzalloc(sizeof(*new_key), GFP_KERNEL);
    if (new_key == NULL) {
        pr_err("add_filename_trans: alloc key failed\n");
        goto free_trans;
    }

    *new_key = key;
    new_key->name = kstrdup(key.name, GFP_KERNEL);
    if (new_key->name == NULL) {
        pr_err("add_filename_trans: kstrdup failed\n");
        goto free_key;
    }

    trans->otype = def->value;
    rc = hashtab_insert(db->filename_trans, new_key, trans);
    if (rc) {
        pr_err("add_filename_trans: hashtab_insert failed: %d\n", rc);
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


def fix_sepolicy_c(root):
    p = os.path.join(root, 'drivers/kernelsu/selinux/sepolicy.c')
    if not os.path.exists(p):
        print('  WARN: sepolicy.c 不存在')
        return
    s = io.open(p, encoding='utf-8').read()
    done = []

    if 'KSU_54_POLICY_VIEW' not in s:
        sp = func_span(s, 'void ksu_destroy_sepolicy(struct selinux_policy *pol)')
        if sp:
            s = s[:sp[0]] + POLICY_VIEW + s[sp[0]:]
            done.append('已加 ksu_54_policy_view')
        else:
            print('  WARN: 没定位到 ksu_destroy_sepolicy')

    if 'KSU_54_SEPOLICY' not in s:
        sp = func_span(s, 'static bool add_filename_trans(struct policydb *db')
        if sp:
            s = s[:sp[0]] + FT54 + s[sp[1]:]
            done.append('add_filename_trans 换成 5.4 哈希表实现')
        else:
            print('  WARN: 没定位到 add_filename_trans')

    if done:
        io.open(p, 'w', encoding='utf-8').write(s)
        print('  sepolicy.c: %s' % '；'.join(done))
    else:
        print('  sepolicy.c: 已有 5.4 改造，跳过')


# ============================================================== 3. rules.c
RULE_BEGIN = 'ksu_type(db, KERNEL_SU_DOMAIN, "domain");'
RULE_END = 'ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "sigkill");'

APPLY54_HEAD = '#if LINUX_VERSION_CODE < %d\n' % V58 + r'''
/* KSU_54_RULES: 5.4 没有 selinux_state.policy，也不能 RCU 换策略指针。
 * 做法：
 *   1) 用 ss 的字段拼一个视图，交给 ksu_dup_sepolicy 做备份
 *      （原来的 backup_sepolicy 机制在 5.4 上照常工作）
 *   2) 规则直接写进 ss->policydb，用 stop_machine 保证没有 CPU 正在读
 */
struct ksu_54_rules_ctx {
    struct policydb *db;
    struct policydb *orig_db;
    u32 generation;
};

static int apply_kernelsu_rules_fn(void *data)
{
    struct ksu_54_rules_ctx *c = (struct ksu_54_rules_ctx *)data;
    struct policydb *db = c->db;

    if (c->orig_db &&
        !ksu_set_original_types(db, c->orig_db, c->generation))
        pr_warn("failed to save original type metadata, use backup lookups\n");

'''

APPLY54_TAIL = r'''
    return 0;
}

void apply_kernelsu_rules(void)
{
    struct selinux_policy *view;
    struct ksu_54_rules_ctx ctx;

    if (!getenforce())
        pr_info("SELinux permissive or disabled, apply rules!\n");

    view = ksu_54_policy_view();
    backup_sepolicy = ksu_dup_sepolicy(view);
    if (IS_ERR(backup_sepolicy)) {
        pr_err("failed to create backup sepolicy: %ld\n",
               PTR_ERR(backup_sepolicy));
        backup_sepolicy = NULL;
    } else {
        backup_sepolicy->sidtab = kzalloc(sizeof(*backup_sepolicy->sidtab),
                                          GFP_KERNEL);
        if (!backup_sepolicy->sidtab) {
            pr_err("failed to alloc backup sidtab\n");
            ksu_destroy_sepolicy(backup_sepolicy);
            backup_sepolicy = NULL;
        } else {
            int ret = policydb_load_isids(&backup_sepolicy->policydb,
                                          backup_sepolicy->sidtab);
            if (ret) {
                pr_err("failed to load isids for backup sepolicy: %d!\n", ret);
                kfree(backup_sepolicy->sidtab);
                ksu_destroy_sepolicy(backup_sepolicy);
                backup_sepolicy = NULL;
            } else {
                pr_info("backup sepolicy success! latest_granting=%d\n",
                        backup_sepolicy->latest_granting);
            }
        }
    }

    ctx.db = &selinux_state.ss->policydb;
    ctx.orig_db = backup_sepolicy ? &backup_sepolicy->policydb : NULL;
    ctx.generation = selinux_state.ss->latest_granting + 1;

    stop_machine(apply_kernelsu_rules_fn, &ctx, NULL);

    selinux_state.ss->latest_granting++;
    smp_mb();
    reset_avc_cache(selinux_state.ss->latest_granting);
}

#else /* >= 5.8：原实现 */

'''

HS54 = '#if LINUX_VERSION_CODE < %d\n' % V58 + r'''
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
            pr_err("sepol: failed to read cmd header #%u.\n", cmd_index);
            goto out;
        }

        expected_argc = sepol_expected_argc(header.cmd);
        if (expected_argc < 0 || expected_argc > KSU_SEPOLICY_MAX_ARGS) {
            ret = -EINVAL;
            pr_err("sepol: invalid cmd header #%u.\n", cmd_index);
            goto out;
        }

        for (arg_index = 0; arg_index < (u32)expected_argc; arg_index++) {
            ret = sepol_read_string(&cursor, &args[arg_index]);
            if (ret < 0) {
                pr_err("sepol: failed to read cmd #%u arg #%u.\n",
                       cmd_index, arg_index);
                goto out;
            }
        }

        ret = apply_one_sepolicy_cmd(db, &header, args);
        if (ret < 0)
            pr_err("sepol: cmd #%u failed, cmd=%u subcmd=%u.\n",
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
        pr_info("SELinux permissive or disabled when handle policy!\n");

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
'''


def fix_rules(root):
    p = os.path.join(root, 'drivers/kernelsu/selinux/rules.c')
    if not os.path.exists(p):
        print('  WARN: rules.c 不存在')
        return
    s = io.open(p, encoding='utf-8').read()
    if 'KSU_54_RULES' in s:
        print('  rules.c: 已有 5.4 双路径，跳过')
        return

    i = s.find(RULE_BEGIN)
    j = s.find(RULE_END)
    if i < 0 or j < 0:
        print('  WARN: rules.c 没找到规则段')
        return
    rules = s[i:j + len(RULE_END)]

    sp2 = func_span(s, 'int handle_sepolicy(void __user *user_data, u64 data_len)')
    sp1 = func_span(s, 'void apply_kernelsu_rules()')
    if not sp1 or not sp2:
        print('  WARN: rules.c 没定位到函数')
        return

    s = (s[:sp2[0]] + '#if LINUX_VERSION_CODE >= %d\n' % V58
         + s[sp2[0]:sp2[1]] + '\n#endif\n' + HS54 + s[sp2[1]:])

    sp1 = func_span(s, 'void apply_kernelsu_rules()')
    block = APPLY54_HEAD + rules + APPLY54_TAIL
    s = (s[:sp1[0]] + block + s[sp1[0]:sp1[1]]
         + '\n#endif /* KSU_54_RULES */\n' + s[sp1[1]:])

    if 'linux/stop_machine.h' not in s:
        s = s.replace('#include <linux/lockdep.h>',
                      '#include <linux/lockdep.h>\n#include <linux/stop_machine.h>\n'
                      '#include <linux/sched.h>\n#include <linux/cpumask.h>\n'
                      '#include <linux/percpu.h>')
    io.open(p, 'w', encoding='utf-8').write(s)
    print('  rules.c: apply_kernelsu_rules / handle_sepolicy 分成 5.4 与 5.8+ 两套')


def main():
    if len(sys.argv) < 2:
        print('用法: fix_selinux_54.py <kernel_root>')
        return 2
    root = sys.argv[1]
    fix_sepolicy_h(root)
    fix_sepolicy_c(root)
    fix_rules(root)
    return 0


if __name__ == '__main__':
    sys.exit(main())