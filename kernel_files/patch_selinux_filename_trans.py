#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_selinux_filename_trans.py —— 把 Nova 的 add_filename_trans 换成 5.4 实现。

Linux 5.7 改了 SELinux 的 filename transition 存储：
    5.4   struct filename_trans { u32 stype; u32 ttype; u16 tclass; const char *name; }
          struct filename_trans_datum { u32 otype; }
          policydb->filename_trans     是 struct hashtab *
          policydb->filename_trans_ttypes  是 ebitmap
          hashtab_insert(h, k, d)      三个参数

    5.9   struct filename_trans_key { u32 ttype; u16 tclass; const char *name; }
          struct filename_trans_datum { u32 otype; struct ebitmap stypes; ... *next; }
          hashtab_insert(h, k, d, key_params)  四个参数
          compat_filename_trans_count 计数

Nova 那份代码是按 5.9 结构写的，在 5.4 上 filename_trans_key 根本没有定义，
datum 也没有 stype/stypes/next。这里整段换成 5.4 的经典实现。

用法: patch_selinux_filename_trans.py <kernel_root>
"""

import io
import os
import re
import sys

MARK = '/* KSU_54_FILENAMETR: 5.4 filename_trans 实现 */'

NEW_FN = MARK + '''
static bool add_filename_trans(struct policydb *db, const char *s,
			       const char *t, const char *c,
			       const char *d, const char *o)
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

	/* 5.4 的 key 比 5.7 多一个 stype（当前进程类型），查找时也要带着 */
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

	return ebitmap_set_bit(&db->filename_trans_ttypes,
			       src->value - 1, 1) == 0;

free_name:
	kfree(new_key->name);
free_key:
	kfree(new_key);
free_trans:
	kfree(trans);
	return false;
}
'''

SIG = 'static bool add_filename_trans('


def find_func(s, sig):
    """从签名位置找到该函数体结束：内核风格里函数结尾的 } 顶格"""
    pos = 0
    while True:
        i = s.find(sig, pos)
        if i < 0:
            return None
        # 先碰到分号说明这是前向声明，跳到下一处
        j = s.find('{', i)
        semi = s.find(';', i)
        if j < 0:
            return None
        if 0 <= semi < j:
            pos = semi + 1
            continue
        break

    # 从函数开括号所在行开始，找第一个顶格的 }
    line_start = s.rfind('\n', 0, j) + 1
    k = line_start
    while True:
        nl = s.find('\n', k)
        if nl < 0:
            return None
        line = s[k:nl]
        if line.startswith('}'):
            return (i, nl)
        k = nl + 1


def main():
    if len(sys.argv) < 2:
        print('用法: patch_selinux_filename_trans.py <kernel_root>')
        return 2
    root = sys.argv[1]
    p = os.path.join(root, 'drivers/kernelsu/selinux/sepolicy.c')
    if not os.path.exists(p):
        print('  WARN: %s 不存在' % p)
        return 0
    s = io.open(p, encoding='utf-8', errors='surrogateescape').read()
    if MARK in s:
        print('  sepolicy.c: 已是 5.4 filename_trans 实现，跳过')
        return 0
    rng = find_func(s, SIG)
    if rng is None:
        print('  WARN: sepolicy.c 里没匹配到 add_filename_trans 函数体')
        return 0
    a, b = rng
    s = s[:a] + NEW_FN.rstrip('\\n') + s[b:]
    io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
    print('  sepolicy.c: add_filename_trans 换成 5.4 实现（哈希表 + otype）')
    return 0


if __name__ == '__main__':
    sys.exit(main())
