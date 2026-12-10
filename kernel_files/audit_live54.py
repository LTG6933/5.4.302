#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit_live54.py —— 判断 LINUX_VERSION_CODE=329006（5.4.302）时，
哪些 5.4 不存在的东西仍落在活跃分支里。

和 audit_nova.py 的区别：那个只看「>= 5.5 的守卫」在不在，会把
    #if LINUX_VERSION_CODE < 329728
        ... 5.4 专用 ...
    #else
        ... 新 API ...
    #endif
误判成无守卫。这里做真正的条件求值。

用法: audit_live54.py <kernel_root>
"""

import io
import os
import re
import sys

LIVE = 329006  # 5.4.302

BAD = [
    ('struct selinux_policy', r'\bstruct\s+selinux_policy\b'),
    ('selinux_state.policy/policy_mutex',
     r'selinux_state\.policy\b|\bpolicy_mutex\b'),
    ('filename_trans_key', r'\bfilename_trans_key\b'),
    ('policydb_filenametr_search', r'\bpolicydb_filenametr_search\b'),
    ('filename_trans_datum 新字段', r'->stypes\b'),
    ('selinux_state.status_page', r'selinux_state\.status_page\b'),
    ('selinux_state.status_lock', r'selinux_state\.status_lock\b'),
    ('copy_from_user_nofault', r'\bcopy_from_user_nofault\b'),
    ('copy_to_user_nofault', r'\bcopy_to_user_nofault\b'),
    ('strncpy_from_user_nofault', r'\bstrncpy_from_user_nofault\b'),
    ('TWA_RESUME', r'\bTWA_RESUME\b'),
    ('linux/minmax.h', r'#\s*include\s*<linux/minmax\.h>'),
    ('linux/pgtable.h', r'#\s*include\s*<linux/pgtable\.h>'),
    ('linux/pgtable_types.h', r'#\s*include\s*<linux/pgtable_types\.h>'),
    ('SECCOMP_ARCH_NATIVE_NR', r'\bSECCOMP_ARCH_NATIVE_NR\b'),
    ('__p4d_to_phys', r'\b__p4d_to_phys\b'),
    ('vdso_clock_mode', r'\bvdso_clock_mode\b'),
    ('fsnotify handle_inode_event', r'\.handle_inode_event\b'),
    ('sidtab_search_entry(5.7+)', r'\bsidtab_search_entry\b'),
    ('sidtab_sid2str_get/put(5.11+)', r'\bsidtab_sid2str_(get|put)\b'),
    ('sidtab_str_cache(5.11+)', r'\bsidtab_str_cache\b'),
    ('struct sidtab_entry(5.7+)', r'\bstruct\s+sidtab_entry\b'),
    ('symtab_search 未声明', r'\bsymtab_search\b'),
]

SHIMMED = {
    'copy_from_user_nofault', 'copy_to_user_nofault',
    'strncpy_from_user_nofault', 'TWA_RESUME',
    'linux/minmax.h', 'linux/pgtable.h', 'linux/pgtable_types.h',
    'SECCOMP_ARCH_NATIVE_NR', '__p4d_to_phys', 'vdso_clock_mode',
    'fsnotify handle_inode_event',
    'sidtab_search_entry(5.7+)',
    'sidtab_sid2str_get/put(5.11+)',
    'struct sidtab_entry(5.7+)',
    'symtab_search 未声明',
}


def kv_val(m):
    return str(int(m.group(1)) * 65536 + int(m.group(2)) * 256 + int(m.group(3)))


def eval_cond(expr):
    e = re.sub(r'KERNEL_VERSION\s*\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)',
               kv_val, expr.strip())
    if not re.search(r'LINUX_VERSION_CODE', e):
        return True                      # 与版本无关，保守视为成立
    m = re.match(r'^\(?\s*LINUX_VERSION_CODE\s*(>=|<=|==|>|<)\s*(\d+)\s*\)?$', e)
    if m:
        op, val = m.group(1), int(m.group(2))
        return {'>=': LIVE >= val, '>': LIVE > val, '<=': LIVE <= val,
                '<': LIVE < val, '==': LIVE == val}[op]
    m = re.match(r'^\(?\s*(\d+)\s*(>=|<=|==|>|<)\s*LINUX_VERSION_CODE\s*\)?$', e)
    if m:
        val, op = int(m.group(1)), m.group(2)
        return {'>=': val >= LIVE, '>': val > LIVE, '<=': val <= LIVE,
                '<': val < LIVE, '==': val == LIVE}[op]
    return True                          # 组合条件，保守视为成立


def scan(path):
    hits = []
    stack = []
    name = os.path.relpath(path)
    with io.open(path, encoding='utf-8', errors='replace') as f:
        for no, line in enumerate(f, 1):
            st = line.strip()
            m = re.match(r'#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)', st)
            if m:
                kind, rest = m.group(1), m.group(2)
                if kind == 'if':
                    stack.append(eval_cond(rest))
                elif kind in ('ifdef', 'ifndef'):
                    stack.append(True)
                elif kind == 'elif':
                    if stack:
                        stack[-1] = (not stack[-1]) and eval_cond(rest)
                elif kind == 'else':
                    if stack:
                        stack[-1] = not stack[-1]
                elif kind == 'endif':
                    if stack:
                        stack.pop()
                continue
            if not all(stack):
                continue
            for label, pat in BAD:
                if re.search(pat, line):
                    hits.append((name, no, label, st[:100]))
                    break
    return hits


def main():
    if len(sys.argv) < 2:
        print('用法: audit_live54.py <kernel_root>')
        return 2
    root = sys.argv[1]
    files = []
    for dp, _, fns in os.walk(root):
        for fn in fns:
            if fn.endswith(('.c', '.h')):
                files.append(os.path.join(dp, fn))

    allh = []
    for p in sorted(files):
        allh.extend(scan(p))

    hard = [h for h in allh if h[2] not in SHIMMED]
    soft = [h for h in allh if h[2] in SHIMMED]

    print('=' * 70)
    print('5.4.302 活跃分支里仍有 5.4 没有的东西（真正的编译障碍）')
    print('=' * 70)
    if not hard:
        print('  无')
    for name, no, label, text in hard:
        print('  %s:%d  [%s]' % (name, no, label))
        print('      %s' % text)

    print()
    print('=' * 70)
    print('由 shim 脚本负责的符号（确认 shim 覆盖即可）')
    print('=' * 70)
    seen = set()
    for name, no, label, text in soft:
        if label in seen:
            continue
        seen.add(label)
        print('  %s:%d  [%s]' % (name, no, label))

    print()
    print('文件数 %d，硬障碍 %d，需 shim %d 类'
          % (len(files), len(hard), len(seen)))
    return 0


if __name__ == '__main__':
    sys.exit(main())