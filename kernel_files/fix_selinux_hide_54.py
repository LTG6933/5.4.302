#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_selinux_hide_54.py —— 适配 feature/selinux_hide.c 到 5.4。

这棵 5.4 内核的 struct selinux_state 里没有 status_page / status_lock
（安全状态页的 mmap 支持没编进来），所以「伪造 status 页」那套机制在 5.4
上取不到原始页，这里让它在 5.4 上直接跳过并打日志。

其余 selinux_hide 功能（用 backup_sepolicy 做 context 转换）不受影响，
因为 struct selinux_policy 已由 fix_selinux_54.py 在 5.4 上补齐了视图。

用法: fix_selinux_hide_54.py <kernel_root>
"""

import io
import os
import sys

V58 = 329728
V59 = 329984  # 5.9.0
MARK = 'KSU_54_HIDE'


def func_span(src, sig, start=0):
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


def main():
    if len(sys.argv) < 2:
        print('用法: fix_selinux_hide_54.py <kernel_root>')
        return 2
    root = sys.argv[1]
    p = os.path.join(root, 'drivers/kernelsu/feature/selinux_hide.c')
    if not os.path.exists(p):
        print('  WARN: selinux_hide.c 不存在')
        return 0

    s = io.open(p, encoding='utf-8').read()
    if MARK in s:
        print('  selinux_hide.c: 已有 5.4 改造，跳过')
        return 0

    done = []

    # ---- 0. 补 ss 头 + 5.4 的 sidtab_search_entry 等价实现 ----
    inc = '// security/selinux/include/security.h\n'
    if 'KSU_54_SIDTAB' not in s and inc in s:
        shim = ('// security/selinux/include/security.h\n'
                '/* 先拿真实版本号：本文件原本没有 linux/version.h，\n'
                ' * LINUX_VERSION_CODE 恒为 0（日志里那条 -Wundef 就是它） */\n'
                '#include <linux/version.h>\n'
                '/* initialize_fake_status 要用 alloc_page / page_address；\n'
                ' * 5.4 上这段以前被跳过所以没暴露，现在完整编译需要这两个头 */\n'
                '#include <linux/mm.h>\n'
                '\n'
                '#if LINUX_VERSION_CODE < %d /* 5.9.0 */\n'
                '/* KSU_54_SYMTAB: symtab_search / symtab_insert 是 5.9 才引入的，\n'
                ' * 5.4 的 ss/symtab.c 里只有 symtab_init。做法与作者在\n'
                ' * selinux/sepolicy.c 里的处理完全一致：直接转发到 hashtab。\n'
                ' * 5.4 的 struct symtab 里 table 是 struct hashtab *（5.8 起才变成值）。 */\n'
                '#include <ss/symtab.h>\n'
                '#define symtab_search(s, name) hashtab_search((s)->table, name)\n'
                '#define symtab_insert(s, name, datum) hashtab_insert((s)->table, name, datum)\n'
                '#endif\n'
                '\n'
                '#if LINUX_VERSION_CODE < %d /* 5.8.0 */\n'
                '/* KSU_54_SIDTAB: 5.4 的 sidtab 节点叫 struct sidtab_entry_leaf，\n'
                ' * 里面只有 context；struct sidtab_entry 这个名字是 5.7 才改的。\n'
                ' * 本文件只从 entry 取一次 context（&entry->context），\n'
                ' * 而 sidtab_search() 在 5.4 返回的就是 struct context *，\n'
                ' * 所以 5.4 上直接用 context 顶替 entry，不需要任何反推。 */\n'
                '#include <ss/sidtab.h>\n'
                '#define sidtab_entry context\n'
                '#define sidtab_search_entry(s, sid) sidtab_search((s), (sid))\n'
                '#endif\n'
                '\n'
                '#if LINUX_VERSION_CODE < %d /* 5.8.0 */\n'
                '/* KSU_54_STATUS: 5.8 把 status_page / status_lock 从\n'
                ' * struct selinux_ss 提到了 struct selinux_state 顶层。\n'
                ' * 这棵 5.4 的它们仍在 ss 里 —— security/selinux/ss/status.c\n'
                ' * 里用的就是 state->ss->status_lock / status_page，所以路径要\n'
                ' * 多走一层 ss->。字段本身都在，伪装 status 页可以完整工作。 */\n'
                '#define KSU_SELINUX_STATUS_LOCK(state) ((state).ss->status_lock)\n'
                '#define KSU_SELINUX_STATUS_PAGE(state) ((state).ss->status_page)\n'
                '#else\n'
                '#define KSU_SELINUX_STATUS_LOCK(state) ((state).status_lock)\n'
                '#define KSU_SELINUX_STATUS_PAGE(state) ((state).status_page)\n'
                '#endif\n' % (V59, V58, V58))
        s = s.replace(inc, shim, 1)
        done.append('补 ss/sidtab.h + sidtab_search_entry 等价实现')

    # ---- 1. status_page / status_lock 走 5.4 的 ss-> 路径 ----
    # 这棵 5.4 的 struct selinux_state 没有这两个字段，但 struct selinux_ss
    # 里有完整的 status_page / status_lock（见 ss/status.c）。
    # 之前是整段跳过 initialize_fake_status，那样伪装功能就没了；
    # 现在改成多走一层 ss->，功能完整保留。
    if '&KSU_SELINUX_STATUS_LOCK(selinux_state)' in s:
        pass  # 已经改过
    else:
        n_lock = s.count('&selinux_state.status_lock')
        s = s.replace('&selinux_state.status_lock', '&KSU_SELINUX_STATUS_LOCK(selinux_state)')
        n_page = s.count('selinux_state.status_page')
        s = s.replace('selinux_state.status_page', 'KSU_SELINUX_STATUS_PAGE(selinux_state)')
        if n_lock or n_page:
            done.append('status_page/status_lock 走 5.4 的 ss-> 路径（%d+%d 处），'
                        '伪装 status 页功能完整保留' % (n_lock, n_page))
        else:
            print('  WARN: 没找到 status_page/status_lock 引用')

    # ---- 3. rcu_dereference(selinux_state.policy) 在 5.4 上走视图 ----
    for var in ('orig_policy', 'policy'):
        tag = 'KSU_54_POLICY_VIEW_%s' % var
        if tag in s:
            continue
        old = '    %s = rcu_dereference(selinux_state.policy);' % var
        if old not in s:
            continue
        new = ('#if LINUX_VERSION_CODE < %d /* %s */\n'
               '    %s = ksu_54_policy_view();\n'
               '#else\n'
               '    %s = rcu_dereference(selinux_state.policy);\n'
               '#endif' % (V58, tag, var, var))
        s = s.replace(old, new, 1)
        done.append('%s 走 5.4 视图' % var)

    # ---- 4. sidtab_entry_to_string：5.4 没有 SID->string 缓存 ----
    sp2 = func_span(s, 'static int sidtab_entry_to_string(struct policydb *p')
    if sp2 and 'KSU_54_SID2STR' not in s:
        body_open = s.find('{', sp2[0]) + 1
        head = ('{\n'
                '#if LINUX_VERSION_CODE < %d\n'
                '    /* KSU_54_SID2STR: sidtab_str_cache 是 5.11 才有的，5.4 直接现算。\n'
                '     * 5.4 上 entry 已被 #define 成 struct context *，所以要传 entry 本身。 */\n'
                '    return context_struct_to_string(p, entry, scontext, scontext_len);\n'
                '#else\n' % V58)
        s = (s[:sp2[0]] + 'static int sidtab_entry_to_string(struct policydb *p, '
             'struct sidtab *sidtab, struct sidtab_entry *entry,\n'
             '                                  char **scontext, u32 *scontext_len)\n'
             + head + s[body_open:sp2[1]]
             + '\n#endif /* KSU_54_SID2STR */\n}' + s[sp2[1] + 1:])
        done.append('sidtab_entry_to_string 走 5.4 无缓存路径')

    if done:
        io.open(p, 'w', encoding='utf-8').write(s)
        print('  selinux_hide.c: %s' % '；'.join(done))
    return 0


if __name__ == '__main__':
    sys.exit(main())