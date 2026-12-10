#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""全量审计 Nova 源码在 Linux 5.4 上的不兼容点。"""
import io, os, re, sys, collections

# 5.5+ 才引入的符号/字段/宏（在 5.4 上编不过）
NEW_API = [
    # 头文件
    (r'#include\s*<linux/pgtable\.h>', 'pgtable.h 是 5.8 才拆出来的'),
    (r'#include\s*<linux/pgtable_types\.h>', 'pgtable_types.h 是 5.8 才有的'),
    (r'#include\s*<linux/maple_tree\.h>', 'maple_tree 6.1'),
    # uaccess
    (r'\bcopy_from_user_nofault\b', '5.8'),
    (r'\bcopy_to_user_nofault\b', '5.8'),
    (r'\bcopy_struct_from_user\b', '5.7'),
    (r'\bstrncpy_from_user_nofault\b', '5.7'),
    (r'\bstrnlen_user_nofault\b', '5.9'),
    (r'\bcheck_copy_size\b', '5.7 改签名'),
    (r'\bunsafe_get_user\b', '5.4 有，但语义不同'),
    (r'\bset_fs\s*\(|\bget_fs\s*\(', '5.10 移除'),
    # mm
    (r'\bmmap_(read|write)_(lock|unlock)\b|->mmap_lock\b', '5.8 改名 mmap_sem'),
    (r'\bvm_lock\b|\bvma_start_write\b|\bVMA_LOCK', '6.1 per-VMA'),
    (r'\bkmap_local_\w+', '5.11'),
    (r'\bkunmap_local\b', '5.11'),
    (r'\bkmap_local_index\b', '5.11'),
    (r'\bfolio\w*', '5.16 folio'),
    (r'\bVM_DROPPABLE\b', '6.x'),
    (r'\bpgprot_decrypted\b', '5.14'),
    (r'\bmmget_not_zero\b', '5.7'),
    (r'\bmmput_async\b', '5.4 有'),
    # filename_trans / SELinux
    (r'\bstruct filename_trans_key\b', '5.7+'),
    (r'\bpolicydb_filenametr_search\b', '5.9'),
    (r'\bcompat_filename_trans_count\b', '5.9'),
    (r'\bfilenametr_key_params\b', '5.9'),
    (r'\bstruct selinux_policy\b', '5.8+'),
    (r'->policy_mutex\b', '5.8+'),
    (r'\bselinux_state\.policy\b', '5.8+'),
    (r'\bavc_ss_reset\b', '签名 5.5/5.8 变过'),
    (r'\bsecurity_secctx_to_secid\b', '5.4 无 secid 输出'),
    (r'\bavc_has_perm\s*\(', '参数 5.4 与 5.10 不同'),
    (r'\btask_work_add\s*\([^)]*TWA_', '5.9 枚举'),
    (r'\bTWA_(NONE|RESUME|SIGNAL)\b', '5.9'),
    # fsnotify
    (r'\.handle_inode_event\b', '5.9'),
    (r'\bFSNOTIFY_ITER_TYPE_\w+', '5.9 改名'),
    # clocksource / time
    (r'\bvdso_clock_mode\b', '5.7'),
    (r'\bclocksource_enum\b', '5.7'),
    # proc / sysctl / class
    (r'\bstruct proc_ops\b', '5.6'),
    (r'\bregister_sysctl\s*\(', '5.8'),
    (r'\bclass_create\s*\(\s*"', '5.4 要 owner 参数'),
    (r'\bEXPORT_SYMBOL_NS\b|\bMODULE_IMPORT_NS\b', '5.4 无命名空间导出'),
    (r'\bmodule_put_and_kthread_exit\b', '5.17'),
    (r'\bkthread_complete_and_exit\b', '5.17'),
    # iov
    (r'\biov_iter_(kvec|ubuf|bvec|discard|pipe|kip)\b', '5.5 改'),
    (r'\biov_iter_npages\b', '5.4 有'),
    (r'\bimport_ubuf\b', '6.3'),
    (r'\biov_iter_ubuf\b', '6.3'),
    # 其他
    (r'\bno_llseek\b', '5.11 移除'),
    (r'\bgenhd_device_init\b', '5.x'),
    (r'\b__randomize_layout\b', '5.4 有'),
    (r'\bSYSCALL_DEFINE\w*\s*\(', '重定义需小心'),
    (r'\bksym_ldr\w*', '自定义'),
    (r'\bguard\s*\(', '6.4 cleanup'),
    (r'\bCLASS\s*\(', '6.4'),
    (r'\bDEFINE_FREE\b', '6.4'),
    (r'\b__free\s*\(', '6.4'),
    (r'\bno_free_ptr\b', '6.4'),
    (r'\bnullptr\b', 'C23'),
    (r'\bfolio_\w+', '5.16'),
    (r'\bbdev_nr_zones\b', '5.11'),
    (r'\bbio_start\b', '5.18'),
    (r'\bbio_end\b', '5.18'),
    (r'\bBLK_STS_\w+', '5.x 新增若干'),
    (r'\bpr_warn_once\b', '5.4 有'),
    (r'\bWARN_ON_ONCE\b', '5.4 有'),
    (r'\bstrscpy_pad\b', '5.6'),
    (r'\bsysfs_emit\b', '5.4 有'),
    (r'\bsysfs_emit_at\b', '5.4 有'),
    (r'\bdevm_kfree\b', '5.4 有'),
    (r'\bkmemdup_nul\b', '5.4 有'),
    (r'\bmemdup_user_nul\b', '5.4 有'),
    (r'\bkvcalloc\b', '5.4 有'),
    (r'\bkvmalloc_array\b', '5.4 有'),
    (r'\bvmemdup_user\b', '5.4 有'),
    (r'\bstrndup_user\b', '5.4 有'),
    (r'\btime64_t\b', '5.4 有'),
    (r'\bktime_get_boottime\b', '5.4 有'),
    (r'\bktime_get_real_fast_ns\b', '5.4 有'),
    (r'\bktime_get_coarse_real_ts64\b', '5.4 有'),
    (r'\bktime_get_ts64\b', '5.4 有'),
    (r'\bns_to_timespec64\b', '5.4 有'),
    (r'\bfrom_kuid_munged\b', '5.4 有'),
    (r'\bmake_kuid\b', '5.4 有'),
    (r'\bcurrent_user_ns\b', '5.4 有'),
    (r'\b__task_pid_nr_ns\b', '5.4 有'),
    (r'\bfind_get_pid\b', '5.4 有'),
]

# 只在没有版本守卫时才算炸弹的高危项
CRITICAL = [
    'copy_from_user_nofault', 'copy_to_user_nofault', 'copy_struct_from_user',
    'strncpy_from_user_nofault', 'mmap_read_lock', 'mmap_write_lock',
    'kmap_local_page', 'kmap_local_index', 'struct filename_trans_key',
    'policydb_filenametr_search', 'struct selinux_policy', 'TWA_RESUME',
    'TWA_SIGNAL', 'vdso_clock_mode', 'struct proc_ops', 'register_sysctl',
    'EXPORT_SYMBOL_NS', 'MODULE_IMPORT_NS', 'nullptr', 'strscpy_pad',
]

def build_guard_map(lines):
    """标记每一行是否处于 >= 5.5 的版本守卫块内"""
    stack = []      # (is_new_guard, is_else)
    out = []
    for ln in lines:
        t = ln.strip()
        m = re.match(r'#\s*if.*LINUX_VERSION_CODE\s*>=', t)
        if m:
            m2 = re.search(r'KERNEL_VERSION\(\s*(\d+)\s*,\s*(\d+)', t)
            ver = (int(m2.group(1)), int(m2.group(2))) if m2 else None
            stack.append(ver and ver >= (5, 5))
            out.append(False)
            continue
        if re.match(r'#\s*if', t) or re.match(r'#\s*ifdef', t) or re.match(r'#\s*ifndef', t):
            stack.append(False)
            out.append(False)
            continue
        if re.match(r'#\s*elif', t):
            out.append(False)
            continue
        if re.match(r'#\s*else', t):
            if stack:
                stack[-1] = False   # else 分支是旧版路径
            out.append(False)
            continue
        if re.match(r'#\s*endif', t):
            if stack:
                stack.pop()
            out.append(False)
            continue
        out.append(any(stack))
    return out


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    files = []
    for dp, _d, fns in os.walk(root):
        if any(x in dp for x in ('/manager/', '/userspace/', '/preinit/runner')):
            continue
        for fn in fns:
            if fn.endswith(('.c', '.h')):
                files.append(os.path.join(dp, fn))

    report = collections.defaultdict(list)
    critical_hits = []

    for f in files:
        try:
            s = io.open(f, encoding='utf-8', errors='surrogateescape').read()
        except OSError:
            continue
        lines = s.split('\n')
        guarded = build_guard_map(lines)
        rel = os.path.relpath(f, root)
        for i, ln in enumerate(lines, 1):
            for pat, why in NEW_API:
                if re.search(pat, ln):
                    in_new = guarded[i - 1]
                    tag = 'NEW-BRANCH' if in_new else 'UNGUARDED'
                    report[(pat, why)].append((rel, i, ln.strip()[:100], tag))
                    sym = pat.strip('\\b').split('\\b')[0].strip('\\').strip('(')
                    for c in CRITICAL:
                        if c in ln and not in_new:
                            critical_hits.append((rel, i, c, ln.strip()[:100]))
                            break
                    break

    print('=' * 70)
    print('一、无版本守卫但用了新 API —— 一定会编不过')
    print('=' * 70)
    seen = set()
    for rel, i, c, txt in critical_hits:
        k = (rel, i)
        if k in seen:
            continue
        seen.add(k)
        print('  %s:%d  [%s]' % (rel, i, c))
        print('      %s' % txt)
    print('  合计: %d 处' % len(seen))

    print()
    print('=' * 70)
    print('二、全部命中（含已守卫的）')
    print('=' * 70)
    for (pat, why), hits in sorted(report.items(), key=lambda x: -len(x[1])):
        print('  [%s] %s  (%d 处)' % (pat.replace('\\\\b', ''), why, len(hits)))
        for rel, i, txt, tag in hits[:4]:
            print('    %-42s %5d %-11s %s' % (rel, i, tag, txt))
        if len(hits) > 4:
            print('    ... 还有 %d 处' % (len(hits) - 4))
    return 0


if __name__ == '__main__':
    sys.exit(main())
