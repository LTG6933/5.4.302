#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scan_nova_54.py —— 只读扫描：把 Nova 里可能踩到 5.4 缺失 API 的位置全部列出来。

不修改任何文件。目的是把「一轮编译只暴露一个错误」变成「一次列出全部候选」，
省掉反复 30~60 分钟编译的来回。

用法: scan_nova_54.py <kernel_root>
"""

import io
import os
import re
import sys

# (标签, 正则, 说明)
CHECKS = [
    ('mmap_lock', r'\bmmap_(read|write)_(lock|unlock)|->mmap_lock\b',
     '5.8 把 mmap_sem 改名成 mmap_lock，5.4 只有 down_read(&mm->mmap_sem)'),
    ('proc_ops', r'\bstruct proc_ops\b|\bproc_ops\b',
     'proc_ops 是 5.6 才有的，5.4 用 file_operations'),
    ('class_create', r'\bclass_create\s*\(',
     '5.4 的 class_create 要 (owner, name)，只传 name 会报参数不匹配'),
    ('register_sysctl', r'\bregister_sysctl\s*\(|\bsysctl_register\b',
     '5.8 新增 register_sysctl，5.4 用 register_sysctl_table'),
    ('iov_iter', r'\biov_iter_\w+\s*\(',
     '5.5 改过 iov_iter 系列签名'),
    ('kmap_local', r'\bkmap_local_\w+',
     '5.11 才有 kmap_local，5.4 用 kmap/kmap_atomic'),
    ('set_fs', r'\bset_fs\s*\(|\bget_fs\s*\(',
     '5.10 移除 set_fs，5.4 有'),
    ('avc_has_perm', r'\bavc_has_perm\s*\(',
     '参数个数 5.4 与 5.10 不同'),
    ('secctx_to_secid', r'\bsecurity_secctx_to_secid\s*\(',
     '5.4 没有 secid 输出参数'),
    ('type_val_to_struct', r'\btype_val_to_struct\w*',
     '5.4 是 type_val_to_struct_array 的写法'),
    ('vma_lock', r'\bvm_lock\b|\bvma_start_write|\bVMA_LOCK',
     'per-VMA lock 是 6.1 才有的'),
    ('VM_DROPPABLE', r'\bVM_DROPPABLE\b', '6.x 新标志'),
    ('task_work_enum', r'\bTWA_(NONE|RESUME|SIGNAL)\b',
     '5.9 才有，5.4 第三参是 bool（已补 TWA_RESUME）'),
    ('vdso_clock_mode', r'\bvdso_clock_mode\b',
     '5.7 才有（已补）'),
    ('kallsyms_lookup_name', r'\bkallsyms_lookup_name\s*\(',
     '5.7 起不再导出，但树内调用仍可用'),
    ('inode_state_bits', r'\bINODE_STATE_\w+',
     'SUSFS/Nova 自定义位，5.4 的 i_state 是 enum'),
    ('s_user_ns', r'->s_user_ns\b', '5.4 有，但语义与 5.8 后不同'),
    ('kprobe_ops', r'\bregister_kprobe\b|\bstruct kprobe\b',
     '5.4 的 kprobe 结构字段与 6.x 差异大'),
    ('tracepoint', r'\bfor_each_kernel_tracepoint\b|\b__tracepoint_ptr\b',
     'tracepoint 枚举 5.4/5.10 不同'),
    ('cred_guard_mutex', r'\bcred_guard_mutex\b', '5.4 叫 cred_guard_mutex，写法接近'),
    ('memfd', r'\bmemfd_create\b|\bMFD_\w+', '5.4 有 memfd，标志位可能缺'),
    ('copy_struct_from_user', r'\bcopy_struct_from_user\s*\(',
     '5.7 才有'),
    ('strscpy', r'\bstrscpy\s*\(', '5.4 有 strscpy，确认在'),
    ('nsproxy', r'\btask_active_pid_ns\b|\bnsproxy\b', '写法接近'),
    ('bfp/ebp', r'\bbpf_\w+\s*\(', 'BPF 内部 API 变动频繁'),
    ('EXPORT_SYMBOL_NS', r'\bEXPORT_SYMBOL_NS\b|\bMODULE_IMPORT_NS\b',
     '5.4 没有命名空间导出'),
    ('ctor_return', r'\bvoid\s*\(\s*\*ctor\s*\)', 'ctor 返回类型 6.x 改过'),
]

MAX_PER_CHECK = 6
MAX_TOTAL = 240


def main():
    if len(sys.argv) < 2:
        print('用法: scan_nova_54.py <kernel_root>')
        return 2
    root = sys.argv[1]
    base = os.path.join(root, 'drivers/kernelsu')
    if not os.path.isdir(base):
        print('  跳过扫描：没找到 drivers/kernelsu')
        return 0

    files = []
    for dirpath, _d, fns in os.walk(base):
        for fn in fns:
            if fn.endswith(('.c', '.h')):
                files.append(os.path.join(dirpath, fn))

    total = 0
    print('  === 5.4 兼容性候选清单（只读，不改代码）===')
    for tag, pat, why in CHECKS:
        rx = re.compile(pat)
        hits = []
        for f in files:
            try:
                lines = io.open(f, encoding='utf-8', errors='surrogateescape').read().split('\n')
            except OSError:
                continue
            for i, ln in enumerate(lines, 1):
                if rx.search(ln):
                    hits.append((os.path.relpath(f, root), i, ln.strip()[:110]))
                    if len(hits) >= MAX_PER_CHECK:
                        break
            if len(hits) >= MAX_PER_CHECK:
                break
        if not hits:
            continue
        print('  [%s] %s' % (tag, why))
        for rel, ln, txt in hits:
            print('    %s:%d  %s' % (rel, ln, txt))
            total += 1
            if total >= MAX_TOTAL:
                print('  ... 已达输出上限')
                return 0
    print('  === 候选总数: %d ===' % total)
    return 0


if __name__ == '__main__':
    sys.exit(main())
