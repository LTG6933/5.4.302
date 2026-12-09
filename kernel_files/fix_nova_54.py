#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_nova_54.py —— 修正新版 Nova 源码在 Linux 5.4 上的不兼容。

Nova 上游主要面向 5.10+，下面这些在 5.4 上不存在或名字不同：

  1) <linux/pgtable.h>           5.8 才从 asm/pgtable.h 拆出来
  2) <linux/pgtable_types.h>     5.4 叫 asm/pgtable-types.h
  3) KERNEL_VERSION(a,b,c) 宏     有的编译单元没 include linux/version.h，
                                  用它会在 -Werror 下直接报 function-like macro
                                  未定义；改成数字版本码 329728 (= 5.8.0)
  4) strncpy_from_user_nofault()  5.7 才有，5.4 只有 strncpy_from_user()

做法：
  - 需要改动的文件先确保 include <linux/version.h>（只插一次）
  - 头文件换成用数字版本码条件编译
  - strncpy_from_user_nofault 注入回退实现

用法: fix_nova_54.py <kernel_root>
"""

import io
import os
import re
import sys

V58 = 5 * 65536 + 8 * 256          # 329728
VER_HDR = '#include <linux/version.h>'
VER_MARK = '/* KSU_54_SHIM: linux/version.h */'
SHIM_MARK = '/* KSU_54_SHIM: strncpy_from_user_nofault */'

REWRITES = [
    ('#include <linux/pgtable.h>',
     '#if LINUX_VERSION_CODE >= %d /* 5.8.0 */\n'
     '#include <linux/pgtable.h>\n'
     '#else\n'
     '#include <asm/pgtable.h>\n'
     '#endif' % V58),
    ('#include <linux/pgtable_types.h>',
     '#if LINUX_VERSION_CODE >= %d /* 5.8.0 */\n'
     '#include <linux/pgtable_types.h>\n'
     '#else\n'
     '#include <asm/pgtable-types.h>\n'
     '#endif' % V58),
]

SHIM = SHIM_MARK + '''
#if LINUX_VERSION_CODE < %d /* 5.8.0 */
#ifndef strncpy_from_user_nofault
static inline long strncpy_from_user_nofault(char *dst,
					     const void __user *src,
					     long count)
{
	return strncpy_from_user(dst, src, count);
}
#endif
#endif''' % V58

# 符号级回退：5.4 上不存在的函数/宏，就地补一个等价实现
SYMBOL_SHIMS = [
    # __p4d_to_phys：5.8+ 才在 4 级页表配置下无条件提供，5.4 的 3 级配置里没有。
    # p4d 在 3 级下是 fold 的，p4d_val 等于 pgd_val，__pte_to_phys 去掉属性位即可。
    ('__p4d_to_phys',
     '#define __p4d_to_phys',
     '''/* KSU_54_SHIM: __p4d_to_phys */
#ifndef __p4d_to_phys
#define __p4d_to_phys(p4d)	(p4d_val(p4d) & PTE_ADDR_MASK)
#endif'''),
    # copy_to_kernel_nofault：5.8 才有的封装，5.4 对应 probe_kernel_write
    # SECCOMP_ARCH_NATIVE_NR：5.9 才定义（native 架构的系统调用上限），
    # 5.4 只有 __NR_syscalls
    ('SECCOMP_ARCH_NATIVE_NR',
     '#define SECCOMP_ARCH_NATIVE_NR',
     '''/* KSU_54_SHIM: SECCOMP_ARCH_NATIVE_NR */
#ifndef SECCOMP_ARCH_NATIVE_NR
#include <asm/unistd.h>
#define SECCOMP_ARCH_NATIVE_NR	(__NR_syscalls)
#endif'''),
    ('copy_to_kernel_nofault',
     '#define copy_to_kernel_nofault',
     '''/* KSU_54_SHIM: copy_to_kernel_nofault */
#ifndef copy_to_kernel_nofault
#define copy_to_kernel_nofault(dst, src, size)	probe_kernel_write(dst, src, size)
#endif'''),
]

# 结构级适配：5.4 的 fsnotify_ops 里没有 handle_inode_event（5.9 才有），
# 且老回调 handle_event 的签名多了 iter_info、少了 mark。
# 只能把 inode_event 包一层，从 iter_info 里把 mark 取出来再转调。
OPS_PATCHES = [
    (
        'manager/pkg_observer.c',
        '\t.handle_inode_event = ksu_handle_inode_event,',
        '\t#if LINUX_VERSION_CODE >= 329728\n'
        '\t.handle_inode_event = ksu_handle_inode_event,\n'
        '\t#else\n'
        '\t.handle_event = ksu_fsnotify_inode_event_54,\n'
        '\t#endif',
    ),
]

OPS_WRAPPER_MARK = '/* KSU_54_SHIM: fsnotify inode_event 回退 */'
OPS_WRAPPER = '''
/* KSU_54_SHIM: fsnotify inode_event 回退 */
#if LINUX_VERSION_CODE < 329728
static int ksu_fsnotify_inode_event_54(struct fsnotify_group *group,
				       struct inode *inode, u32 mask,
				       const void *data, int data_type,
				       const struct qstr *file_name, u32 cookie,
				       struct fsnotify_iter_info *iter_info)
{
	struct fsnotify_mark *mark = NULL;

	if (iter_info)
		mark = iter_info->marks[FSNOTIFY_ITER_TYPE_INODE];
	return ksu_handle_inode_event(mark, mask, inode, NULL, file_name, cookie);
}
#endif'''

TARGET_DIRS = ('drivers/kernelsu',)
EXTS = ('.c', '.h')


def walk_files(root):
    for base in TARGET_DIRS:
        d = os.path.join(root, base)
        if not os.path.isdir(d):
            continue
        for dirpath, _d, filenames in os.walk(d):
            for fn in filenames:
                if fn.endswith(EXTS):
                    yield os.path.join(dirpath, fn)


def insert_after_last_include(s, block, mark):
    """把 block 插到最后一个顶层 #include 之后；已有 mark 则不动。"""
    if mark in s:
        return s, False
    lines = s.split('\n')
    last = -1
    depth = 0
    for i, ln in enumerate(lines):
        t = ln.strip()
        if re.match(r'^#\s*(if|ifdef|ifndef)\b', t):
            depth += 1
        elif re.match(r'^#\s*endif\b', t):
            depth = max(0, depth - 1)
        elif t.startswith('#include') and depth == 0:
            last = i
    if last < 0:
        # 全文没有顶层 include（include 都包在条件块里）：
        # 落到文件顶部，但要在 version.h 那两行之后
        pos = 2 if VER_MARK in s else 0
        out = lines[:pos] + [block] + lines[pos:]
        return '\n'.join(out), True
    out = lines[:last + 1] + [block] + lines[last + 1:]
    return '\n'.join(out), True


def insert_before_first_include(s, block):
    """把 block 插到第一个顶层 #include 之前；已有则不插。"""
    if block.split('\n')[-1] in s:
        return s, False
    lines = s.split('\n')
    for i, ln in enumerate(lines):
        if ln.strip().startswith('#include'):
            return '\n'.join(lines[:i] + [block] + lines[i:]), True
    return s, False


def main():
    if len(sys.argv) < 2:
        print('用法: fix_nova_54.py <kernel_root>')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: %s 不是目录' % root)
        return 1

    n_hdr = n_shim = n_ver = 0
    for path in walk_files(root):
        try:
            s = io.open(path, encoding='utf-8', errors='surrogateescape').read()
        except OSError:
            continue
        orig = s
        need = False

        for old, new in REWRITES:
            if old in s and 'asm/pgtable' not in s:
                s = s.replace(old, new)
                n_hdr += 1
                need = True

        if 'strncpy_from_user_nofault' in s and SHIM_MARK not in s:
            s, added = insert_after_last_include(s, SHIM, SHIM_MARK)
            if added:
                n_shim += 1
                need = True

        for sym, decl, block in SYMBOL_SHIMS:
            if sym in s and decl not in s:
                s, added = insert_after_last_include(s, block, block.split('\n')[0])
                if added:
                    n_shim += 1
                    need = True

        # 需要条件编译判断，就必须让 LINUX_VERSION_CODE 可见（只插一次）
        if need and VER_HDR not in s and VER_MARK not in s:
            # 必须放在文件最前：pgtable 的改写块本身就含 #if，
            # 插在"第一个 include"之前会落进那个 #if 里面，判断就失效了
            s = VER_MARK + '\n' + VER_HDR + '\n' + s
            n_ver += 1

        rel = os.path.relpath(path, root).replace(os.sep, '/')
        for target, old_txt, new_txt in OPS_PATCHES:
            # 替换后的内容本身还包含原文本（在 #if 分支里），
            # 所以用心跳标记判断：已经打过补丁就跳过
            if '.handle_event = ksu_fsnotify_inode_event_54,' in s:
                continue
            if not rel.endswith(target):
                continue
            # 不假定缩进是 tab 还是空格，用正则保留原缩进
            pat = re.compile(r'^([ \t]*)' + re.escape(old_txt.strip()) + r'\s*$', re.M)
            s, n = pat.subn(lambda m: ''.join(
                m.group(1) + ln.lstrip('\t') + '\n'
                for ln in new_txt.strip().split('\n')), s, count=1)
            if n:
                n_shim += 1
                need = True
        if rel.endswith('manager/pkg_observer.c') \
                and 'ksu_fsnotify_inode_event_54' in s \
                and OPS_WRAPPER_MARK not in s:
            s = s.rstrip('\n') + '\n' + OPS_WRAPPER + '\n'
            n_shim += 1
            need = True

        if s != orig:
            io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write(s)
            print('  修正 %s' % rel)

    if not (n_hdr or n_shim or n_ver):
        print('  无需修正')
    else:
        print('  头文件 %d 处，shim %d 处，version.h %d 处' % (n_hdr, n_shim, n_ver))
    return 0


if __name__ == '__main__':
    sys.exit(main())
