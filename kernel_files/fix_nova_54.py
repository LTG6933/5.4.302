#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_nova_54.py —— 修正新版 Nova 源码在 Linux 5.4 上的不兼容。

Nova 上游主要面向 5.10+，下面这些在 5.4 上不存在或名字不同：

  1) <linux/pgtable.h>            5.8 才从 asm/pgtable.h 拆出来
  2) <linux/pgtable_types.h>      5.4 叫 asm/pgtable-types.h
  3) KERNEL_VERSION(a,b,c) 宏      有的编译单元没 include linux/version.h，
                                   在 -Werror 下会直接报宏未定义；改用数字 329728
  4) strncpy_from_user_nofault()   5.7 才有，5.4 只有 strncpy_from_user()
  5) __p4d_to_phys()               3 级页表配置下没有，用 p4d_val & PTE_ADDR_MASK
  6) copy_to_kernel_nofault()      5.8 才有，5.4 是 probe_kernel_write
  7) SECCOMP_ARCH_NATIVE_NR        5.9 才有，5.4 用 __NR_syscalls
  8) fsnotify_ops.handle_inode_event  5.9 才有，5.4 只有 handle_event

前 7 项是符号级回退，第 8 项是结构级适配（要包一层 + 前向声明）。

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
V57 = 5 * 65536 + 7 * 256          # 329472
VDSO_MARK = '/* KSU_54_SHIM: vdso_clock_mode */'
OPS_MARK = '.handle_event = ksu_fsnotify_inode_event_54,'
PROTO_MARK = '/* KSU_54_SHIM: fsnotify 前向声明 */'
WRAP_MARK = '/* KSU_54_SHIM: fsnotify inode_event 回退 */'

REWRITES = [
    # linux/minmax.h 是 5.11 才从 linux/kernel.h 拆出来的。
    # 用 __has_include 探测比写死版本号稳，clang/gcc 都支持
    ('#include <linux/minmax.h>',
     '/* KSU_54_SHIM: minmax.h */\n'
     '#if defined(__has_include)\n'
     '#if __has_include(<linux/minmax.h>)\n'
     '#include <linux/minmax.h>\n'
     '#endif\n'
     '#endif',
     'KSU_54_SHIM: minmax.h'),
    ('#include <linux/pgtable.h>',
     '/* KSU_54_SHIM: pgtable */\n'
     '#if LINUX_VERSION_CODE >= %d /* 5.8.0 */\n'
     '#include <linux/pgtable.h>\n'
     '#else\n'
     '#include <asm/pgtable.h>\n'
     '#endif' % V58,
     'KSU_54_SHIM: pgtable'),
    ('#include <linux/pgtable_types.h>',
     '/* KSU_54_SHIM: pgtable_types */\n'
     '#if LINUX_VERSION_CODE >= %d /* 5.8.0 */\n'
     '#include <linux/pgtable_types.h>\n'
     '#else\n'
     '#include <asm/pgtable-types.h>\n'
     '#endif' % V58,
     'KSU_54_SHIM: pgtable_types'),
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

SYMBOL_SHIMS = [
    # TWA_RESUME/TWA_SIGNAL：5.9 把 task_work_add 的 bool 参数换成了枚举，
    # 5.4 第三参就是 bool，true 表示回到用户态前执行，等价于 TWA_RESUME
    ('TWA_RESUME',
     '#define TWA_RESUME',
     '''/* KSU_54_SHIM: TWA_RESUME */
#if LINUX_VERSION_CODE < %d
#ifndef TWA_RESUME
#define TWA_RESUME	true
#endif
#endif''' % V58),
    ('__p4d_to_phys',
     '#define __p4d_to_phys',
     '''/* KSU_54_SHIM: __p4d_to_phys */
#ifndef __p4d_to_phys
#define __p4d_to_phys(p4d)	(p4d_val(p4d) & PTE_ADDR_MASK)
#endif'''),
    ('copy_to_kernel_nofault',
     '#define copy_to_kernel_nofault',
     '''/* KSU_54_SHIM: copy_to_kernel_nofault */
#ifndef copy_to_kernel_nofault
#define copy_to_kernel_nofault(dst, src, size)	probe_kernel_write(dst, src, size)
#endif'''),
    # copy_from_user_nofault / copy_to_user_nofault：5.8 才进 uaccess.h。
    # 5.4 用 __copy_*_user_inatomic 包 pagefault_disable 实现同样语义：
    # 不触发缺页处理，失败就立刻返回。access_ok 在 5.4 是三参数，这里不调它，
    # __copy_*_user_inatomic 自己会做边界检查。
    ('copy_from_user_nofault',
     'long copy_from_user_nofault(void *dst',
     '''/* KSU_54_SHIM: copy_from_user_nofault */
#if LINUX_VERSION_CODE < %d
#ifndef copy_from_user_nofault
static inline long copy_from_user_nofault(void *dst,
					 const void __user *src, size_t size)
{
	long ret;

	pagefault_disable();
	ret = __copy_from_user_inatomic(dst, src, size);
	pagefault_enable();
	return ret ? -EFAULT : 0;
}
#endif
#endif''' % V58),
    ('copy_to_user_nofault',
     'long copy_to_user_nofault(void __user *dst',
     '''/* KSU_54_SHIM: copy_to_user_nofault */
#if LINUX_VERSION_CODE < %d
#ifndef copy_to_user_nofault
static inline long copy_to_user_nofault(void __user *dst,
					const void *src, size_t size)
{
	long ret;

	pagefault_disable();
	ret = __copy_to_user_inatomic(dst, src, size);
	pagefault_enable();
	return ret ? -EFAULT : 0;
}
#endif
#endif''' % V58),
    ('SECCOMP_ARCH_NATIVE_NR',
     '#define SECCOMP_ARCH_NATIVE_NR',
     '''/* KSU_54_SHIM: SECCOMP_ARCH_NATIVE_NR */
#ifndef SECCOMP_ARCH_NATIVE_NR
#include <asm/unistd.h>
#define SECCOMP_ARCH_NATIVE_NR\t(__NR_syscalls)
#endif'''),
]

FS_PROTO = PROTO_MARK + '''
#if LINUX_VERSION_CODE < %d
static int ksu_fsnotify_inode_event_54(struct fsnotify_group *group,
				       struct inode *inode, u32 mask,
				       const void *data, int data_type,
				       const struct qstr *file_name, u32 cookie,
				       struct fsnotify_iter_info *iter_info);
#endif''' % V58

FS_WRAP = WRAP_MARK + '''
#if LINUX_VERSION_CODE < %d
static int ksu_fsnotify_inode_event_54(struct fsnotify_group *group,
				       struct inode *inode, u32 mask,
				       const void *data, int data_type,
				       const struct qstr *file_name, u32 cookie,
				       struct fsnotify_iter_info *iter_info)
{
	struct fsnotify_mark *mark = NULL;

	if (iter_info) {
		/* 5.4 的枚举是 FSNOTIFY_OBJ_TYPE_INODE；5.9 才改名 ITER_TYPE。
		 * 枚举成员不是宏，defined() 检测不到，所以这里直接用 5.4 的名字。 */
		mark = iter_info->marks[FSNOTIFY_OBJ_TYPE_INODE];
	}
	return ksu_handle_inode_event(mark, mask, inode, NULL, file_name, cookie);
}
#endif''' % V58

PAT_OPS_FIELD = re.compile(r'^([ \t]*)\.handle_inode_event\s*=\s*ksu_handle_inode_event\s*,\s*$', re.M)
PAT_OPS_DEF = re.compile(r'^([ \t]*)(?:static\s+)?(?:const\s+)?struct fsnotify_ops\s+\w+\s*=.*$', re.M)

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
        pos = 2 if VER_MARK in s else 0
        return '\n'.join(lines[:pos] + [block] + lines[pos:]), True
    return '\n'.join(lines[:last + 1] + [block] + lines[last + 1:]), True


def patch_vdso_clock_mode(s):
    """clocksource.vdso_clock_mode 是 5.7 才加的成员，5.4 上整条赋值包起来跳过。"""
    if VDSO_MARK in s or '->vdso_clock_mode' not in s:
        return s, 0
    i = s.find('->vdso_clock_mode')
    ls = s.rfind('\n', 0, i) + 1
    semi = s.find(';', i)
    if semi < 0:
        return s, 0
    stmt = s[ls:semi + 1]
    ind = re.match(r'[ \t]*', stmt).group(0)
    blk = (ind + VDSO_MARK + '\n'
           + ind + '#if LINUX_VERSION_CODE >= %d /* 5.7.0 */\n' % V57
           + stmt + '\n'
           + ind + '#endif')
    return s[:ls] + blk + s[semi + 1:], 1


def patch_fsnotify(s):
    """结构级适配：ops 字段条件编译 + 前向声明 + 包装函数。返回 (s, 命中数)"""
    n = 0
    if OPS_MARK not in s:
        def repl(m):
            ind = m.group(1)
            return (ind + '#if LINUX_VERSION_CODE >= %d\n' % V58
                    + ind + '.handle_inode_event = ksu_handle_inode_event,\n'
                    + ind + '#else\n'
                    + ind + '.handle_event = ksu_fsnotify_inode_event_54,\n'
                    + ind + '#endif')
        s, cnt = PAT_OPS_FIELD.subn(repl, s, count=1)
        if cnt:
            n += 1
    if PROTO_MARK not in s:
        m = PAT_OPS_DEF.search(s)
        if m:
            ind = m.group(1)
            blk = '\n'.join(ind + ln if ln else ln for ln in FS_PROTO.split('\n'))
            s = s[:m.start()] + blk + '\n' + s[m.start():]
            n += 1
    if WRAP_MARK not in s:
        s = s.rstrip('\n') + '\n' + FS_WRAP + '\n'
        n += 1
    return s, n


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
        rel = os.path.relpath(path, root).replace(os.sep, '/')
        need = False

        for old, new, mark in REWRITES:
            if old in s and mark not in s:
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

        if rel.endswith('extension/cpu_spoof.c'):
            s, cnt = patch_vdso_clock_mode(s)
            if cnt:
                n_shim += cnt
                need = True

        if rel.endswith('manager/pkg_observer.c'):
            s, cnt = patch_fsnotify(s)
            if cnt:
                n_shim += cnt
                need = True

        if need and VER_HDR not in s and VER_MARK not in s:
            s = VER_MARK + '\n' + VER_HDR + '\n' + s
            n_ver += 1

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
