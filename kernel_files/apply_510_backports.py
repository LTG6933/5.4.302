#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""apply_510_backports.py —— 给移植 OS4 的 odin 内核树补齐新版 KernelSU 需要的 5.10 特性。

目标树：azimeinei/xiaomi_kernel_odin_bpf（移植 OS4 的内核源码树）
已具备（不重复补）：
  - fs/namespace.c 的 path_umount()
  - fs/internal.h 的 path_umount 声明
  - kernel/module.c 的 MODULE_INIT_IGNORE_MODVERSIONS / IGNORE_VERMAGIC 处理

本脚本补两处：
  1) include/linux/seccomp.h  —— struct seccomp 加 atomic_t filter_count
  2) security/selinux/hooks.c —— check_nnp_nosuid() 放行 init exec ksud

全部幂等：已存在则跳过。

用法: python3 apply_510_backports.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import os
import re
import sys

SECCOMP_INCLUDE = '#include <linux/atomic.h>\n'
SECCOMP_FIELD = '\tatomic_t filter_count;\n'

SELINUX_DECL = '''#ifdef CONFIG_KSU
		static u32 ksu_sid;
		char *secdata;
		int error;
		u32 seclen;
#endif
'''

SELINUX_CHECK = '''#ifdef CONFIG_KSU
	if(!ksu_sid){
		security_secctx_to_secid("u:r:su:s0", strlen("u:r:su:s0"), &ksu_sid);
	}
	error = security_secid_to_secctx(old_tsec->sid, &secdata, &seclen);
	if (!error) {
		rc = strcmp("u:r:init:s0",secdata);
		security_release_secctx(secdata, seclen);
		if(rc == 0 && new_tsec->sid == ksu_sid){
			return 0;
		}
	}
#endif
'''


def patch_seccomp(root):
    p = os.path.join(root, 'include', 'linux', 'seccomp.h')
    if not os.path.exists(p):
        print('  WARN: 找不到 %s' % p)
        return 0
    src = open(p, encoding='utf-8', errors='replace').read()
    if 'filter_count' in src:
        print('  seccomp.h: filter_count 已存在，跳过')
        return 0

    if '#include <linux/atomic.h>' not in src:
        m = re.search(r'^#include <asm/seccomp\.h>[ \t]*$', src, re.M)
        if not m:
            print('  ERROR: seccomp.h 里找不到 #include <asm/seccomp.h>')
            return 1
        src = src[:m.end()] + '\n' + SECCOMP_INCLUDE.rstrip('\n') + src[m.end():]

    m = re.search(r'(struct seccomp \{\n\tint mode;\n\tstruct seccomp_filter \*filter;\n)', src)
    if not m:
        print('  ERROR: seccomp.h 里找不到 struct seccomp 定义')
        return 1
    src = src[:m.end()] + SECCOMP_FIELD + src[m.end():]

    open(p, 'w', encoding='utf-8').write(src)
    print('  seccomp.h: 已加 atomic_t filter_count 和 #include <linux/atomic.h>')
    return 0


def patch_selinux(root):
    p = os.path.join(root, 'security', 'selinux', 'hooks.c')
    if not os.path.exists(p):
        print('  WARN: 找不到 %s' % p)
        return 0
    src = open(p, encoding='utf-8', errors='replace').read()
    if 'u:r:su:s0' in src or 'ksu_sid' in src:
        print('  selinux/hooks.c: ksud 放行已存在，跳过')
        return 0

    m = re.search(r'static int check_nnp_nosuid\([^)]*\)\n\{\n', src)
    if not m:
        print('  ERROR: selinux/hooks.c 里找不到 check_nnp_nosuid()')
        return 1
    src = src[:m.end()] + SELINUX_DECL + src[m.end():]

    anchors = [
        'if (!nnp && !nosuid)\n\t\treturn 0; /* neither NNP nor nosuid */\n',
        'if (!nnp && !nosuid)\n\t\treturn 0;\n',
    ]
    hit = None
    for a in anchors:
        i = src.find(a)
        if i >= 0:
            hit = (i, a)
            break
    if not hit:
        print('  ERROR: selinux/hooks.c 里找不到 nnp/nosuid 早退分支')
        return 1
    i, a = hit
    src = src[:i + len(a)] + '\n' + SELINUX_CHECK + src[i + len(a):]

    open(p, 'w', encoding='utf-8').write(src)
    print('  selinux/hooks.c: 已加 init exec ksud 放行')
    return 0



MODULE_FORCE = '''
	/*
	 * 这里曾经硬插 MODULE_INIT_IGNORE_MODVERSIONS 与 MODULE_INIT_IGNORE_VERMAGIC
	 * 两个 flag，目的是「让任意 5.4.x 内核都能加载 vendor 模块」，
	 * 实际上把两道校验全废掉了，后果分两层：
	 *
	 * 1) 忽略 vermagic 让 check_modinfo() 第一行就把 modmagic 置 NULL，
	 *    直接跳进 try_to_force_load()。FORCE_LOAD 开时返回 0、模块照载，
	 *    只在 taint 里留个 F；FORCE_LOAD 关时返回 -ENOEXEC，一行日志都不打，
	 *    用户态只看到 Exec format error，dmesg 全空 —— 极难定位。
	 *
	 * 2) 忽略 modversions 把 info->index.vers 置 0，check_version() 的
	 *    CRC 比对整条跳过。于是 2026-09-02 那批 5.4.259 的旧模块
	 *    （exfat.ko / cameralog.ko / bootinfo.ko）也能被塞进内核，
	 *    运行时调用错位符号，panic() 里 local_irq_disable + smp_send_stop，
	 *    mtdoops 来不及落盘，表现为卡开机第一屏、无任何崩溃记录。
	 *
	 * 这两道校验本来该做的事，本树的模块完全满足：
	 * camera.ko（2026-12-04 10:44，与原移植内核同批）的 .modinfo 里
	 * vermagic=5.4.302-qgki-odin-QiuChenly SMP preempt mod_unload modversions aarch64，
	 * 与本树 UTS_RELEASE + SMP + PREEMPT + MODULE_UNLOAD + MODVERSIONS +
	 * MODULE_ARCH_VERMAGIC("aarch64") 逐字相同，same_magic() 返回 MATCH；
	 * 同名符号的 genksyms CRC 也与本树一致。所以不需要任何绕过。
	 *
	 * 撤掉之后：匹配的模块走正常路径加载（taint 里不会再有 F），
	 * 不匹配的旧模块被如实拒绝，而不是被硬塞进来把内核带崩。
	 */
'''


def patch_module_check(root):
    p = os.path.join(root, 'kernel', 'module.c')
    if not os.path.exists(p):
        print('  WARN: 找不到 %s' % p)
        return 0
    src = open(p, encoding='utf-8', errors='replace').read()
    if 'flags |= MODULE_INIT_IGNORE_VERMAGIC' in src:
        # 旧版补丁留下的强制忽略，必须清掉，否则所有模块都走 force 路径
        src = src.replace('\tflags |= MODULE_INIT_IGNORE_MODVERSIONS;\n', '')
        src = src.replace('\tflags |= MODULE_INIT_IGNORE_VERMAGIC;\n', '')
        open(p, 'w', encoding='utf-8').write(src)
        print('  module.c: 已清掉强制忽略 modversions/vermagic 的旧补丁')
        return 0
    if 'MODULE_INIT_IGNORE_VERMAGIC' not in src:
        print('  module.c: 没有 MODULE_INIT_IGNORE_VERMAGIC 常量，跳过（5.4 早期版本）')
        return 0

    m = re.search(r'(static int load_module\(struct load_info \*info, const char __user \*uargs,\s*\n\s*int flags\)\n\{\n\tstruct module \*mod;\n\tlong err = 0;\n)\n?(\tchar \*after_dashes;\n)?', src)
    if not m:
        # 退化匹配：只在 long err = 0; 后插
        m = re.search(r'(static int load_module\([^)]*int flags\)\n\{\n\tstruct module \*mod;\n\tlong err = 0;\n)', src)
        if not m:
            print('  ERROR: module.c 里找不到 load_module() 开头')
            return 1
    src = src[:m.end()] + MODULE_FORCE + src[m.end():]
    open(p, 'w', encoding='utf-8').write(src)
    print('  module.c: 已确认不强制忽略 modversions/vermagic（两道校验保持生效）')
    return 0

def check_existing(root):
    checks = [
        ('fs/namespace.c', 'path_umount', 'path_umount() 实现'),
        ('fs/internal.h', 'path_umount', 'path_umount 声明'),
        ('kernel/module.c', 'MODULE_INIT_IGNORE_MODVERSIONS', '模块校验 flags'),
        ('kernel/module.c', 'flags |= MODULE_INIT_IGNORE_VERMAGIC', '强制忽略版本校验（应为 0 处）'),
    ]
    for f, key, desc in checks:
        p = os.path.join(root, f)
        if os.path.exists(p):
            n = open(p, encoding='utf-8', errors='replace').read().count(key)
            print('  [%s] %s: %d 处' % ('已有' if n else '缺失', desc, n))


def main():
    if len(sys.argv) < 2:
        print('用法: python3 apply_510_backports.py <kernel_root>')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: %s 不是目录' % root)
        return 1
    print('--- 现有 5.10 特性 ---')
    check_existing(root)
    print('--- 补齐 ---')
    rc = patch_seccomp(root)
    if rc:
        return rc
    rc = patch_selinux(root)
    if rc:
        return rc
    rc = patch_module_check(root)
    if rc:
        return rc
    print('  5.10 特性补齐完成')
    return 0


if __name__ == '__main__':
    sys.exit(main())