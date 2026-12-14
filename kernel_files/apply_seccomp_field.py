#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
apply_seccomp_field.py —— 只给 struct seccomp 补 filter_count，不动 SELinux。

为什么要把 apply_510_backports.py 拆开
---------------------------------------
那一份脚本同时做三件事：
  security/selinux/hooks.c   在 check_nnp_nosuid() 里插 ksu_sid 放行
  include/linux/seccomp.h    给 struct seccomp 加 atomic_t filter_count
  kernel/module.c            撤掉 MODULE_INIT_IGNORE_* 两条 flag

第 159 版把三件一起停掉，编译直接失败：

    ../drivers/kernelsu/policy/app_profile.c:113:34:
    error: no member named 'filter_count' in 'struct seccomp'

KSU 的 app_profile.c 会读 seccomp.filter_count，所以第二件是硬依赖，
拿不掉。第三件早就没有意义（那两条 flag 在 #150 就清掉了，树里本来没有）。

剩下的嫌疑就是第一件：check_nnp_nosuid() 里那段无条件插入的
security_secid_to_secctx() 调用，它落在每一次 execve 上，而 execve 是 init
拉起全部服务的主干路径。

所以本脚本只做第二件，把第一件留给下一轮单独验证：
  - 有 filter_count 就不动，幂等
  - 没有就按 5.10 的样子补进来，字段位置与上游一致

幂等：已存在则跳过。
用法: python3 apply_seccomp_field.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import re
import sys

MARK = 'KSU_SECCOMP_FILTER_COUNT'

TARGET_CANDIDATES = [
    'include/linux/seccomp.h',
    'kernel/include/linux/seccomp.h',
]

INCLUDE_LINE = '#include <linux/atomic.h>'

FIELD = '''	/* %s
	 * KSU 的 drivers/kernelsu/policy/app_profile.c 会读这个字段，
	 * 5.4 上游没有它，5.10 才加进来，所以必须补上，否则编译报
	 * no member named 'filter_count' in 'struct seccomp'。
	 */
	atomic_t filter_count;
''' % MARK


def main():
    if len(sys.argv) < 2:
        print('用法: python3 apply_seccomp_field.py <kernel_root>')
        return 2
    root = sys.argv[1]

    p = None
    for cand in TARGET_CANDIDATES:
        q = os.path.join(root, cand)
        if os.path.isfile(q):
            p = q
            break
    if p is None:
        print('ERROR: 找不到 seccomp.h（试过 %s）' % ', '.join(TARGET_CANDIDATES))
        return 2
    print('  定位: %s' % p)

    src = io.open(p, encoding='utf-8', errors='replace').read()

    if 'filter_count' in src:
        print('%s: filter_count 已存在，跳过' % p)
        return 0

    # 1) atomic_t 需要 atomic.h
    if INCLUDE_LINE not in src:
        m = re.search(r'^#include <asm/seccomp\.h>[ \t]*$', src, re.M)
        if not m:
            print('ERROR: %s 里找不到 #include <asm/seccomp.h>' % p)
            return 1
        src = src[:m.end()] + '\n' + INCLUDE_LINE + src[m.end():]

    # 2) 字段插在 struct seccomp 的 mode/filter 之后，与 5.10 一致
    m = re.search(r'(struct seccomp \{\n\tint mode;\n\tstruct seccomp_filter \*filter;\n)',
                  src)
    if not m:
        print('ERROR: %s 里找不到 struct seccomp 的 mode/filter 定义' % p)
        return 1
    src = src[:m.end()] + FIELD + src[m.end():]

    io.open(p, 'w', encoding='utf-8').write(src)
    print('%s: 已补 atomic_t filter_count 与 %s' % (p, INCLUDE_LINE))
    print('  SELinux 的 hooks.c 本脚本不碰，留给下一轮单独验证')
    return 0


if __name__ == '__main__':
    sys.exit(main())