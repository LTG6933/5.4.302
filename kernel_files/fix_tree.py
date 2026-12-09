#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_tree.py —— 修正 InkyPen 树（ksu-next 分支）里 5.10 回移植遗留的编译错误。

1) net/core/skmsg.c —— sk_psock_init() 用了 prot->destroy，但漏了
   `struct proto *prot;` 声明和 `prot = READ_ONCE(sk->sk_prot);` 赋值。
   5.10 原版有这两行，回移植时丢了。

2) drivers/staging/qcacld-3.0 —— wlan_hdd_state_ctrl_param_create() 未被引用，
   在 -Werror,-Wunused-function 下变成错误。加 __maybe_unused 标记。

幂等：已修正则跳过。

用法: python3 fix_tree.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import os
import re
import sys


def fix_skmsg(root):
    p = os.path.join(root, 'net', 'core', 'skmsg.c')
    if not os.path.exists(p):
        print('  WARN: 找不到 %s，跳过 skmsg' % p)
        return 0
    src = open(p, encoding='utf-8', errors='replace').read()
    if 'prot = READ_ONCE(sk->sk_prot)' in src:
        print('  skmsg.c 已修正，跳过')
        return 0

    target = 'psock->saved_destroy = prot->destroy;'
    if target not in src:
        # 纯 5.4 树没有 saved_destroy（那是 5.10 的字段），无需修补
        print('  skmsg.c: 没有 saved_destroy（纯 5.4 树），跳过')
        return 0

    m = re.search(r'(struct sk_psock \*sk_psock_init\(struct sock \*sk, int node\)\n\{\n)', src)
    if not m:
        print('  ERROR: skmsg.c 里有 saved_destroy 但找不到 sk_psock_init() 函数头')
        return 1
    src = src[:m.end()] + '\tstruct proto *prot;\n' + src[m.end():]

    i = src.find(target)
    line_start = src.rfind('\n', 0, i) + 1
    indent = src[line_start:i]
    src = src[:line_start] + indent + 'prot = READ_ONCE(sk->sk_prot);\n' + src[line_start:]

    open(p, 'w', encoding='utf-8').write(src)
    print('  skmsg.c: 已补 struct proto *prot; 和 prot = READ_ONCE(sk->sk_prot);')
    return 0


def fix_qcacld(root):
    p = os.path.join(root, 'drivers', 'staging', 'qcacld-3.0', 'core', 'hdd',
                     'src', 'wlan_hdd_main.c')
    if not os.path.exists(p):
        print('  WARN: 找不到 %s，跳过 qcacld' % p)
        return 0
    src = open(p, encoding='utf-8', errors='replace').read()
    pat = re.compile(r'^static int\s+wlan_hdd_state_ctrl_param_create\s*\([^)]*\)\s*$', re.M)
    m = pat.search(src)
    if not m:
        print('  wlan_hdd_main.c: 没找到匹配的 static int 定义，跳过')
        return 0
    src = src[:m.start()] + 'static int __maybe_unused wlan_hdd_state_ctrl_param_create(void)' + src[m.end():]
    open(p, 'w', encoding='utf-8').write(src)
    print('  wlan_hdd_main.c: wlan_hdd_state_ctrl_param_create 已加 __maybe_unused')
    return 0


def main():
    if len(sys.argv) < 2:
        print('用法: python3 fix_tree.py <kernel_root>')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        print('ERROR: %s 不是目录' % root)
        return 1
    rc = fix_skmsg(root)
    if rc:
        return rc
    rc = fix_qcacld(root)
    if rc:
        return rc
    print('  树内修正完成')
    return 0


if __name__ == '__main__':
    sys.exit(main())