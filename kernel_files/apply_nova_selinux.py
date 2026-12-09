#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""apply_nova_selinux.py —— 把 selinux/ 三个文件换成带 5.4 分支的上游版本。

背景：
  shirkneko/SukiSU 的 main 分支里 selinux/rules.c、sepolicy.c、sepolicy.h 是旧版，
  只认 5.8/5.10 的 RCU 策略模型：
      selinux_state.policy        （struct selinux_policy *）
      selinux_state.policy_mutex
  5.4 里这两样都不存在，真实布局是：
      selinux_state.ss->policydb
      selinux_state.ss->policy_rwlock      （rwlock，不是 mutex）
  所以不是补个宏能过，是整套「复制整份 policy → RCU 替换」的做法在 5.4 上没有对应物。

  上游同一份代码（GitHub builtin-new 分支）已经做了 5.4 分支：
      handle_sepolicy() 分成 #if >=5.10（RCU 替换）和 #else（stop_machine + write_lock）
      sepolicy.h 的 ksu_dup_sepolicy 声明也用 #if >=5.10 包住

本脚本只在目标文件「缺 5.4 分支」时才覆盖，避免动到本来正确的文件。

用法: apply_nova_selinux.py <kernel_root> <assets_dir>
"""

import io
import os
import shutil
import sys

# 目标相对路径 -> (资产文件名, 判定「已含 5.4 分支」的标记列表)
TARGETS = [
    ('drivers/kernelsu/selinux/rules.c', 'rules.c',
     ['handle_sepolicy_fn', 'get_policydb']),
    ('drivers/kernelsu/selinux/sepolicy.h', 'sepolicy.h',
     ['LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)']),
    ('drivers/kernelsu/selinux/sepolicy.c', 'sepolicy.c',
     ['LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)']),
]


def main():
    if len(sys.argv) < 3:
        print('用法: apply_nova_selinux.py <kernel_root> <assets_dir>')
        return 2
    root, assets = sys.argv[1], sys.argv[2]
    if not os.path.isdir(assets):
        print('  WARN: 资产目录 %s 不存在，跳过 selinux 覆盖' % assets)
        return 0

    for rel, asset, marks in TARGETS:
        dst = os.path.join(root, rel)
        src = os.path.join(assets, asset)
        if not os.path.exists(src):
            print('  WARN: 资产 %s 缺失，跳过 %s' % (asset, rel))
            continue
        if not os.path.exists(dst):
            print('  WARN: 目标 %s 不存在（Nova 结构变了？）' % rel)
            continue
        try:
            cur = io.open(dst, encoding='utf-8', errors='surrogateescape').read()
        except OSError as e:
            print('  WARN: 读不到 %s: %s' % (rel, e))
            continue

        missing = [m for m in marks if m not in cur]
        if not missing:
            print('  %s: 已含 5.4 分支，保持原样' % os.path.basename(rel))
            continue

        shutil.copyfile(src, dst)
        new = io.open(dst, encoding='utf-8', errors='surrogateescape').read()
        lack = [m for m in marks if m not in new]
        if lack:
            print('  WARN: 覆盖后 %s 仍缺 %s' % (rel, ', '.join(lack)))
        else:
            print('  %s: 已换成带 5.4 分支的上游版（缺 %s）'
                  % (os.path.basename(rel), ', '.join(missing)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
