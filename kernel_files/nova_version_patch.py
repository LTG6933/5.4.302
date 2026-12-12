#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nova_version_patch.py —— 修正 SukiSU-Nova 内核版本戳。

上游：https://git.zako.shirkneko.top:20004/shirkneko/SukiSU（main 分支）
版本算法（上游原生，保留）：
    KSU_VERSION = 30000 + RELEASE_COMMITS + 996
    RELEASE_COMMITS = Gitea API 的 X-Total-Count（main 分支总 commit 数）
    → 30000 + 4142 + 996 = 35138

本脚本只修两处，不动 KSU_VERSION 算法：
  1) KSU_SRC := $(MDIR)，避免 git 向上找到内核树的 .git
  2) KSU_VERSION_FULL 写死为 Nova 自己的 sha 和分支

用法: nova_version_patch.py <Kbuild|Makefile> <sha> <branch>
"""

import io
import re
import sys
import os


def main():
    if len(sys.argv) < 4:
        print('用法: nova_version_patch.py <Kbuild|Makefile> <sha> <branch>')
        return 2
    p, sha, br = sys.argv[1], sys.argv[2], sys.argv[3]
    # 分支段固定成 Tingfeng：不管源码是从哪个仓库、哪个分支拉下来的，
    # @ 后面一律显示 Tingfeng。前面的 v<VERSION_TAG>-<sha> 保持原样，
    # 它反映真实的 Nova 提交，用于对齐上游。
    br = 'Tingfeng'
    if not os.path.exists(p):
        print('ERROR: 找不到 %s' % p)
        return 1
    s = io.open(p, encoding='utf-8', errors='replace').read()
    before = s
    s = re.sub(r'^KSU_SRC\s*:=\s*\$\(if .*$', 'KSU_SRC := $(MDIR)', s, flags=re.M)
    s = re.sub(r'^KSU_VERSION_FULL\s*:=.*$',
               'KSU_VERSION_FULL := v$(VERSION_TAG)-%s@%s' % (sha, br),
               s, flags=re.M)
    if s == before:
        # 上游一旦改动这两个变量的写法，静默跳过会让 FULL 版本串成内核树的，
        # 所以这里直接失败，让 workflow 的 || exit 1 接住
        print('  ERROR: 未匹配到 KSU_SRC / KSU_VERSION_FULL，上游可能改了变量写法')
        return 1
    io.open(p, 'w', encoding='utf-8').write(s)
    for ln in s.split('\n'):
        if re.match(r'^(VERSION_BASE|VERSION_OFFSET|KSU_SRC|KSU_VERSION_FULL)|^KSU_VERSION\s', ln):
            print('    ' + ln)
    print('  提示: KSU_VERSION = VERSION_BASE + RELEASE_COMMITS + VERSION_OFFSET，'
          'RELEASE_COMMITS 由 workflow 里打印的上游 commit 总数决定')
    return 0


if __name__ == '__main__':
    sys.exit(main())
