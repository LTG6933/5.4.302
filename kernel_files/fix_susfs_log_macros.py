#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_log_macros.py —— 补齐 SUSFS 关闭日志后缺失的 _RL 宏。

问题
----
fs/susfs.c 的宏定义是：

    #ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
    #define SUSFS_LOGI(fmt, ...)      ... pr_info(...)
    #define SUSFS_LOGE(fmt, ...)      ... pr_err(...)
    #define SUSFS_LOGI_RL(fmt, ...)   ... pr_info_ratelimited(...)
    #define SUSFS_LOGE_RL(fmt, ...)   ... pr_err_ratelimited(...)
    #else
    #define SUSFS_LOGI(fmt, ...)
    #define SUSFS_LOGE(fmt, ...)
    #endif

也就是 #else 分支只给了 LOGI / LOGE，**没有给 _RL 两个**。
而源码里确实有 4 处在用 _RL：

    SUSFS_LOGI_RL("secctx '%s', type '%u', ...")      x3
    SUSFS_LOGE_RL("...")                             x1

于是关掉 CONFIG_KSU_SUSFS_ENABLE_LOG 之后，这 4 处变成未定义标识符，
编译直接失败。

历史上 workflow 一直强制 CONFIG_KSU_SUSFS_ENABLE_LOG=y，
所以这个缺口从来没被触发过。现在为了静音而关掉它，就必须把缺的两个补上。

做法
----
在 #else 分支的 SUSFS_LOGE 定义后面补：

    #define SUSFS_LOGI_RL(fmt, ...)
    #define SUSFS_LOGE_RL(fmt, ...)

用空宏而不是 no_printk，与相邻的 LOGE 写法保持一致；这两处本来就没开
格式检查，保持一致比混用更不容易出错。

幂等：已经有这两行就跳过。

用法
----
  fix_susfs_log_macros.py <kernel_root>
"""

import io
import os
import sys

TARGET = 'fs/susfs.c'

MARK = 'KSU_SUSFS_LOG_MACROS_RL'

ELSE_LOGE = '#define SUSFS_LOGE(fmt, ...) '

ADD = '''
/* %s
 * #else 分支缺 SUSFS_LOGI_RL / SUSFS_LOGE_RL，而源码里有 4 处调用。
 * 不补这两个空宏，关掉 CONFIG_KSU_SUSFS_ENABLE_LOG 会直接编译失败。
 */
#define SUSFS_LOGI_RL(fmt, ...)
#define SUSFS_LOGE_RL(fmt, ...)
''' % MARK


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2
    path = os.path.join(sys.argv[1], TARGET)
    if not os.path.isfile(path):
        print('ERROR: 找不到 %s' % path)
        return 1

    s = io.open(path, encoding='utf-8').read()

    if MARK in s:
        print('  %s: %s 已存在，跳过' % (TARGET, MARK))
        return 0

    if 'CONFIG_KSU_SUSFS_ENABLE_LOG' not in s:
        print('WARN: %s 里没有 CONFIG_KSU_SUSFS_ENABLE_LOG，跳过' % TARGET)
        return 0

    # 定位 #else 分支里的 SUSFS_LOGE 定义（它是空宏，行尾无 pr_err）
    lines = s.split('\n')
    hit = None
    in_else = False
    for i, l in enumerate(lines):
        st = l.strip()
        if st.startswith('#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG'):
            in_else = False
            continue
        if in_else and st == ELSE_LOGE.strip():
            hit = i
        if st.startswith('#else'):
            in_else = True
            continue
        if st.startswith('#endif') and in_else:
            break

    if hit is None:
        print('ERROR: 没找到 #else 分支里的 SUSFS_LOGE 空宏定义')
        return 1

    lines.insert(hit + 1, ADD.rstrip('\n'))
    io.open(path, 'w', encoding='utf-8').write('\n'.join(lines))

    # 复查
    t = io.open(path, encoding='utf-8').read()
    for m in ('define SUSFS_LOGI_RL(fmt, ...)',
              'define SUSFS_LOGE_RL(fmt, ...)'):
        if m not in t:
            print('ERROR: 补丁后仍缺 %s' % m)
            return 1
    print('  %s: 已补 SUSFS_LOGI_RL / SUSFS_LOGE_RL 空宏' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())