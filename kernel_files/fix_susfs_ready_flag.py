#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_susfs_ready_flag.py —— 让 susfs 扩展的 get 反映真实状态。

问题
----
kernel/extension/susfs_extension.c 是个纯 stub：

    int ksu_extension_susfs_get(u32 extension_id, u64 *value)
    {
        if (value)
            *value = 0;      /* 恒 0 */
        return 0;
    }

扩展框架把 supported 置真只看 handler 有没有注册，而这个 get 填的是
可选值字段。恒返回 0 意味着管理器从这个字段读到的永远是「没有」。

而 SUSFS 2.4.0 的 susfs_init() 只做 INIT_WORK 和打日志，
没有任何内核侧状态可供外部查询：

    void susfs_init(void) {
        SUSFS_LOGI("Initializing susfs_extra_works\\n");
        INIT_WORK(&susfs_extra_works, susfs_run_extra_works);
        SUSFS_LOGI("susfs is initialized! version: " SUSFS_VERSION " \\n");
    }

处置
----
1) fs/susfs.c 增加全局标志 susfs_is_ready，在 susfs_init() 里置 true
2) include/linux/susfs.h 声明它
3) susfs_extension.c 的 get 在 CONFIG_KSU_SUSFS 下返回该标志

这样扩展的取值和 dmesg 里 "susfs is initialized! version: v2.4.0"
是同一个事实，不会出现一个说已启动、另一个说没有。

注意：这条通道不承载 SUSFS 的配置命令。真正的配置仍走
prctl(SUSFS_MAGIC, CMD_SUSFS_*, arg)，由分发器负责。
本补丁只修状态查询这一个点。

幂等：命中 KSU_SUSFS_READY 标记则跳过。

用法: python3 fix_susfs_ready_flag.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SUSFS_READY'
SUSFS_C = 'fs/susfs.c'
SUSFS_H = 'include/linux/susfs.h'
EXT_C = 'drivers/kernelsu/extension/susfs_extension.c'

C_DEF = '''
/* %s: susfs_init() 是否已经跑过，供扩展层查询 */
bool susfs_is_ready;
''' % MARK

C_INIT_ANCHOR = '\tSUSFS_LOGI("susfs is initialized! version: " SUSFS_VERSION " \\n");\n'
C_INIT_ADD = '''	/* %s */
	susfs_is_ready = true;
''' % MARK

H_ANCHOR = '#define SUSFS_VERSION "v2.4.0"\n'
H_ADD = '''
/* %s */
extern bool susfs_is_ready;
''' % MARK

EXT_ANCHOR = '''int ksu_extension_susfs_get(u32 extension_id, u64 *value)
{
    if (value)
        *value = 0;
    return 0;
}
'''
EXT_NEW = '''int ksu_extension_susfs_get(u32 extension_id, u64 *value)
{
    if (!value)
        return 0;
#ifdef CONFIG_KSU_SUSFS
    /* %s: 与 dmesg 的 "susfs is initialized" 同源，
     * 不再无脑返回 0。 */
    *value = susfs_is_ready ? 1 : 0;
#else
    *value = 0;
#endif
    return 0;
}
''' % MARK

EXT_INC_ANCHOR = '#include <linux/errno.h>\n'
EXT_INC_ADD = '''#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs.h>
#endif
'''


def read(p):
    with io.open(p, encoding='utf-8') as f:
        return f.read()


def write(p, s):
    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2

    root = sys.argv[1]
    for rel in (SUSFS_C, SUSFS_H, EXT_C):
        if not os.path.isfile(os.path.join(root, rel)):
            print('ERROR: 缺文件 %s' % rel)
            return 1

    ok = True

    # ---- fs/susfs.c ----
    p = os.path.join(root, SUSFS_C)
    s = read(p)
    if MARK in s and 'susfs_is_ready = true;' in s:
        print('%s: 已打过，跳过' % SUSFS_C)
    else:
        if '\nbool susfs_is_ready;' not in s:
            n = s.count('/* susfs_init */\n')
            if n != 1:
                print('ERROR: %s 里 susfs_init 注释锚点出现 %d 次（期望 1）' % (SUSFS_C, n))
                return 1
            s = s.replace('/* susfs_init */\n', C_DEF + '\n/* susfs_init */\n', 1)
        n = s.count(C_INIT_ANCHOR)
        if n != 1:
            print('ERROR: %s 里 init 日志锚点出现 %d 次（期望 1）' % (SUSFS_C, n))
            return 1
        s = s.replace(C_INIT_ANCHOR, C_INIT_ANCHOR + C_INIT_ADD, 1)
        write(p, s)
        print('%s: 已加 susfs_is_ready' % SUSFS_C)

    # ---- include/linux/susfs.h ----
    p = os.path.join(root, SUSFS_H)
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % SUSFS_H)
    else:
        n = s.count(H_ANCHOR)
        if n != 1:
            print('ERROR: %s 里版本宏锚点出现 %d 次（期望 1）' % (SUSFS_H, n))
            return 1
        s = s.replace(H_ANCHOR, H_ANCHOR + H_ADD, 1)
        write(p, s)
        print('%s: 已加 extern 声明' % SUSFS_H)

    # ---- susfs_extension.c ----
    p = os.path.join(root, EXT_C)
    s = read(p)
    if MARK in s:
        print('%s: 已打过，跳过' % EXT_C)
    else:
        if 'linux/susfs.h' not in s:
            n = s.count(EXT_INC_ANCHOR)
            if n != 1:
                print('ERROR: %s 里 errno include 锚点出现 %d 次（期望 1）' % (EXT_C, n))
                return 1
            s = s.replace(EXT_INC_ANCHOR, EXT_INC_ANCHOR + EXT_INC_ADD, 1)
        n = s.count(EXT_ANCHOR)
        if n != 1:
            print('ERROR: %s 里 get 函数锚点出现 %d 次（期望 1）' % (EXT_C, n))
            return 1
        s = s.replace(EXT_ANCHOR, EXT_NEW, 1)
        write(p, s)
        print('%s: 已改为返回真实状态' % EXT_C)

    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())