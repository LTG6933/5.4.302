#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pin_module_layout_crc.py —— 把 module_layout 的 CRC 钉死成原内核那个值，
不再靠改动 struct module 的布局去迁就它。

为什么要换这条路
----------------
之前 fix_module_layout_cfi.py 的做法是：在 struct module 的 #else 分支补一个
cfi_check 字段，让 sizeof 从 888 变成 896，好让 genksyms 算出的 module_layout
CRC 跟原内核一致。

这条路的代价已经实测出来：

    #150 51870208 有 cfi_check 卡第一屏
    #151 51870208 有 cfi_check 卡第一屏
    #155 51870208 有 cfi_check 卡第一屏
    #156 51870208 有 cfi_check 卡第一屏（且全拒，黑屏）
    #157 51870208 有 cfi_check 卡第一屏（只拒 camera，其余模块全在）

#157 把相机彻底摘出启动路径，系统驱动全部保留，还是黑屏加振动。那就跟模块
无关了，是 struct module 被人为撑大之后，某处依赖旧偏移的代码在启动时踩空。

CRC 到底从哪来
--------------
kernel/module.c 末尾：

    #ifdef CONFIG_MODVERSIONS
    void module_layout(struct module *mod,
                       struct modversion_info *ver,
                       struct kernel_param *kp,
                       struct kernel_symbol *ks,
                       struct tracepoint * const *tp)
    {
    }
    EXPORT_SYMBOL(module_layout);
    #endif

一个空函数。genksyms 不看它的函数体，只看参数类型列表，把每个类型展开成
token 序列算哈希，结果挂到 __crc_module_layout 上。所以 struct module 的任何
字段变化都会让这个 CRC 跟着变。

而 include/linux/export.h 里 __CRC_SYMBOL 的写法是：

    .weak  __crc_module_layout
    .long  __crc_module_layout

.weak 意味着这个符号是弱定义。只要在同一个文件里给一个强定义，链接器就用
强定义，genksyms 算出来的那份被丢掉。

本脚本做的就是这个：给 __crc_module_layout 一个强定义，值等于原内核编出来的
module_layout CRC。

    0x1b5583b8

这个值来自 vendor camera.ko 的 __versions 表里 module_layout 那一项，也是原内核
自己能接受的唯一值。

于是：
  - struct module 保持 888 字节，一个字段都不动 → 启动路径跟原内核一致
  - module_layout 的 CRC 被钉成 0x1b5583b8 → check_modstruct_version() 放行
  - camera.ko 的 290 条 __versions 里，module_layout 这一条对上了
  - 其余 289 个符号的 CRC 由 genksyms 正常计算，与 struct module 无关，不受影响

check_version() 里 crc 参数是 const s32 *，而 struct modversion_info.crc 是
unsigned long。0x1b5583b8 小于 2^31，按 s32 读取是正数，比较时零扩展，
与 unsigned long 的那一侧相等，所以 4 字节绝对地址的写法是正确的。
CONFIG_MODULE_REL_CRCS 在原内核是关闭的，__CRC_SYMBOL 走 .long 绝对地址那条分支，
不是 .long sym - . 的相对偏移分支，这一点也已确认。

幂等：已打过则跳过。
用法: python3 pin_module_layout_crc.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_PINNED_MODULE_LAYOUT_CRC'

CRC_VALUE = '0x1b5583b8UL'

TARGET_CANDIDATES = ['kernel/module.c', 'module.c']

ANCHOR = 'EXPORT_SYMBOL(module_layout);'

INJECT = '''/* %s
 * 把 module_layout 的 CRC 钉死成原内核那个值，不再靠改动 struct module 布局
 * 去迁就它。
 *
 * module_layout() 是个空函数，genksyms 只看它的参数类型列表算哈希，所以
 * struct module 的任何字段变化都会让这个 CRC 跟着变。而 export.h 里的
 * __CRC_SYMBOL 用的是
 *     .weak  __crc_module_layout
 *     .long  __crc_module_layout
 * 弱定义。这里给一个强定义，链接器就用这份，genksyms 算出来的被丢掉。
 *
 * 0x1b5583b8 来自 vendor camera.ko 的 __versions 表里 module_layout 那一项，
 * 也是原内核能接受的唯一值。钉住之后 struct module 保持 888 字节不用动，
 * 启动路径跟原内核一致 —— 之前那五版把 sizeof 从 888 撑到 896，全部卡在
 * 开机第一屏并黑屏，#157 已经证明那跟模块无关。
 */
__visible unsigned long __crc_module_layout = %s;
''' % (MARK, CRC_VALUE)


def main():
    if len(sys.argv) < 2:
        print('用法: python3 pin_module_layout_crc.py <kernel_root>')
        return 2
    root = sys.argv[1]
    p = None
    for cand in TARGET_CANDIDATES:
        q = os.path.join(root, cand)
        if os.path.isfile(q):
            p = q
            break
    if p is None:
        print('ERROR: 找不到 module.c（试过 %s）' % ', '.join(TARGET_CANDIDATES))
        return 2
    print('  定位: %s' % p)

    s = io.open(p, encoding='utf-8', errors='replace').read()
    if MARK in s:
        print('%s: 已钉过，跳过' % p)
        return 0

    if ANCHOR not in s:
        print('%s: 找不到 EXPORT_SYMBOL(module_layout);' % p)
        print('  原树可能没有开 CONFIG_MODVERSIONS，或这处写法不同')
        return 1

    s = s.replace(ANCHOR, INJECT + ANCHOR, 1)
    io.open(p, 'w', encoding='utf-8').write(s)
    print('%s: 已钉死 module_layout CRC = %s（%s）' % (p, CRC_VALUE, MARK))
    print('  struct module 保持原样，启动路径不再被布局改动影响')
    return 0


if __name__ == '__main__':
    sys.exit(main())