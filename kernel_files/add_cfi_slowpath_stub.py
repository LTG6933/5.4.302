#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
add_cfi_slowpath_stub.py —— 在不启用 CFI 的前提下，为 vendor 模块提供一个
永远放行的 __cfi_slowpath。

为什么走到这一步
----------------
vendor 的 camera.ko 是按 CFI 编译的（clang 18），它的未定义符号里有一个

    UND __cfi_slowpath

这个名字只在 CONFIG_CFI_CLANG=y 且 CONFIG_CFI_PERMISSIVE 关闭时由
kernel/cfi.c 提供（见那边的 #define cfi_slowpath_handler __cfi_slowpath）。
CFI 全关时 cfi.o 不编译，符号不存在，模块在 simplify_symbols 阶段就以
Unknown symbol 被拒 —— #147 / #151 的 insmod 全是 Exec format error。

可把 CFI 真开起来同样不行：
  #149  CFI_CLANG=y + enforcing           → panic("CFI failure")，卡第一屏
  #154  同上但 handle_cfi_failure 改 WARN  → 仍然反复重启
第二次重启的原因不在 panic，而在后续真正的 oops：CFI 检查失败后代码继续
调用那个不匹配的目标，落进非法地址。

为什么检查必然失败
------------------
CFI 跨模块检查传的 id 是「类型哈希」，也就是模块里 __cfi_<type> 符号的地址。
camera.ko 的这批符号由 clang 18 生成，内核的 __cfi_check 用自己的跳转表去查，
那张表由 clang 22 生成。两代 clang 对同一个类型算出的哈希不同，所以每一次
跨模块检查都失败。这在「内核 clang 22 + 模块 clang 18」的组合下无解，
WARN 和 PERMISSIVE 都只是换了个失败后的表现，不是通路。

本脚本的做法
------------
不启用 CFI，但补一个空的 __cfi_slowpath：

    void __cfi_slowpath(uint64_t id, void *ptr) { }
    EXPORT_SYMBOL_GPL(__cfi_slowpath);

模块里的 __cfi_check 在查不到目标时会跳到这个符号，空实现直接返回，
__cfi_check 遂认为检查通过，调用点继续往下走。于是：

  - 符号存在      → camera.ko 能过 simplify_symbols
  - 检查放行      → 不再有 CFI failure，也不会因为失败后继续调错而崩
  - CFI 运行时不编 → 不会重演 #149 / #154 的重启
  - cfi_check 字段 → 由 fix_module_layout_cfi.py 保证存在，module_layout CRC 不变

插入位置：kernel/module.c 末尾。这个文件本来就参与编译，不必改 Makefile。

幂等：已打过则跳过。
用法: python3 add_cfi_slowpath_stub.py <kernel_root>
退出码: 0 成功或无需处理, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_CFI_SLOWPATH_STUB'

TARGET_CANDIDATES = ['kernel/module.c', 'module.c']

STUB = r'''

/* %s
 * 给 vendor 模块一个永远放行的 __cfi_slowpath。
 *
 * camera.ko 是按 CFI 编译的（clang 18），未定义符号里有 __cfi_slowpath；
 * 而本树不启用 CONFIG_CFI_CLANG（clang 22 那套 CFI 运行时会因类型哈希
 * 与 clang 18 生成的模块不一致而大面积失败，失败后继续调用非法目标，
 * 真机表现为卡第一屏并反复重启，#149 与 #154 都验证过）。
 *
 * 不启用 CFI 时 cfi.o 不编译，这个符号就没人提供，模块会被 Unknown symbol
 * 拒在 simplify_symbols 阶段。这里补一个空实现：模块的 __cfi_check 查不到
 * 目标时跳到它，它直接返回，检查遂被当作通过，调用点继续执行。
 *
 * 副作用只有一个：跨模块的 CFI 检查在本机上不生效。对 vendor 模块来说，
 * 这本来就是它唯一的通路 —— 内核与模块不是同一代 clang 编的。
 */
void __cfi_slowpath(uint64_t id, void *ptr)
{
}
EXPORT_SYMBOL_GPL(__cfi_slowpath);
''' % MARK


def main():
    if len(sys.argv) < 2:
        print('用法: python3 add_cfi_slowpath_stub.py <kernel_root>')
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
        print('%s: 已打过，跳过' % p)
        return 0

    # 放在文件末尾。module.c 结尾通常是 module_alloc/module_mem_* 之类，
    # 追加一个自包含的函数不会影响任何现有定义。
    if not s.endswith('\n'):
        s += '\n'
    s += STUB
    io.open(p, 'w', encoding='utf-8').write(s)
    print('%s: 已补上空的 __cfi_slowpath（%s）' % (p, MARK))
    print('  模块的跨模块 CFI 检查会被放行，符号名与 camera.ko 的未定义符号一致')
    return 0


if __name__ == '__main__':
    sys.exit(main())