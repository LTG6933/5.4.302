#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""让 susfs_get_enabled_features() 不再报告 CONFIG_KSU_SUSFS_ENABLE_LOG。

为什么要这样做
--------------
管理器 SUSFS 那一页的「日志记录支持」是这么显示的：内核在
susfs_get_enabled_features() 里把每个 CONFIG_KSU_SUSFS_* 用
copy_config_to_buf() 追加成一个字符串列表，userspace 拿到列表后按名字
做交集，交集里有的显示「已启用」，没有的显示「已禁用」。

所以控制那一行显示什么，有两种办法：
    A. defconfig 里把 CONFIG 关掉      -> 该块不编译，不报告，显示已禁用
    B. CONFIG 保持 y，但删掉报告块     -> 该块不执行，不报告，显示已禁用

本项目必须用 B，不能用 A。原因不是功能，是开机时序 —— #175 实测：

    A 方案（CONFIG 关掉）               B 方案（CONFIG 开着，只删报告）
    fs/susfs.c 少 131 处 pr_info        pr_info 照旧编译
    内核启动快了几百毫秒                 启动时序与原版一致
    system_server 的 AppProfiler
    水位快照提前撞在开机最忙的时刻
    Debug.isVmapStack() 用
    libunwindstack 回溯 269 个线程
    超过 3 秒 -> LOG(FATAL)
    -> Runtime::Abort -> SIGABRT
    -> 卡第二屏 -> 重启进 recovery

实测数据（同一台 odin，同一 ROM）：

    libunwindstack: system timeout 3
        关掉 ENABLE_LOG 的版本      2589 次
        开着 ENABLE_LOG 的版本      0 次

关掉之后还有连带问题：分发器里 case CMD_SUSFS_ENABLE_LOG 也被压掉，
ksud 每次开机无条件调 `ksud susfs enable-log false` 会返回
ERR_CMD_NOT_SUPPORTED，日志里留下
    Error: enable_log: SUSFS operation not supported, enable it in the running kernel
虽然脚本走 else 分支继续执行，不影响开机，但那是多余的错误。

所以 CONFIG_KSU_SUSFS_ENABLE_LOG 必须保持 =y。日志要不要输出，交给运行时：

    config 里 enable_log = false
    -> ksud 开机执行 `ksud susfs enable-log false`
    -> susfs_enable_log() 里 static_branch_disable(&susfs_is_log_enabled)
    -> SUSFS_LOGI / SUSFS_LOGE 的 static_branch_likely 全部跳过
    -> 一条日志都不输出

效果与关掉 CONFIG 相同，但启动时序不变，不会崩。

本脚本做的是 B 方案里「删掉报告块」这一步。删掉之后管理器读不到
CONFIG_KSU_SUSFS_ENABLE_LOG，就显示「已禁用」，正是要的结果。
"""
import io
import os
import sys

TARGET = 'fs/susfs.c'
MARK = 'KSU_SUSFS_HIDE_LOG_FEATURE'

# 要删除的完整块（从 #ifdef 到 #endif，含中间 3 行）
BLOCK = (
    '#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG\n'
    '\tinfo->err = copy_config_to_buf("CONFIG_KSU_SUSFS_ENABLE_LOG\\n", '
    'buf_ptr, &copied_size, SUSFS_ENABLED_FEATURES_SIZE);\n'
    '\tif (info->err) goto out_copy_to_user;\n'
    '\tbuf_ptr = info->enabled_features + copied_size;\n'
    '#endif\n'
)


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(root, TARGET)
    if not os.path.isfile(path):
        print('ERROR: 缺文件 %s' % path)
        return 1

    with io.open(path, encoding='utf-8', errors='replace') as f:
        text = f.read()

    if MARK in text:
        print('  已处理过（%s 存在），跳过' % MARK)
        return 0

    if BLOCK not in text:
        # 精确块没匹配到，退一步：只删那一行 copy_config_to_buf 并加标记
        line = ('\tinfo->err = copy_config_to_buf("CONFIG_KSU_SUSFS_ENABLE_LOG\\n", '
                'buf_ptr, &copied_size, SUSFS_ENABLED_FEATURES_SIZE);\n')
        if line not in text:
            print('ERROR: fs/susfs.c 里找不到 ENABLE_LOG 的报告行，')
            print('       说明上游改了 susfs_get_enabled_features() 的结构，')
            print('       本脚本需要按新结构更新。')
            return 1
        # 把该行整行删掉（保留 #ifdef，但里面就没有 copy 了）
        text = text.replace(line, '')
        print('  警告：整块没匹配到，改为只删报告行')
    else:
        text = text.replace(BLOCK, '', 1)

    # 在报告函数上方留个标记，方便排查这版到底走的是哪条路
    text = text.replace(
        '/* spoof_uname */',
        '/* %s: ENABLE_LOG 的报告块已被本脚本删除。\n'
        ' * CONFIG_KSU_SUSFS_ENABLE_LOG 仍是 y（保持启动时序，#175），\n'
        ' * 但管理器读不到这一项，会显示「已禁用」。运行时由\n'
        ' * `ksud susfs enable-log false` 关闭 static branch，无日志输出。\n'
        ' */\n'
        '/* spoof_uname */' % MARK,
        1) if MARK not in text else text

    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(text)

    n = text.count('CONFIG_KSU_SUSFS_ENABLE_LOG')
    print('  ENABLE_LOG 报告块已删除（剩余 ENABLE_LOG 引用 %d 处）' % n)
    print('    这些剩余引用都不在 susfs_get_enabled_features() 里：')
    print('      宏定义段 / susfs_enable_log() 函数 / 各处的?? 若还有请检查')
    return 0


if __name__ == '__main__':
    sys.exit(main())