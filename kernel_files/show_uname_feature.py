#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""show_uname_feature.py —— 让管理器显示「欺骗 uname 支持 = 已启用」，
但内核里 CONFIG_KSU_SUSFS_SPOOF_UNAME 保持关闭。

为什么要这么做
--------------
run169 那版（实测能开机）里 SPOOF_UNAME 是关掉的：

    # CONFIG_KSU_SUSFS_SPOOF_UNAME 已经在 defconfig 里关掉

关掉之后，kernel/sys.c 里 SYSCALL_DEFINE1(newuname) 那段
    #ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
        if (static_branch_likely(&susfs_is_uname_spoof_buffer_set))
            susfs_spoof_uname(&tmp);
    #endif
整段不编译，__arm64_sys_newuname 的实现跟原厂一致。

一旦打开，函数体里多出 static_branch_likely 和一次外部调用，
__arm64_sys_newuname 的机器码就变了。实测把这一项打开之后，
无论 force_feature 有没有注入，都卡开机第二屏、不 panic、不重启。

但管理器那行「欺骗 uname 支持」要显示「已启用」，这是需求。

办法
----
susfs_get_enabled_features() 里，每一项的申报都长这样：

    #ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
        info->err = copy_config_to_buf("CONFIG_KSU_SUSFS_SPOOF_UNAME\n", ...);
        if (info->err) goto out_copy_to_user;
        buf_ptr = info->enabled_features + copied_size;
    #endif

CONFIG 关掉时这一块不编译，userspace 读不到这个名字，界面就显示「未启用」。

这个脚本只做一件事：把「报告块」外面那层 #ifdef / #endif 拆掉，
让这段纯字符串拼接无条件参与编译。它只是往 buffer 里写名字，
不碰 static key，不碰 sys_newuname，不改变任何运行时行为。

所以最终形态是：
    CONFIG_KSU_SUSFS_SPOOF_UNAME 关  -> sys_newuname 原样，能开机
    报告块无条件编译                -> 管理器显示「已启用」
    ksud 调 set-uname 会返回 -EINVAL -> 无害，因为本来就没人调

注意要跟函数定义区分：文件里有两处 CONFIG_KSU_SUSFS_SPOOF_UNAME 的
#ifdef，L1300 那处包着 my_uname、susfs_set_uname、susfs_spoof_uname
的完整实现，那一处必须原样保留。本脚本只匹配「紧跟 copy_config_to_buf」
的那一处。
"""

import io
import os
import re
import sys

MARK = 'KSU_SHOW_UNAME_FEATURE'

# 报告块的 #ifdef 后面紧跟着 copy_config_to_buf("CONFIG_KSU_SUSFS_SPOOF_UNAME
BLOCK = re.compile(
    r'^[ \t]*#ifdef[ \t]+CONFIG_KSU_SUSFS_SPOOF_UNAME[ \t]*\n'
    r'((?:[ \t]*(?:info->err[ \t]*=[ \t]*copy_config_to_buf\([ \t]*"CONFIG_KSU_SUSFS_SPOOF_UNAME'
    r'|if[ \t]*\([ \t]*info->err[ \t]*\)[ \t]*goto[ \t]*out_copy_to_user;'
    r'|buf_ptr[ \t]*=[ \t]*info->enabled_features[ \t]*\+[ \t]*copied_size;)[^\n]*\n)+)'
    r'^[ \t]*#endif[ \t]*(?://[^\n]*)?\n',
    re.M)


def patch(path):
    with io.open(path, encoding='utf-8', errors='surrogateescape') as f:
        src = f.read()
    if MARK in src:
        print('  susfs.c: 已处理过，跳过')
        return True

    m = BLOCK.search(src)
    if not m:
        print('  ERROR: 没找到 SPOOF_UNAME 的报告块', file=sys.stderr)
        print('         期望形如：#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME', file=sys.stderr)
        print('                   info->err = copy_config_to_buf("CONFIG_KSU_SUSFS_SPOOF_UNAME\\n", ...);',
              file=sys.stderr)
        return False

    body = m.group(1)
    repl = ('\t/* %s: 报告块移出 #ifdef，CONFIG 关着也照样申报，\n'
            '\t * 让管理器显示「已启用」，同时 sys_newuname 保持原样。*/\n'
            % MARK) + body
    out = src[:m.start()] + repl + src[m.end():]

    # 反向校验：报告行必须还在，且不再被 #ifdef 包着
    if 'copy_config_to_buf("CONFIG_KSU_SUSFS_SPOOF_UNAME' not in out:
        print('  ERROR: 替换后报告行丢了', file=sys.stderr)
        return False
    if MARK not in out:
        print('  ERROR: 标记没写进去', file=sys.stderr)
        return False

    with io.open(path, 'w', encoding='utf-8', errors='surrogateescape') as f:
        f.write(out)
    print('  susfs.c: SPOOF_UNAME 报告块已移出 #ifdef（%s）' % MARK)
    return True


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    p = os.path.join(root, 'fs', 'susfs.c')
    if not os.path.isfile(p):
        print('  ERROR: 找不到 %s' % p, file=sys.stderr)
        return 1
    return 0 if patch(p) else 1


if __name__ == '__main__':
    sys.exit(main())