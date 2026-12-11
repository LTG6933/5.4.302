#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_ksu_sid_cache.py —— 在内置加载模式下补上 SID 缓存与 ksu_cred 的域。

问题
----
Nova 的 cache_sid() 有两个调用点：

    kernel/runtime/ksud_integration.c:169   load_module_rc_once 里，靠 ksud 触发
    kernel/core/init.c:183                 只在 ksu_late_loaded 分支

而这棵树是 CONFIG_KSU=y 内置加载，ksu_late_loaded 恒为 false，
init.c 那个调用点永远走不到；ksud_integration 那条又要等 /init 读 init.rc
才触发，而且被 ksu_handle_vfs_fstat 开头的 ksu_cred 守卫挡住
（/init 在 1.81s，ksu_cred 在 2.298s 才建）。

结果：cached_su_sid 一直是 0。

而 is_sid_match() 是这样的：

    if (likely(cached_sid != 0))
        return tsec->sid == cached_sid;            // 快路径
    // 慢路径：把 sid 转成字符串再 strncmp
    if (__security_secid_to_secctx(tsec->sid, &ctx))
        return false;
    result = strncmp(fallback_context, ctx.context, ctx.len) == 0;

慢路径要经过 SELinux 的 secid->context 转换。开「隐藏 SELinux 修改」之后
这条转换链路被 hook 覆盖，判定就不可靠了，is_ksu_domain() 返回 false，
su 走 exec 时被拒，表现就是管理器报 Unable to create a shell!。

setup_ksu_cred() 同样只在 late 分支调用，内置加载下 ksu_cred 的 SELinux
域从未被设成 u:r:ksu:s0，这也是 domain 判定不稳的另一半原因。

处置
----
在 kernel/runtime/boot_event.c 的 on_post_fs_data() 里，紧接
"on_post_fs_data!" 那行之后补：

    cache_sid();
    setup_ksu_cred();

时机正确：post-fs-data 阶段 SELinux policy 已经加载，
security_secctx_to_secid 能解析出 u:r:ksu:s0，缓存才建得起来。
放在 ksu_load_allow_list() 之前，是因为 allowlist 的判定依赖这一层。

幂等：命中 KSU_SID_CACHE_FIX 标记则跳过。

用法: python3 fix_ksu_sid_cache.py <kernel_root>
退出码: 0 成功（含跳过）, 1 失败, 2 参数错误
"""

import io
import os
import sys

MARK = 'KSU_SID_CACHE_FIX'
BOOT_EVENT = 'drivers/kernelsu/runtime/boot_event.c'

INC = '#include "selinux/selinux.h" /* %s */\n' % MARK

CALL = '''
    /* %s: 内置加载下 cache_sid() 没有调用点，SID 判定退化成字符串比较；
     * 打开「隐藏 SELinux 修改」后那条转换链路被覆盖，is_ksu_domain 判错，
     * su 会在 exec 阶段被拒。这里补齐缓存，让判定走快路径。 */
    cache_sid();
    setup_ksu_cred();
''' % MARK

ANCHOR = '    pr_info("on_post_fs_data!\\n");\n'


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2

    root = sys.argv[1]
    p = os.path.join(root, BOOT_EVENT)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1

    with io.open(p, encoding='utf-8') as f:
        s = f.read()

    if MARK in s and 'cache_sid();' in s:
        print('%s: 已打过，跳过' % BOOT_EVENT)
        return 0

    # 1) 头文件
    if 'selinux/selinux.h' not in s:
        anchor_inc = '#include "feature/selinux_hide.h"\n'
        if s.count(anchor_inc) != 1:
            print('ERROR: include 锚点出现 %d 次（期望 1）' % s.count(anchor_inc))
            return 1
        s = s.replace(anchor_inc, anchor_inc + INC, 1)
        print('%s: 已补 selinux/selinux.h' % BOOT_EVENT)

    # 2) 调用
    n = s.count(ANCHOR)
    if n != 1:
        print('ERROR: on_post_fs_data 锚点出现 %d 次（期望 1）' % n)
        return 1
    s = s.replace(ANCHOR, ANCHOR + CALL, 1)

    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)

    print('%s: 已在 on_post_fs_data 里补 cache_sid() 与 setup_ksu_cred()' % BOOT_EVENT)
    return 0


if __name__ == '__main__':
    sys.exit(main())