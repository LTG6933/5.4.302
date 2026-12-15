#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""susfs_builtin_defaults.py —— 把 SUSFS 的运行时伪装默认值编进内核。

背景
----
SUSFS 的伪装参数原本靠两个本地文件在开机时下发：
    /data/adb/susfsctl
    /data/adb/post-fs-data.d/susfs.sh
或者由管理器写 /data/adb/susfs_config。这两处都不存在时，内核里的
susfs_set_uname / susfs_add_sus_path_loop / susfs_add_sus_map
一次都不会被调用，现象就是「管理器显示支持，但什么都没伪装」。

这里把三批默认值直接写进内核初始化路径，开机即生效，不需要任何本地文件。

三批内容
--------
1) uname 默认不预置假值（功能开着，由管理器按需设置）
   CONFIG_KSU_SUSFS_SPOOF_UNAME 是开的，管理器里那一项显示已启用。
   但这里不写 my_uname 默认值，DEFINE_STATIC_KEY_FALSE 保持 false，
   sys_newuname 里那个 static_branch_likely 会跳过替换，
   uname(2) 返回内核真实的 5.4.302-11509ce9-g62792d2b61f7 与真实编译时间。
   在管理器里手动设置才会生效，传 "default" 可以恢复真实值。
   不预置的理由：预置等于让开机每个进程都读到假版本，userspace 拿它做
   版本比较会走错分支，#167 卡第二屏就是这么来的。

2) 六条 sus_path_loop
   只把路径字符串挂到 LH_SUS_PATH_LOOP 链表上，不做任何路径解析，
   所以 device_initcall 阶段执行是安全的。真正的生效点由现有的
   susfs_run_extra_works() 承担，它在 ksu_handle_setresuid() 时机跑，
   那时 /data 已经挂载。

3) 四条 sus_map
   需要对目标路径做 kern_path() 拿到真实 inode，再给 i_mapping 打
   AS_FLAGS_SUS_MAP 标记。device_initcall 时 /data 还没挂载，kern_path
   必然失败，所以这批放进同一个 work 里执行，并且只做一次。

插入点
------
A. susfs_init() 里 INIT_WORK(...) 之后：设 uname + 挂六条 sus_path_loop
B. susfs_run_extra_works() 里 SUS_PATH 块之后：四条 sus_map，带 done 标志

幂等：文件里已有 MARK 就直接跳过。
"""

import io
import os
import sys

MARK = 'KSU_SUSFS_BUILTIN_DEFAULTS'
TARGET = 'fs/susfs.c'

# ---- A: susfs_init 里的插入 ----
ANCHOR_INIT = '''	INIT_WORK(&susfs_extra_works, susfs_run_extra_works);
'''

BUILTIN_INIT = '''	INIT_WORK(&susfs_extra_works, susfs_run_extra_works);
	/* ==== KSU_SUSFS_BUILTIN_DEFAULTS ====
	 * 下面三批默认值写死在内核里，开机即生效，不依赖
	 * /data/adb/susfsctl 与 /data/adb/post-fs-data.d/susfs.sh。
	 * 详细说明见 kernel_files/susfs_builtin_defaults.py 文件头。
	 */
	/* uname 这里不写任何 my_uname 默认值，是有意的。
	 * CONFIG_KSU_SUSFS_SPOOF_UNAME 是开着的（管理器里那一项显示已启用），
	 * 但功能是否生效由 fs/susfs.c 里这两个决定：
	 *     static struct st_susfs_uname my_uname = {0};              全零
	 *     DEFINE_STATIC_KEY_FALSE(susfs_is_uname_spoof_buffer_set); 默认 false
	 * 只要这里不预置假值，static key 就是 false，sys_newuname 里那个
	 * static_branch_likely 直接跳过，uname(2) 返回内核真实的
	 * 5.4.302-11509ce9-g62792d2b61f7 与真实编译时间。
	 * 之后在管理器里设置才会生效，传 "default" 可以恢复真实值。
	 *
	 * 之所以不预置：一旦这里写死假串，开机的每一个进程（包括 init 和
	 * vendor 服务）读到的 uname 都是假的，userspace 拿它做版本比较会走错
	 * 分支 —— #167 卡第二屏就是这么来的。留给管理器按需设置才安全。
	 */
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	{
		/* /proc/mounts 不能放进来。它是 procfs 伪文件，SUSFS 另有
		 * sus_mount / mount_hide 专门处理它。挂在 sus_path_loop 上会让
		 * 内核在它上面做循环挂载，任何读 /proc/mounts 的程序拿到的内容
		 * 都会变形，bash 启动时正是靠它建路径判断，链条会断在这里。
		 */
		/* 空清单：sus_path_loop 不预置任何路径，全部交给管理器运行时下发。
		 * 保持数组形态（不删结构），ARRAY_SIZE 为 0，下面那次 for 不执行。 */
		static const char * const builtin_loop_paths[] = { };
		int bi;
		for (bi = 0; bi < (int)ARRAY_SIZE(builtin_loop_paths); bi++) {
			struct st_susfs_sus_path_list *bl;
			bl = kzalloc(sizeof(*bl), GFP_KERNEL);
			if (!bl)
				continue;
			strscpy(bl->info.target_pathname, builtin_loop_paths[bi],
					SUSFS_MAX_LEN_PATHNAME - 1);
			strscpy(bl->target_pathname, builtin_loop_paths[bi],
					SUSFS_MAX_LEN_PATHNAME - 1);
			INIT_LIST_HEAD(&bl->list);
			mutex_lock(&susfs_mutex_lock_sus_path);
			list_add_tail_rcu(&bl->list, &LH_SUS_PATH_LOOP);
			mutex_unlock(&susfs_mutex_lock_sus_path);
		}
		SUSFS_LOGI("builtin sus_path_loop: %d entries queued\\n",
				(int)ARRAY_SIZE(builtin_loop_paths));
	}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH
'''

# ---- B: susfs_run_extra_works 里的插入 ----
ANCHOR_WORK = '''#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	susfs_run_sus_path_loop();
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH
'''

BUILTIN_WORK = ANCHOR_WORK + '''#ifdef CONFIG_KSU_SUSFS_SUS_MAP
	{
		static bool builtin_map_done;
		if (!builtin_map_done) {
			/* 空清单：sus_map 不预置任何路径，全部交给管理器运行时下发。 */
			static const char * const builtin_map_paths[] = { };
			int mi;
			builtin_map_done = true;
			for (mi = 0; mi < (int)ARRAY_SIZE(builtin_map_paths); mi++) {
				struct path mpath;
				struct inode *minode;
				if (kern_path(builtin_map_paths[mi], LOOKUP_FOLLOW, &mpath))
					continue;
				minode = d_backing_inode(mpath.dentry);
				if (minode && minode->i_mapping)
					set_bit(AS_FLAGS_SUS_MAP, &minode->i_mapping->flags);
				path_put(&mpath);
			}
			SUSFS_LOGI("builtin sus_map: applied %d entries\\n",
					(int)ARRAY_SIZE(builtin_map_paths));
		}
	}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP
'''


def main():
    if len(sys.argv) != 2:
        print('用法: %s <kernel_root>' % sys.argv[0])
        return 2
    p = os.path.join(sys.argv[1], TARGET)
    if not os.path.isfile(p):
        print('ERROR: 缺文件 %s' % p)
        return 1
    with io.open(p, encoding='utf-8') as f:
        s = f.read()
    if MARK in s:
        print('%s: 已打过，跳过' % TARGET)
        return 0

    n_init = s.count(ANCHOR_INIT)
    if n_init != 1:
        print('ERROR: susfs_init 锚点出现 %d 次（期望 1）' % n_init)
        return 1
    n_work = s.count(ANCHOR_WORK)
    if n_work != 1:
        print('ERROR: susfs_run_extra_works 锚点出现 %d 次（期望 1）' % n_work)
        return 1

    s = s.replace(ANCHOR_INIT, BUILTIN_INIT, 1)
    s = s.replace(ANCHOR_WORK, BUILTIN_WORK, 1)

    if s.count(MARK) != 1:
        print('ERROR: 插入后 MARK 出现 %d 次（期望 1）' % s.count(MARK))
        return 1
    for need in ('"builtin sus_path_loop',
                 '"builtin sus_map',
                 'LH_SUS_PATH_LOOP'):
        if need not in s:
            print('ERROR: 插入后找不到 %s' % need)
            return 1
    # 不许出现硬编码的假版本串。
    # 注意：my_uname / susfs_is_uname_spoof_buffer_set 是 SUSFS 原生标识符，
    # CONFIG_KSU_SUSFS_SPOOF_UNAME 开着时本来就要编译，源码里存在是正常的，
    # 不能拿它们当判据。这里只判两个具体的假串。
    for badv in ('5.4.233-qgki-gef02e3e868c2', 'Apr 25 09:57:23 UTC 2024'):
        if badv in s:
            print('ERROR: fs/susfs.c 里还有硬编码假值 [%s]，这一版不伪装' % badv)
            return 1
    # 清单已按需求清空，反过来断言：八条旧路径一条都不许再出现。
    for path in ('"/data/adb"', '"/data/local"', '"/debug_ramdisk"',
                 '"/sys/kernel/tracing"', '"/dev/mnt/"', '"/vendor/bin/"'):
        if path in s:
            print('ERROR: 清单应为空，但 %s 仍在 fs/susfs.c 里' % path)
            return 1
    for shape in ('builtin_loop_paths[] = { }', 'builtin_map_paths[] = { }'):
        if shape not in s:
            print('ERROR: 空清单形态不对，找不到 %s' % shape)
            return 1
    for bad in ('"/proc/mounts"',):
        if bad in s:
            print('ERROR: 该移除的路径仍在 s 里: %s' % bad)
            return 1

    with io.open(p, 'w', encoding='utf-8') as f:
        f.write(s)
    print('%s: 已写入内置默认值（不预置 uname 假值；sus_path_loop / sus_map 清单为空）' % TARGET)
    return 0


if __name__ == '__main__':
    sys.exit(main())