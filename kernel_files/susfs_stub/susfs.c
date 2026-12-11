// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_stub - create a /proc/modules entry named "susfs".
 *
 * Why this exists
 * ---------------
 * SukiSU Nova 3.0's manager decides whether SuSFS is available by running
 * "ksud susfs status", and ksud reads /proc/modules looking for a kernel
 * module named "susfs". Our SUSFS 2.4.0 is built into vmlinux, so it never
 * shows up there; the manager keeps saying "unsupported" even though
 * susfs_init() has run and the prctl channel works (susfsctl can read back
 * v2.4.0 from the kernel).
 *
 * SUSFS 2.4.0 itself cannot become a .ko: fs/susfs.c has no module_init and
 * no EXPORT_SYMBOL, and its own comment says it should never be a loadable
 * kernel module. So this bare stub exists only to satisfy that one lookup.
 *
 * Scope
 * -----
 * This module carries no SUSFS logic. Real configuration (add-sus-path,
 * set-uname, open-redirect, enable-log) is delivered by susfsctl through
 * prctl(SUSFS_MAGIC, CMD, arg), which is already proven working. Unloading
 * this stub does not affect any configuration already applied.
 *
 * After loading:
 *   /proc/modules gains "susfs NNNN 0 - Live 0x..."
 *   /sys/module/susfs/ appears
 *   "ksud susfs status" passes and the manager shows the feature as supported
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

static int __init susfs_stub_init(void)
{
	pr_info("susfs: presence stub loaded, /proc/modules entry created\n");
	pr_info("susfs: no SUSFS logic here, use susfsctl to configure\n");
	return 0;
}

static void __exit susfs_stub_exit(void)
{
	pr_info("susfs: presence stub unloaded\n");
}

module_init(susfs_stub_init);
module_exit(susfs_stub_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("SuSFS presence stub, for Nova manager detection only");
MODULE_AUTHOR("built for odin 5.4.302");
