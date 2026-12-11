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
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sysfs.h>

/*
 * Keep one real function in .text.
 *
 * An earlier build put every symbol into .init.text/.exit.text, which left
 * .text at size 0 with alignment 4096. Loading failed with -ENOEXEC and the
 * kernel produced no log line at all (this kernel has the module error
 * strings compiled out), so the shape of the section table is the remaining
 * suspect. This function is referenced from a module parameter below, so the
 * linker cannot drop it, and it lands in .text.
 */
static int susfs_stub_probe(void)
{
	return 0;
}

static int probe_param_set(const char *val, const struct kernel_param *kp)
{
	(void)kp;
	if (val && val[0] == '1')
		return susfs_stub_probe();
	return 0;
}

static int probe_param_get(char *buffer, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buffer, 32, "0\n");
}

static const struct kernel_param_ops probe_param_ops = {
	.set = probe_param_set,
	.get = probe_param_get,
};

module_param_cb(probe, &probe_param_ops, NULL, 0644);

/* Keep references to the ops table and the probe function. */
static const struct kernel_param_ops *const keep_ops = &probe_param_ops;

static int __init susfs_stub_init(void)
{
	pr_info("susfs: presence stub loaded, /proc/modules entry created\n");
	pr_info("susfs: no SUSFS logic here, use susfsctl to configure\n");
	if (keep_ops)
		(void)susfs_stub_probe();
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
