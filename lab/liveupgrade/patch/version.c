// SPDX-License-Identifier: GPL-2.0
// The example of a live patch: /proc/version answers something else. A fix looks the
// same: copy the function, correct it, and name the original in funcs. A function or
// variable that the kernel does not export cannot be used here; for such a patch, let
// the kernel's klp-build make the module (docs/live-upgrade.md).
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/seq_file.h>
#include <linux/utsname.h>

static int livepatch_version_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%s (live patched)\n", init_utsname()->release);
	return 0;
}

static struct klp_func funcs[] = {
	{ .old_name = "version_proc_show", .new_func = livepatch_version_proc_show },
	{ }
};

static struct klp_object objs[] = {
	{ .funcs = funcs }, // no name: the kernel itself, not a module
	{ }
};

static struct klp_patch patch = { .mod = THIS_MODULE, .objs = objs };

static int __init livepatch_init(void) { return klp_enable_patch(&patch); }
static void __exit livepatch_exit(void) { }

module_init(livepatch_init);
module_exit(livepatch_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(livepatch, "Y");
