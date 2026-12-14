// SPDX-License-Identifier: GPL-2.0
/* Control operations and module lifetime for the shadow mm backend. */
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <asm/processor.h>
#include <asm/special_insns.h>
#include <gflux/linux/abi.h>

#include "aspace.h"
#include "switcher.h"
#include "symbols.h"

static long gflux_mm_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct gflux_mm_ctx *ctx = file->private_data;

	if (current->mm != ctx->mm)
		return -EINVAL;

	switch (cmd) {
	case GFLUX_DEV_IO_REGISTER_RAM:
		return gflux_register_ram(ctx, arg);
	case GFLUX_DEV_IO_PTE_BATCH:
		return gflux_pte_batch(ctx, arg);
	case GFLUX_DEV_IO_MM_FEATURES: {
		unsigned long features = IS_ENABLED(CONFIG_GFLUX_PKS) ?
					 GFLUX_MM_FEATURE_LOCAL_REVOKE : 0;

		/* CPUID alone does not tell the guest whether SMAP is active.
		 * Use the software walk on CPUs with expensive CPL2 POPFQ.
		 */
		if (IS_ENABLED(CONFIG_RING2) && boot_cpu_data.x86_vendor == X86_VENDOR_INTEL &&
		    (__read_cr4() & X86_CR4_SMAP))
			features |= GFLUX_MM_FEATURE_DIRECT_UACCESS;
		return features;
	}
	case GFLUX_DEV_IO_ASPACE_CREATE:
		return gflux_aspace_create(ctx, arg);
	case GFLUX_DEV_IO_ASPACE_DESTROY:
		return gflux_aspace_destroy(ctx, arg);
	case GFLUX_DEV_IO_ASPACE_BIND:
		return gflux_aspace_bind(ctx, arg);
	case GFLUX_DEV_IO_MAP_VMALLOC:
		return gflux_map_vmalloc(ctx, arg);
	default:
		return gflux_vcpu_ioctl(ctx, cmd, arg);
	}
}

static const struct file_operations gflux_mm_fops = {
	.owner = THIS_MODULE,
	.open = gflux_mm_open,
	.release = gflux_mm_release,
	.unlocked_ioctl = gflux_mm_ioctl,
};

/* Each open file is one guest instance in the opening host mm. */
static struct miscdevice gflux_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = GFLUX_DEV_NAME,
	.fops = &gflux_mm_fops,
	.mode = 0600,
};

static int __init gflux_init(void)
{
	int err = gflux_symbols_init();

	if (err)
		return err;
	err = gflux_switcher_init();
	if (err)
		return err;
	err = misc_register(&gflux_device);
	if (err)
		gflux_switcher_exit();
	return err;
}

static void __exit gflux_exit(void)
{
	misc_deregister(&gflux_device);
	gflux_switcher_exit();
}

module_init(gflux_init);
module_exit(gflux_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Kaifu Tian");
MODULE_DESCRIPTION("gflux host module");
