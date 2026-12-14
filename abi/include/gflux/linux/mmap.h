/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _GFLUX_MM_H
#define _GFLUX_MM_H

#include <linux/types.h>

#define GFLUX_MM_FEATURE_LOCAL_REVOKE 2UL
#define GFLUX_MM_FEATURE_DIRECT_UACCESS 4UL
#define GFLUX_LOCAL_REVOKE_PAGES 16

/* Map guest RAM into the host execution mm's kernel vmalloc window. */
struct gflux_vmalloc_map {
	__u64 va;
	__u64 hva;
	__u32 nr;
	__u32 prot;
};

#define GFLUX_PTE_MAX_ENTRIES 16

/* One operation of a PTE batch with its own epoch. MODIFY publishes or
 * upgrades a range from the guest direct map (hva/prot); REVOKE clears a
 * range (hva/prot unused, epoch is the watermark floor). The host writes
 * status for each op: 0 on success, negative errno when a modify entry
 * could not be committed (retry by resampling the guest PTE).
 */
enum {
	GFLUX_PTE_OP_MODIFY = 1,
	GFLUX_PTE_OP_REVOKE = 2,
};

struct gflux_pte_op {
	__u64 va;
	__u64 nr;
	__u64 hva;
	__u64 epoch;
	__u32 prot;
	__u32 kind;
	__s32 status;
	__u32 pad;
};

/* PTE requests process ops in order in one address space. batch.epoch is
 * used only by the zero-entry request, which revokes the whole address
 * space and seals it.
 */
struct gflux_pte_batch {
	__u64 ops;
	__u64 epoch;
	__u32 count;
	__u32 aspace_id;
};

_Static_assert(sizeof(struct gflux_pte_op) == 48, "gflux_pte_op size");
_Static_assert(sizeof(struct gflux_pte_batch) == 24, "gflux_pte_batch size");
_Static_assert(sizeof(struct gflux_vmalloc_map) == 24, "gflux_vmalloc_map size");

#endif
