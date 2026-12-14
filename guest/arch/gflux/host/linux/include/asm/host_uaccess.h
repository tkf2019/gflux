/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_GFLUX_HOST_UACCESS_H
#define _ASM_GFLUX_HOST_UACCESS_H

extern bool gflux_direct_uaccess;

#define GFLUX_USER_ACCESS_LIMIT 0x0000800000000000UL

__must_check unsigned long raw_copy_from_user(void *dst, const void __user *src,
					     unsigned long size);
#define raw_copy_from_user raw_copy_from_user
__must_check unsigned long raw_copy_to_user(void __user *dst, const void *src,
					   unsigned long size);
__must_check unsigned long __clear_user(void __user *addr, unsigned long size);
#define __clear_user __clear_user

/* The exception table preserves RCX as the uncopied byte count. */
static __always_inline unsigned long
gflux_copy_nofault(void *dst, const void *src, unsigned long size)
{
	asm volatile("1: rep movsb\n\t"
		     "2:\n\t" _ASM_EXTABLE_UA(1b, 2b)
		     : "+c"(size), "+D"(dst), "+S"(src), ASM_CALL_CONSTRAINT
		     : : "memory");
	return size;
}

#define __get_kernel_nofault(dst, src, type, label) \
	do { if (gflux_copy_nofault(dst, src, sizeof(type))) goto label; } while (0)
#define __put_kernel_nofault(dst, src, type, label) \
	do { if (gflux_copy_nofault(dst, src, sizeof(type))) goto label; } while (0)

#endif /* _ASM_GFLUX_HOST_UACCESS_H */
