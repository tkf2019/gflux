// SPDX-License-Identifier: GPL-2.0
#include <linux/fault-inject-usercopy.h>
#include <linux/futex.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <asm/futex.h>
#include <asm/switcher.h>
#include <gflux/linux/layout.h>

struct gflux_user_page {
	spinlock_t *ptl;
	pte_t *ptep;
	unsigned long irqflags;
	void *addr;
};

static void user_page_unlock(struct gflux_user_page *page)
{
	if (page->ptep)
		pte_unmap_unlock(page->ptep, page->ptl);
	else
		spin_unlock(page->ptl);
	rcu_read_unlock();
	local_irq_restore(page->irqflags);
}

/* RCU retains detached tables. The leaf lock excludes COW, unmap and
 * write-protect until the direct-map operation and dirty update are done.
 */
static int user_page_lookup(struct mm_struct *mm, unsigned long addr,
			    bool write, bool nofault, struct gflux_user_page *page)
{
	pgd_t pgd, *pgdp;
	p4d_t p4d, *p4dp;
	pud_t pud, *pudp;
	pmd_t pmd, *pmdp;
	pte_t pte, entry;
	unsigned long phys, offset;

	local_irq_save(page->irqflags);
	rcu_read_lock();
	pgdp = pgd_offset(mm, addr);
	pgd = READ_ONCE(*pgdp);
	if (pgd_none(pgd))
		goto missing;
	p4dp = p4d_offset_lockless(pgdp, pgd, addr);
	p4d = READ_ONCE(*p4dp);
	if (p4d_none(p4d))
		goto missing;
	pudp = pud_offset_lockless(p4dp, p4d, addr);
	pud = READ_ONCE(*pudp);
	if (pud_none(pud))
		goto missing;
	pmdp = pmd_offset_lockless(pudp, pud, addr);
	pmd = pmdp_get_lockless(pmdp);
	if (pmd_leaf(pmd)) {
		page->ptl = pmd_lockptr(mm, pmdp);
		if (nofault) {
			if (!spin_trylock(page->ptl))
				goto missing;
		} else {
			spin_lock(page->ptl);
		}
		pmd = pmdp_get(pmdp);
		if (!pmd_leaf(pmd)) {
			spin_unlock(page->ptl);
			goto missing;
		}
		page->ptep = NULL;
		pte = __pte(pmd_val(pmd));
		offset = addr & ~PMD_MASK;
	} else {
		if (nofault) {
			page->ptep = pte_offset_map_rw_nolock(mm, pmdp, addr, &pmd, &page->ptl);
			if (!page->ptep)
				goto missing;
			if (!spin_trylock(page->ptl)) {
				pte_unmap(page->ptep);
				goto missing;
			}
			if (!pmd_same(pmd, pmdp_get_lockless(pmdp))) {
				pte_unmap_unlock(page->ptep, page->ptl);
				goto missing;
			}
		} else {
			page->ptep = pte_offset_map_lock(mm, pmdp, addr, &page->ptl);
		}
		if (!page->ptep)
			goto missing;
		pte = ptep_get(page->ptep);
		offset = offset_in_page(addr);
	}

	if (!pte_present(pte) || !pte_read(pte) ||
	    (write && (!pte_write(pte) || pte_exec(pte))))
		goto unlock;

	phys = (pte_pfn(pte) << PAGE_SHIFT) + offset;
	if (!virt_addr_valid(__va(phys))) {
		user_page_unlock(page);
		return -EFAULT;
	}
	entry = pte_mkyoung(pte);
	if (write)
		entry = pte_mkdirty(entry);
	if (!pte_same(pte, entry)) {
		if (page->ptep)
			__set_pte(page->ptep, entry);
		else
			set_pmd(pmdp, __pmd(pte_val(entry)));
	}
	page->addr = __va(phys);
	return 1;

unlock:
	user_page_unlock(page);
	return 0;
missing:
	rcu_read_unlock();
	local_irq_restore(page->irqflags);
	return 0;
}

static bool user_page_lock(unsigned long addr, bool write, bool nofault,
			   struct gflux_user_page *page)
{
	struct mm_struct *mm = current->mm;
	unsigned int flags = FAULT_FLAG_DEFAULT | (write ? FAULT_FLAG_WRITE : 0);

	if (!mm || addr < PAGE_SIZE || addr >= GFLUX_PHYS_BASE)
		return false;
	nofault |= faulthandler_disabled();
	for (;;) {
		struct vm_area_struct *vma;
		vm_fault_t fault;
		int ret = user_page_lookup(mm, addr, write, nofault, page);

		if (ret)
			return ret > 0;
		if (nofault || fatal_signal_pending(current))
			return false;
		vma = lock_mm_and_find_vma(mm, addr, NULL);
		if (!vma)
			return false;
		if (write ? (!(vma->vm_flags & VM_WRITE) || (vma->vm_flags & VM_EXEC)) :
		    !(vma->vm_flags & VM_ACCESS_FLAGS)) {
			mmap_read_unlock(mm);
			return false;
		}
		fault = handle_mm_fault(vma, addr, flags, NULL);
		if (!(fault & (VM_FAULT_RETRY | VM_FAULT_COMPLETED)))
			mmap_read_unlock(mm);
		if (fault & VM_FAULT_ERROR)
			return false;
		if (fault & VM_FAULT_RETRY)
			flags |= FAULT_FLAG_TRIED;
	}
}

static void copy_page_bytes(void *dst, const void *src, unsigned long n)
{
	switch (n) {
	case 1:
		*(u8 *)dst = *(const u8 *)src;
		break;
	case 2:
		put_unaligned(get_unaligned((const u16 *)src), (u16 *)dst);
		break;
	case 4:
		put_unaligned(get_unaligned((const u32 *)src), (u32 *)dst);
		break;
	case 8:
		put_unaligned(get_unaligned((const u64 *)src), (u64 *)dst);
		break;
	default:
		memcpy(dst, src, n);
	}
}

/* CPL3 bootstrap and the PKS supervisor root have no current application
 * mapping. Even on an app root the vmalloc hole is supervisor memory.
 * Never pass a user-supplied range spanning that hole to a raw load.
 */
static __always_inline bool can_access_app(unsigned long addr, unsigned long size)
{
	struct mm_struct *mm;
	unsigned short cs;

	if (!IS_ENABLED(CONFIG_RING2) || IS_ENABLED(CONFIG_GFLUX_DETACH) || !gflux_direct_uaccess)
		return false;
	if (addr < PAGE_SIZE || addr >= TASK_SIZE || size > TASK_SIZE - addr ||
	    (addr < VMALLOC_END && addr + size > VMALLOC_START))
		return false;
	mm = current->mm;
	asm volatile("mov %%cs,%0" : "=r" (cs));
	/* A single copy can span multiple calls from an iterator. Once
	 * guest MM has queued translations for RUN, continue on the
	 * software mapping until they have been published.
	 */
	return cs == GFLUX_RING2_CS && mm && mm->context.aspace_id &&
	       mm->context.aspace_id == raw_cpu_read(tls_pcpu.aspace_id) &&
	       !current->thread.nr_pte_ops && !current->thread.publish.count &&
	       !READ_ONCE(raw_cpu_read(tls_pcpu.thread_state)->publish.switch_root);
}

/* CPL2 cannot execute STAC or CLAC. Save the flags across the faultable
 * instruction so the exception-table fixup takes the same restore path.
 * Keep the whole AC interval inline, with no calls or guest scheduling.
 */
static __always_inline unsigned long app_access_begin(void)
{
	unsigned long flags, enabled;

	asm volatile("lfence\n\t"
		     "pushfq; popq %0\n\t"
		     "movq %0,%1; orq %2,%1\n\t"
		     "pushq %1; popfq"
		     : "=&r" (flags), "=&r" (enabled)
		     : "i" (X86_EFLAGS_AC) : "memory", "cc");
	return flags;
}

static __always_inline void app_access_end(unsigned long flags)
{
	asm volatile("pushq %0; popfq" : : "r" (flags) : "memory", "cc");
}

static unsigned long transfer_app(void *kernel, unsigned long user,
				  unsigned long size, bool write)
{
	void *dst = write ? (void *)user : kernel;
	const void *src = write ? kernel : (const void *)user;
	unsigned long flags = app_access_begin();

	if (!src) {
		asm volatile("1: rep stosb\n\t"
			     "2:\n\t" _ASM_EXTABLE_UA(1b, 2b)
			     : "+c" (size), "+D" (dst), ASM_CALL_CONSTRAINT
			     : "a" (0) : "memory");
	} else {
		size = gflux_copy_nofault(dst, src, size);
	}
	app_access_end(flags);
	return size;
}

static unsigned long transfer_user(void *kernel, unsigned long user,
				   unsigned long size, bool write)
{
	/* A single page needs just one lookup and no AC transition.
	 * Across a boundary REP can consume multiple published pages.
	 * A writable shadow leaf already has a dirty guest PTE.
	 */
	if (size > PAGE_SIZE - offset_in_page(user) && can_access_app(user, size)) {
		unsigned long left = transfer_app(kernel, user, size, write);

		if (!left)
			return 0;
		/* A missing shadow PTE or a write to a clean/COW leaf
		 * needs guest MM. REP already transferred the prefix.
		 */
		user += size - left;
		if (kernel)
			kernel += size - left;
		size = left;
	}
	while (size) {
		struct gflux_user_page page;
		unsigned long n = min(size, PAGE_SIZE - offset_in_page(user));

		if (!user_page_lock(user, write, false, &page))
			break;
		if (!kernel)
			memset(page.addr, 0, n);
		else if (write)
			copy_page_bytes(page.addr, kernel, n);
		else
			copy_page_bytes(kernel, page.addr, n);
		user_page_unlock(&page);
		if (kernel)
			kernel += n;
		user += n;
		size -= n;
	}
	return size;
}

unsigned long raw_copy_from_user(void *dst, const void __user *src, unsigned long size)
{
	if (unlikely(current->thread.host_uaccess))
		return gflux_copy_nofault(dst, (__force const void *)src, size);
	return transfer_user(dst, (unsigned long)src, size, false);
}
EXPORT_SYMBOL(raw_copy_from_user);

unsigned long raw_copy_to_user(void __user *dst, const void *src, unsigned long size)
{
	return transfer_user((void *)src, (unsigned long)dst, size, true);
}
EXPORT_SYMBOL(raw_copy_to_user);

unsigned long __clear_user(void __user *addr, unsigned long size)
{
	return transfer_user(NULL, (unsigned long)addr, size, true);
}
EXPORT_SYMBOL(__clear_user);

/* Stop at the first NUL. On a fault, resume the software walk at the
 * first unread byte, without fetching a previously copied prefix again.
 */
static __always_inline unsigned long read_app_string(char *dst, const char *src,
						    unsigned long size, bool *nul)
{
	unsigned long left = size, flags;
	unsigned char ended;

	flags = app_access_begin();
	asm volatile("1: movb (%%rsi), %%al\n\t"
		     "test %%rdi, %%rdi; jz 2f\n\t"
		     "movb %%al, (%%rdi); inc %%rdi\n\t"
		     "2: inc %%rsi; dec %%rcx\n\t"
		     "test %%al, %%al; jz 3f\n\t"
		     "test %%rcx, %%rcx; jnz 1b\n\t"
		     "4: mov $1, %%al\n\t"
		     "3:\n\t" _ASM_EXTABLE_UA(1b, 4b)
		     : "+S" (src), "+D" (dst), "+c" (left), "=a" (ended), ASM_CALL_CONSTRAINT
		     : : "memory", "cc");
	app_access_end(flags);
	*nul = !ended;
	return size - left;
}

/* The host bootstrap passes input strings, never an application pointer. */
static unsigned long user_string(char *dst, unsigned long addr, unsigned long size)
{
	unsigned long done = 0;
	bool host = current->thread.host_uaccess;

	if (!host && can_access_app(addr, size)) {
		bool nul;

		done = read_app_string(dst, (const char *)addr, size, &nul);
		if (nul)
			return done;
		addr += done;
	}
	while (done < size) {
		struct gflux_user_page page;
		unsigned long n = min(size - done, PAGE_SIZE - offset_in_page(addr));
		const char *src;
		unsigned long i;

		if (host) {
			if (!access_ok((void __user *)addr, n))
				return 0;
			src = (const char *)addr;
		} else {
			if (!user_page_lock(addr, false, false, &page))
				return 0;
			src = page.addr;
		}
		for (i = 0; i < n; i++) {
			char c;

			if (host) {
				if (gflux_copy_nofault(&c, src + i, 1))
					return 0;
			} else {
				c = READ_ONCE(src[i]);
			}
			if (dst)
				dst[done + i] = c;
			if (!c)
				break;
		}
		if (!host)
			user_page_unlock(&page);
		if (i < n)
			return done + i + 1;
		done += n;
		addr += n;
	}
	return size + 1;
}

long strncpy_from_user(char *dst, const char __user *src, long count)
{
	unsigned long len;

	might_fault();
	if (should_fail_usercopy())
		return -EFAULT;
	if (count <= 0)
		return 0;
	kasan_check_write(dst, count);
	check_object_size(dst, count, false);
	len = user_string(dst, (unsigned long)src, count);
	return len ? len - 1 : -EFAULT;
}
EXPORT_SYMBOL(strncpy_from_user);

long strnlen_user(const char __user *src, long count)
{
	return count > 0 ? user_string(NULL, (unsigned long)src, count) : 0;
}
EXPORT_SYMBOL(strnlen_user);

int arch_futex_atomic_op_inuser(int op, int arg, int *old, u32 __user *addr)
{
	struct gflux_user_page page;
	u32 *word;
	int ret = 0;

	if (!IS_ALIGNED((unsigned long)addr, sizeof(*addr)) ||
	    !user_page_lock((unsigned long)addr, true, true, &page))
		return -EFAULT;
	word = page.addr;
	switch (op) {
	case FUTEX_OP_SET:
		*old = xchg(word, arg);
		break;
	case FUTEX_OP_ADD:
		*old = xadd(word, arg);
		break;
	case FUTEX_OP_OR:
		*old = atomic_fetch_or(arg, (atomic_t *)word);
		break;
	case FUTEX_OP_ANDN:
		*old = atomic_fetch_andnot(arg, (atomic_t *)word);
		break;
	case FUTEX_OP_XOR:
		*old = atomic_fetch_xor(arg, (atomic_t *)word);
		break;
	default:
		ret = -ENOSYS;
	}
	user_page_unlock(&page);
	return ret;
}

int futex_atomic_cmpxchg_inatomic(u32 *prev, u32 __user *addr, u32 old, u32 new)
{
	struct gflux_user_page page;

	if (!IS_ALIGNED((unsigned long)addr, sizeof(*addr)) ||
	    !user_page_lock((unsigned long)addr, true, true, &page))
		return -EFAULT;
	*prev = cmpxchg((u32 *)page.addr, old, new);
	user_page_unlock(&page);
	return 0;
}
