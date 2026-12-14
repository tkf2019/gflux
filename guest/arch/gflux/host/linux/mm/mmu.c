// SPDX-License-Identifier: GPL-2.0
#include <linux/memory.h>
#include <linux/hugetlb.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/fcntl.h>
#include <linux/pgtable.h>
#include <linux/printk.h>
#include <asm/pgalloc.h>

#include <gflux/linux/abi.h>
#include <gflux/linux/layout.h>
#include <gflux/linux/detach.h>

#include <asm/host_dev.h>
#include <asm/sections.h>
#include <asm/host_ops.h>
#include <asm/host_switcher.h>
#include <asm/mmu.h>
#include <asm/page.h>
#include <asm/processor.h>
#include <asm/smp.h>
#include <asm/tlbflush.h>
#include <asm/trap_pf.h>

int gflux_host_dev_fd = -1;
bool gflux_direct_uaccess __ro_after_init;
#ifdef CONFIG_RING2
static bool local_revoke __ro_after_init;
#endif

void gflux_host_dev_init(void)
{
#ifdef CONFIG_GFLUX_DETACH
	gflux_host_dev_fd = host_openat(AT_FDCWD, GFLUX_DETACH_PATH, O_RDWR | O_CLOEXEC, 0);
	if (gflux_host_dev_fd < 0 || gflux_host_dev_call_mm(GFLUX_DETACH_GUEST, (unsigned long)_end))
		panic("cannot register Linux execution mm runtime");
#else
	gflux_host_dev_fd = host_openat(AT_FDCWD, GFLUX_DEV_PATH, O_RDWR | O_CLOEXEC, 0);
	if (gflux_host_dev_fd < 0)
		panic("cannot open " GFLUX_DEV_PATH);
#ifdef CONFIG_RING2
	long features = gflux_host_dev_call_mm(GFLUX_DEV_IO_MM_FEATURES, 0);

	if (features > 0) {
		local_revoke = features & GFLUX_MM_FEATURE_LOCAL_REVOKE;
		gflux_direct_uaccess = features & GFLUX_MM_FEATURE_DIRECT_UACCESS;
	}
#endif
#endif
}

void gflux_host_dev_exit(void)
{
	if (gflux_host_dev_fd >= 0) {
		host_close(gflux_host_dev_fd);
		gflux_host_dev_fd = -1;
	}
}

pgd_t swapper_pg_dir[PTRS_PER_PGD];

static const pgprot_t protection_map[16] = {
	[VM_NONE] = PAGE_NONE,
	[VM_READ] = PAGE_READONLY,
	[VM_WRITE] = PAGE_COPY,
	[VM_WRITE | VM_READ] = PAGE_COPY,
	[VM_EXEC] = PAGE_READONLY_EXEC,
	[VM_EXEC | VM_READ] = PAGE_READONLY_EXEC,
	[VM_EXEC | VM_WRITE] = PAGE_COPY_EXEC,
	[VM_EXEC | VM_WRITE | VM_READ] = PAGE_COPY_EXEC,
	[VM_SHARED] = PAGE_NONE,
	[VM_SHARED | VM_READ] = PAGE_READONLY,
	[VM_SHARED | VM_WRITE] = PAGE_SHARED,
	[VM_SHARED | VM_WRITE | VM_READ] = PAGE_SHARED,
	[VM_SHARED | VM_EXEC] = PAGE_READONLY_EXEC,
	[VM_SHARED | VM_EXEC | VM_READ] = PAGE_READONLY_EXEC,
	[VM_SHARED | VM_EXEC | VM_WRITE] = PAGE_SHARED_EXEC,
	[VM_SHARED | VM_EXEC | VM_WRITE | VM_READ] = PAGE_SHARED_EXEC
};
pgprot_t vm_get_page_prot(unsigned long flags)
{
	pgprot_t prot = protection_map[flags &
		(VM_READ | VM_WRITE | VM_EXEC | VM_SHARED)];

	return prot;
}
EXPORT_SYMBOL(vm_get_page_prot);

pgd_t *pgd_alloc(struct mm_struct *mm)
{
	/* Each guest mm owns its complete software page-table tree. */
	return (pgd_t *)get_zeroed_page(GFP_KERNEL);
}

/* The guest owns permissions; present clean pages cannot grant hardware
 * writes because the application root does not update the guest dirty bit.
 */
static unsigned int gflux_pte_prot(pte_t pte)
{
	if (!pte_present(pte) || !pte_read(pte))
		return 0;
	if (pte_exec(pte))
		return PROT_READ | PROT_EXEC;
	if (pte_write(pte) && pte_dirty(pte))
		return PROT_READ | PROT_WRITE;
	return PROT_READ;
}

static bool gflux_pte_reduces(pte_t old, pte_t new)
{
	unsigned int prot = gflux_pte_prot(old);

	return prot && (((pte_val(old) ^ pte_val(new)) & GFLUX_PFN_MASK) ||
			(prot & ~gflux_pte_prot(new)));
}

/* A writer advances the epoch under the PTL before making its destructive
 * change, then revokes before unlocking or releasing any backing page. Inside
 * a lazy MMU section the revokes of adjacent pages are merged and queued;
 * every section that changes application PTEs leaves the mode, which sends
 * the queue, before it drops the PTL.
 */
static u64 gflux_next_pte_epoch(struct mm_struct *mm, unsigned long addr)
{
	if (mm->context.aspace_id <= 0 || !atomic_read(&mm->mm_users) ||
	    addr < PAGE_SIZE || addr >= GFLUX_PHYS_BASE)
		return 0;
	return atomic64_inc_return(&mm->context.pte_epoch);
}

static long gflux_submit_pte_batch(struct gflux_pte_batch *batch,
				   const struct gflux_pte_op *ops)
{
#ifdef CONFIG_RING2
	if (local_revoke && batch->count == 1 && ops->kind == GFLUX_PTE_OP_REVOKE &&
	    ops->nr <= GFLUX_LOCAL_REVOKE_PAGES &&
	    !gflux_revoke_local(batch->aspace_id, ops->va, ops->nr, ops->epoch))
		return 0;
#endif
	return gflux_host_dev_call_mm(GFLUX_DEV_IO_PTE_BATCH, (unsigned long)batch);
}

static long gflux_flush_pte_ops(void)
{
	struct thread_struct *thread = &current->thread;
	struct gflux_pte_batch batch = {
		.ops = (unsigned long)thread->pte_ops,
		.count = thread->nr_pte_ops,
		.aspace_id = thread->pte_aspace_id,
	};
	unsigned int i;
	bool revoke = false;
	long ret;

	/* A request without operations would seal the address space. */
	if (!thread->nr_pte_ops)
		return 0;
	for (i = 0; i < thread->nr_pte_ops; i++)
		revoke |= thread->pte_ops[i].kind == GFLUX_PTE_OP_REVOKE;
	ret = gflux_submit_pte_batch(&batch, thread->pte_ops);
	if (ret) {
		/* A rejected request with revokes is a guest bug; failed
		 * publishes are resampled by the next fault.
		 */
		BUG_ON(revoke);
		for (i = 0; i < thread->nr_pte_ops; i++)
			gflux_record_publish_retry_range(thread->pte_ops[i].va,
							 thread->pte_ops[i].nr);
	} else {
		for (i = 0; i < thread->nr_pte_ops; i++) {
			struct gflux_pte_op *op = &thread->pte_ops[i];

			if (op->kind == GFLUX_PTE_OP_REVOKE)
				BUG_ON(op->status != 0);
			else if (op->status)
				gflux_record_publish_retry_range(op->va, op->nr);
		}
	}
	thread->nr_pte_ops = 0;
	thread->pte_aspace_id = 0;
	return ret;
}

void gflux_flush_pending_pte_ops(void)
{
	if (!current->thread.nr_pte_ops)
		return;
	BUG_ON(is_lazy_mmu_mode_active());
	gflux_flush_pte_ops();
}

/*
 * Queue one PTE operation for the current address space. Adjacent revokes
 * merge; a full queue or a different address space flushes the batch first.
 */
static void gflux_queue_pte_op(struct mm_struct *mm, u32 kind,
			       unsigned long va, unsigned long nr,
			       unsigned long hva, u32 prot, u64 epoch)
{
	struct thread_struct *thread = &current->thread;
	struct gflux_pte_op *last = NULL;

	if (thread->nr_pte_ops && thread->pte_aspace_id != mm->context.aspace_id)
		gflux_flush_pte_ops();
	if (thread->nr_pte_ops)
		last = &thread->pte_ops[thread->nr_pte_ops - 1];
	if (kind == GFLUX_PTE_OP_REVOKE && last &&
	    last->kind == GFLUX_PTE_OP_REVOKE &&
	    last->va + (last->nr << PAGE_SHIFT) == va) {
		last->nr += nr;
		if (epoch > last->epoch)
			last->epoch = epoch;
	} else {
		if (thread->nr_pte_ops == ARRAY_SIZE(thread->pte_ops))
			gflux_flush_pte_ops();
		thread->pte_ops[thread->nr_pte_ops++] = (struct gflux_pte_op) {
			.va = va,
			.nr = nr,
			.hva = hva,
			.epoch = epoch,
			.prot = prot,
			.kind = kind,
			.status = 0,
		};
	}
	thread->pte_aspace_id = mm->context.aspace_id;
}

void arch_flush_lazy_mmu_mode(void)
{
	gflux_flush_pte_ops();
}

static void gflux_revoke_ptes(struct mm_struct *mm, unsigned long addr,
			      unsigned int nr, u64 epoch)
{
	gflux_queue_pte_op(mm, GFLUX_PTE_OP_REVOKE, addr, nr, 0, 0, epoch);
	if (!is_lazy_mmu_mode_active())
		arch_flush_lazy_mmu_mode();
}

void gflux_revoke_aspace(struct mm_struct *mm)
{
	struct gflux_pte_batch batch = {
		.ops = 0,
		.epoch = atomic64_inc_return(&mm->context.pte_epoch),
		.aspace_id = mm->context.aspace_id,
	};

	BUG_ON(gflux_host_dev_call_mm(GFLUX_DEV_IO_PTE_BATCH, (unsigned long)&batch));
}

static void gflux_publish_pte(struct vm_area_struct *vma, unsigned long addr,
			      unsigned int nr, pte_t pte, u64 epoch, bool slow)
{
	struct gflux_run_publish *run = &current->thread.publish;
	struct gflux_pte_op entry = {
		.va = addr,
		.nr = nr,
		.epoch = epoch,
		.kind = GFLUX_PTE_OP_MODIFY,
	};
	u32 aspace_id = vma->vm_mm->context.aspace_id;

	entry.prot = gflux_pte_prot(pte);
	if (!aspace_id || !entry.prot || addr < vma->vm_start ||
	    ((unsigned long)nr << PAGE_SHIFT) > vma->vm_end - addr ||
	    !(vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)))
		return;
	if (!(vma->vm_flags & VM_EXEC))
		entry.prot &= ~PROT_EXEC;
	if (!(vma->vm_flags & VM_WRITE))
		entry.prot &= ~PROT_WRITE;
	entry.hva = pte_val(pte) & GFLUX_PFN_MASK;
	if (entry.hva < memory_start || entry.hva >= memory_end)
		return;

	if (!slow && nr <= GFLUX_RUN_PUBLISH_MAX_PAGES) {
		unsigned int i;

		if (!run->count) {
			run->aspace_id = aspace_id;
			run->epoch = epoch;
		}
		if (run->epoch == epoch && run->aspace_id == aspace_id) {
			for (i = 0; i < run->count; i++) {
				const struct gflux_pte_op *old = &run->entries[i];

				if (old->va == addr && old->hva == entry.hva &&
				    old->nr == nr && old->prot == entry.prot)
					return;
			}
			/* Merge only actual MM updates, without touching neighbours.
			 * A single RUN entry then needs just one fast GUP and lock.
			 */
			if (run->count) {
				struct gflux_pte_op *last = &run->entries[run->count - 1];
				unsigned long bytes = last->nr << PAGE_SHIFT;

				if (last->va + bytes == addr && last->hva + bytes == entry.hva &&
				    last->prot == entry.prot &&
				    last->nr + nr <= GFLUX_RUN_PUBLISH_MAX_PAGES) {
					last->nr += nr;
					return;
				}
			}
			if (run->count < ARRAY_SIZE(run->entries)) {
				run->entries[run->count++] = entry;
				return;
			}
		}
	}

	/* Slow or overflowing publishes share the deferred operation queue. */
	gflux_queue_pte_op(vma->vm_mm, GFLUX_PTE_OP_MODIFY, addr, nr,
			   entry.hva, entry.prot, epoch);
}

/* The MM calls this with the PTEs locked, including for MAP_POPULATE.
 * Huge leaves are published as whole ranges by application fault handling.
 */
void update_mmu_cache_range(struct vm_fault *vmf, struct vm_area_struct *vma,
			    unsigned long addr, pte_t *ptep, unsigned int nr)
{
	struct mm_struct *mm = vma->vm_mm;
	pte_t pte = ptep_get(ptep);

	if (!pte_huge(pte) && mm == current->mm && mm->context.aspace_id)
		gflux_publish_pte(vma, addr & PAGE_MASK, nr, pte,
				  atomic64_read(&mm->context.pte_epoch), false);
}

/* Kernel vmalloc is used directly while the guest runs on the host mm. */
static int gflux_map_vmalloc(unsigned long va, unsigned int nr, pte_t pte)
{
	struct gflux_vmalloc_map args = {
		.va = va,
		.hva = pte_val(pte) & GFLUX_PFN_MASK,
		.nr = nr,
		.prot = PROT_READ | (pte_write(pte) ? PROT_WRITE : 0) |
			(pte_exec(pte) ? PROT_EXEC : 0),
	};

	return gflux_host_dev_call_mm(GFLUX_DEV_IO_MAP_VMALLOC, (unsigned long)&args);
}

static void unmap_vmalloc(unsigned long va, unsigned long length)
{
#ifdef CONFIG_GFLUX_DETACH
	struct gflux_vmalloc_map map = { .va = va, .nr = length >> PAGE_SHIFT };

	BUG_ON(gflux_host_dev_call_mm(GFLUX_DETACH_VUNMAP, (unsigned long)&map));
#else
	BUG_ON(host_munmap(va, length));
#endif
}

void pte_clear(struct mm_struct *mm, unsigned long addr, pte_t *ptep)
{
	pte_t old = READ_ONCE(*ptep);
	u64 epoch = gflux_pte_prot(old) ? gflux_next_pte_epoch(mm, addr) : 0;

	gflux_pte_clear_raw(ptep);
	if (epoch) {
		if (pte_huge(old))
			gflux_revoke_ptes(mm, addr & PMD_MASK, PTRS_PER_PTE, epoch);
		else
			gflux_revoke_ptes(mm, addr & PAGE_MASK, 1, epoch);
	}
	if (pte_present(old) && mm == &init_mm &&
	    addr >= VMALLOC_START && addr < VMALLOC_END)
		unmap_vmalloc(addr & PAGE_MASK, PAGE_SIZE);
}

void set_ptes(struct mm_struct *mm, unsigned long addr, pte_t *ptep,
	      pte_t pte, unsigned int nr)
{
	pte_t next = pte;
	u64 epoch = 0;
	unsigned int i;
	bool huge = pte_huge(pte);

	for (i = 0; i < nr; i++, next = __pte_next_pfn(next)) {
		pte_t old = READ_ONCE(ptep[i]);

		if (gflux_pte_reduces(old, next)) {
			huge |= pte_huge(old);
			epoch = gflux_next_pte_epoch(mm, addr);
			break;
		}
	}
	next = pte;
	for (i = 0; i < nr; i++, next = __pte_next_pfn(next))
		__set_pte(ptep + i, next);

	if (epoch) {
		if (huge)
			gflux_revoke_ptes(mm, addr & PMD_MASK, PTRS_PER_PTE, epoch);
		else
			gflux_revoke_ptes(mm, addr, nr, epoch);
	}
	if (mm == &init_mm && addr >= VMALLOC_START && addr < VMALLOC_END)
		BUG_ON(gflux_map_vmalloc(addr, nr, pte));
}

void wrprotect_ptes(struct mm_struct *mm, unsigned long addr, pte_t *ptep,
		    unsigned int nr)
{
	u64 epoch = 0;
	unsigned int i;

	for (i = 0; i < nr; i++) {
		if (gflux_pte_prot(READ_ONCE(ptep[i])) & PROT_WRITE) {
			epoch = gflux_next_pte_epoch(mm, addr);
			break;
		}
	}
	for (i = 0; i < nr; i++)
		__set_pte(ptep + i, pte_wrprotect(READ_ONCE(ptep[i])));
	if (epoch)
		gflux_revoke_ptes(mm, addr, nr, epoch);
}

void set_pmd_at(struct mm_struct *mm, unsigned long addr, pmd_t *pmdp, pmd_t pmd)
{
	pte_t old = __pte(pmd_val(READ_ONCE(*pmdp)));
	pte_t pte = __pte(pmd_val(pmd));
	u64 epoch = 0;

	addr &= PMD_MASK;
	if (pte_huge(old) && gflux_pte_reduces(old, pte))
		epoch = gflux_next_pte_epoch(mm, addr);
	WRITE_ONCE(*pmdp, pmd);
	if (epoch)
		gflux_revoke_ptes(mm, addr, PTRS_PER_PTE, epoch);
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
pmd_t pmdp_huge_get_and_clear(struct mm_struct *mm, unsigned long addr, pmd_t *pmdp)
{
	pmd_t old = READ_ONCE(*pmdp);
	u64 epoch = gflux_next_pte_epoch(mm, addr);

	/* Collapse can detach a populated base-page table as well as a huge leaf. */
	pmd_clear(pmdp);
	if (epoch)
		gflux_revoke_ptes(mm, addr & PMD_MASK, PTRS_PER_PTE, epoch);
	return old;
}
#endif

/* vmalloc owns these empty slots. Map each contiguous source run before
 * publishing its guest PTEs.
 */
int gflux_vmap_pte_range(pte_t *ptep, unsigned long addr, unsigned long end,
		       pgprot_t prot, struct page **pages, int *index)
{
	while (addr < end) {
		struct page *page = pages[*index];
		unsigned int run = 1, i;
		int ret;

		if (WARN_ON(!pte_none(ptep_get(ptep))))
			return -EBUSY;
		if (WARN_ON(!page))
			return -ENOMEM;
		if (WARN_ON(!pfn_valid(page_to_pfn(page))))
			return -EINVAL;

		while (run < 32 && run < ((end - addr) >> PAGE_SHIFT)) {
			struct page *next = pages[*index + run];

			/* Leave an invalid/conflicting slot for the next iteration,
			 * after publishing the same valid prefix as the scalar path.
			 */
			if (!next || !pfn_valid(page_to_pfn(next)) ||
			    page_to_pfn(next) != page_to_pfn(page) + run ||
			    !pte_none(ptep_get(ptep + run)))
				break;
			run++;
		}
		ret = gflux_map_vmalloc(addr, run, mk_pte(page, prot));
		if (ret)
			return ret;
		for (i = 0; i < run; i++)
			__set_pte(ptep + i, mk_pte(pages[*index + i], prot));
		*index += run;
		ptep += run;
		addr += (unsigned long)run << PAGE_SHIFT;
	}
	return 0;
}

static pmd_t *gflux_walk_user_pmd(struct mm_struct *mm, unsigned long addr)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;

	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud))
		return NULL;
	return pmd_offset(pud, addr);
}

/* update_mmu_cache_range() already sampled newly installed PTEs under
 * the PTL. A reduction advances the epoch, so an old range can never
 * suppress a fresh walk after a revoke. Slow retries always resample.
 */
static bool fault_queued(struct mm_struct *mm, unsigned long addr, unsigned long error)
{
	const struct gflux_run_publish *run = &current->thread.publish;
	unsigned int i;

	if (!run->count || run->aspace_id != mm->context.aspace_id ||
	    run->epoch != atomic64_read(&mm->context.pte_epoch))
		return false;
	for (i = run->count; i; i--) {
		const struct gflux_pte_op *op = &run->entries[i - 1];

		if (addr < op->va || ((addr - op->va) >> PAGE_SHIFT) >= op->nr)
			continue;
		return (!(error & X86_PF_WRITE) || (op->prot & PROT_WRITE)) &&
		       (!(error & X86_PF_INSTR) || (op->prot & PROT_EXEC));
	}
	return false;
}

/* Fault completion may see an already present guest PTE (e.g. after fork).
 * Snapshot the PTE and epoch under its PTL, but do not hold it during GUP.
 */
void gflux_publish_fault(struct vm_area_struct *vma, unsigned long addr,
			 unsigned long error, bool slow)
{
	struct mm_struct *mm = vma->vm_mm;
	pmd_t *pmdp;
	pte_t *ptep, pte;
	spinlock_t *ptl;
	u64 epoch;

	if (!slow && fault_queued(mm, addr, error))
		return;

#ifdef CONFIG_HUGETLB_PAGE
	if (is_vm_hugetlb_page(vma)) {
		struct hstate *h = hstate_vma(vma);
		unsigned long size = huge_page_size(h);

		addr &= huge_page_mask(h);
		hugetlb_vma_lock_read(vma);
		ptep = hugetlb_walk(vma, addr, size);
		if (ptep) {
			ptl = huge_pte_lock(h, mm, ptep);
			pte = huge_ptep_get(mm, addr, ptep);
			epoch = atomic64_read(&mm->context.pte_epoch);
			spin_unlock(ptl);
		}
		hugetlb_vma_unlock_read(vma);
		if (ptep)
			gflux_publish_pte(vma, addr, size >> PAGE_SHIFT, pte, epoch, slow);
		return;
	}
#endif

	addr &= PAGE_MASK;
	pmdp = gflux_walk_user_pmd(mm, addr);
	if (!pmdp)
		return;
	if (pmd_leaf(READ_ONCE(*pmdp))) {
		ptl = pmd_lock(mm, pmdp);
		pte = __pte(pmd_val(READ_ONCE(*pmdp)));
		epoch = atomic64_read(&mm->context.pte_epoch);
		spin_unlock(ptl);
		if (pte_huge(pte))
			gflux_publish_pte(vma, addr & PMD_MASK, PTRS_PER_PTE, pte, epoch, slow);
		return;
	}
	ptep = pte_offset_map_lock(mm, pmdp, addr, &ptl);
	if (!ptep)
		return;
	pte = READ_ONCE(*ptep);
	epoch = atomic64_read(&mm->context.pte_epoch);
	pte_unmap_unlock(ptep, ptl);
	gflux_publish_pte(vma, addr, 1, pte, epoch, slow);
}

/* Host munmap completes before the guest can recycle the vmalloc pages. */
void gflux_vunmap_pte_range(pte_t *ptep, unsigned long addr, unsigned long end)
{
	unsigned long va;

	for (va = addr; va < end; va += PAGE_SIZE)
		gflux_pte_clear_raw(ptep++);
	unmap_vmalloc(addr, end - addr);
}
