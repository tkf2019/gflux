// SPDX-License-Identifier: GPL-2.0
/*
 * Host/linux half of the guest switcher: state-page registration, event
 * posting, halt, the application publication that the host module's shadow
 * page table requires, and the host-specific entry lengths and exception-table
 * types used by the shared guest signal and exception code.
 */
#include <linux/bitops.h>
#include <linux/kernel.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/smp.h>

#include <asm/extable.h>
#include <asm/mmu.h>
#include <asm/sighandling.h>
#include <asm/ptrace.h>

#include <asm/host_call.h>
#include <asm/host_dev.h>
#include <asm/switcher.h>
#include <gflux/linux/abi.h>

#ifdef CONFIG_RING2
/* Linux may deliver a signal when an IRQ or a syscall returns to this
 * trampoline. Each vCPU has a private host-mm stack for that window. */
static char host_stacks[NR_CPUS][4 * PAGE_SIZE] __page_aligned_bss;

struct gflux_user_frame *gflux_ring2_fixup(void)
{
	struct gflux_kernel_fault *fault = &this_cpu_read(tls_pcpu.thread_state)->fault;
	struct pt_regs regs;

	/* Faultable application copies resume at their exception-table fixup
	 * with the remaining byte count and saved flags intact.
	 */
	memcpy(&regs, &fault->frame, sizeof(regs));
	if (!fixup_exception(&regs, fault->vector, fault->error, fault->address)) {
		pr_emerg("unhandled guest exception %llu at %#llx error=%#llx address=%#llx\n",
			 fault->vector, regs.ip, fault->error, fault->address);
		host_exit_group(1);
	}
	memcpy(&fault->frame, &regs, sizeof(regs));
	WRITE_ONCE(fault->exit, 0);
	return &fault->frame;
}
#endif

void gflux_host_state_register(struct gflux_thread_state *state)
{
#ifdef CONFIG_RING2
	/* Advertise that this guest observes the switcher's return contract. */
	state->publish.switch_root = 1;
	state->host_entry = (unsigned long)gflux_ring2_host_return;
	state->host_sp = (unsigned long)&host_stacks[state->cpu][sizeof(host_stacks[0])];
	state->fault.entry = (unsigned long)gflux_ring2_exception_entry;
#endif
	if (gflux_host_dev_call_mm(GFLUX_DEV_IO_THREAD_STATE, (unsigned long)state))
		panic("cannot register the thread state of CPU %d",
		      (int)state->cpu);
}

void gflux_host_post(int cpu, unsigned int vector)
{
	if (cpu == smp_processor_id())
		set_bit(vector, (unsigned long *)&this_cpu_read(tls_pcpu.thread_state)->pending);
	else if (gflux_host_dev_call_mm(GFLUX_DEV_IO_POST, ((u64)vector << 32) | cpu))
		panic("cannot post vector %u to CPU %d", vector, cpu);
}

void gflux_host_halt(void)
{
	if (gflux_host_dev_call_mm(GFLUX_DEV_IO_HALT, 0))
		panic("guest CPU halt failed");
}

void gflux_timer_set(u64 ns)
{
	if (gflux_host_dev_call_mm(GFLUX_DEV_IO_TIMER, ns))
		panic("cannot arm the guest timer");
}

/* Queued host signals are drained by the SIGNAL vector on this CPU. */
void gflux_defer_signal_delivery(int cpu)
{
	gflux_host_post(cpu, GFLUX_IRQ_VECTOR_SIGNAL);
}

/*
 * Save this CPU's acknowledgement before guest interrupts can migrate the
 * task, then hand the application's publication batch to the module.
 */
void gflux_host_publish(struct gflux_thread_state *state)
{
	struct gflux_run_publish *run = &current->thread.publish;

	state->publish.retry = 0;
#ifdef CONFIG_GFLUX_DETACH
	state->publish.aspace_id = current->mm->context.aspace_id;
#endif
	if (run->count) {
		state->publish.aspace_id = run->aspace_id;
		state->publish.epoch = run->epoch;
		memcpy(state->publish.entries, run->entries,
		       run->count * sizeof(run->entries[0]));
	}
	state->publish.count = run->count;
	run->count = 0;
}

void gflux_record_publish_retry_range(unsigned long va, unsigned long nr)
{
	struct thread_struct *thread = &current->thread;

	if (thread->nr_publish_retries >= ARRAY_SIZE(thread->publish_retries))
		return;
	thread->publish_retries[thread->nr_publish_retries++] =
		(struct gflux_retry_range) { .va = va, .nr = nr };
}

void gflux_record_publish_retries(const struct gflux_run_publish *run)
{
	unsigned int i;

	if (!run->retry)
		return;
	for (i = 0; i < ARRAY_SIZE(run->entries); i++) {
		if (run->retry & BIT(i))
			gflux_record_publish_retry_range(run->entries[i].va,
							 run->entries[i].nr);
	}
}

/* Retry by resampling the current PTE, not by replaying the batch. */
bool gflux_host_publish_retry(unsigned long address)
{
	struct thread_struct *thread = &current->thread;
	unsigned int i;

	for (i = 0; i < thread->nr_publish_retries; i++) {
		struct gflux_retry_range *entry = &thread->publish_retries[i];

		if (address >= entry->va &&
		    ((address - entry->va) >> PAGE_SHIFT) < entry->nr) {
			*entry = thread->publish_retries[--thread->nr_publish_retries];
			return true;
		}
	}
	return false;
}

void gflux_host_flush_pte_ops(void)
{
	gflux_flush_pending_pte_ops();
}

/*
 * Bytes to step the saved application IP back by so that a restarted system
 * call re-executes the instruction that entered the guest kernel: 2 for an
 * interrupt-vector entry and 7 for the raw syscall path.
 */
unsigned long gflux_host_restart_syscall_ip(const struct pt_regs *regs)
{
	return regs->irq_vector ? 2 : 7;
}

/* The linux host adds no exception-table types of its own. */
bool gflux_host_ex_handler(int type, struct pt_regs *regs, int trapnr,
			   unsigned long error_code, unsigned long fault_addr)
{
	return false;
}
