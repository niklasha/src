/*
 * Copyright (c) 2026 Niklas Hallqvist <niklas@appli.se>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * An exception that vmm(4) has queued for the guest must survive a yield.
 *
 * The guest writes an invalid value to its PAT in a loop.  Each write exits
 * to vmm(4), which injects #GP; the guest's handler counts it and skips the
 * instruction.  Meanwhile a child sends signals, which make VMM_IOC_RUN
 * return to us, also between the exit and the injection.  At the end the
 * guest must have seen exactly one #GP for each write.
 *
 * While an exception is queued, vmm(4) must say that the vcpu is not ready
 * for an interrupt, and refuse one that is offered anyway with EBUSY.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#include <machine/specialreg.h>
#include <machine/vmmvar.h>

#include <dev/vmm/vmm.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define VMM_NODE	"/dev/vmm"
#define MEM_SIZE	(16UL << 20)

/* Guest physical addresses */
#define GPA_IVT_GP	(13 * 4)
#define GPA_STACK	0x0800
#define GPA_CODE	0x1000

#define WRITES		100000
#define P_DONE		0xd2

#define S_(x)		#x
#define S(x)		S_(x)

extern const uint8_t guest_start[], guest_wrmsr[], guest_gp[], guest_end[];

__asm__(
"	.section .rodata\n"
"	.balign	16\n"
"	.globl	guest_start, guest_wrmsr, guest_gp, guest_end\n"
"guest_start:\n"
"	.code16\n"
"	xorl	%esi, %esi\n"
"	movl	$" S(WRITES) ", %edi\n"
"	movl	$0x277, %ecx\n"			/* IA32_PAT */
"	movl	$0x02020202, %eax\n"		/* type 2 is reserved */
"	movl	%eax, %edx\n"
"	sti\n"
"	nop\n"
"1:\n"
"guest_wrmsr:\n"
"	wrmsr\n"				/* exits, #GP */
"	decl	%edi\n"
"	jnz	1b\n"
"	movl	%esi, %eax\n"
"	outl	%eax, $" S(P_DONE) "\n"
"	hlt\n"
"guest_gp:\n"					/* real mode: no error code */
"	incl	%esi\n"
"	movw	%sp, %bp\n"
"	addw	$2, (%bp)\n"			/* skip the wrmsr */
"	iretw\n"
"guest_end:\n"
"	.code64\n"
"	.previous\n"
);

/* A plain real-mode vcpu at GPA_CODE, like vmd(8) leaves one at 'start'. */
static const struct vcpu_reg_state init_real = {
	.vrs_gprs[VCPU_REGS_RFLAGS] = 0x2,
	.vrs_gprs[VCPU_REGS_RIP] = GPA_CODE,
	.vrs_gprs[VCPU_REGS_RSP] = GPA_STACK,
	.vrs_crs[VCPU_REGS_CR0] = CR0_ET,
	.vrs_sregs[VCPU_REGS_CS] = { 0x0, 0xFFFF, 0x0093, 0x0},
	.vrs_sregs[VCPU_REGS_DS] = { 0x0, 0xFFFF, 0x0093, 0x0},
	.vrs_sregs[VCPU_REGS_ES] = { 0x0, 0xFFFF, 0x0093, 0x0},
	.vrs_sregs[VCPU_REGS_FS] = { 0x0, 0xFFFF, 0x0093, 0x0},
	.vrs_sregs[VCPU_REGS_GS] = { 0x0, 0xFFFF, 0x0093, 0x0},
	.vrs_sregs[VCPU_REGS_SS] = { 0x0, 0xFFFF, 0x0093, 0x0},
	.vrs_gdtr = { 0x0, 0xFFFF, 0x0082, 0x0},
	.vrs_idtr = { 0x0, 0xFFFF, 0x0082, 0x0},
	.vrs_sregs[VCPU_REGS_LDTR] = { 0x0, 0xFFFF, 0x0082, 0x0},
	.vrs_sregs[VCPU_REGS_TR] = { 0x0, 0xFFFF, 0x008B, 0x0},
	.vrs_drs[VCPU_REGS_DR6] = 0xFFFF0FF0,
	.vrs_drs[VCPU_REGS_DR7] = 0x400,
	.vrs_crs[VCPU_REGS_XCR0] = XFEATURE_X87,
};

static void
handler(int sig)
{
}

int
main(int argc, char *argv[])
{
	struct vm_create_params vcp;
	struct vm_sharemem_params vsp;
	struct vm_resetcpu_params vresetp;
	struct vm_run_params vrunp;
	struct vm_exit *exit;
	uint8_t *mem;
	uint16_t vec[2];
	uint32_t seen = 0;
	uint64_t rip;
	const uint64_t wrmsr_rip = GPA_CODE + (guest_wrmsr - guest_start);
	int fd, vm_fd, done = 0, failed = 0, yields = 0, queued = 0;
	pid_t parent = getpid(), child;

	setvbuf(stdout, NULL, _IOLBF, 0);

	if ((fd = open(VMM_NODE, O_RDWR)) == -1)
		err(1, "open %s", VMM_NODE);

	memset(&vcp, 0, sizeof(vcp));
	strlcpy(vcp.vcp_name, "regress-inject", sizeof(vcp.vcp_name));
	vcp.vcp_ncpus = 1;
	vcp.vcp_nmemranges = 1;
	vcp.vcp_memranges[0].vmr_gpa = 0;
	vcp.vcp_memranges[0].vmr_size = MEM_SIZE;
	vcp.vcp_memranges[0].vmr_type = VM_MEM_RAM;
	if (ioctl(fd, VMM_IOC_CREATE, &vcp) == -1)
		err(1, "VMM_IOC_CREATE");
	vm_fd = vcp.vcp_fd;

	memset(&vsp, 0, sizeof(vsp));
	if (ioctl(vm_fd, VMM_IOC_SHAREMEM, &vsp) == -1)
		err(1, "VMM_IOC_SHAREMEM");
	mem = (uint8_t *)vsp.vsp_va[0];
	memcpy(mem + GPA_CODE, guest_start, guest_end - guest_start);
	vec[0] = GPA_CODE + (guest_gp - guest_start);
	vec[1] = 0;
	memcpy(mem + GPA_IVT_GP, vec, sizeof(vec));

	memset(&vresetp, 0, sizeof(vresetp));
	memcpy(&vresetp.vrp_init_state, &init_real, sizeof(init_real));
	if (ioctl(vm_fd, VMM_IOC_RESETCPU, &vresetp) == -1) {
		if (errno != EOPNOTSUPP)
			err(1, "VMM_IOC_RESETCPU");
		printf("no real mode guests on this CPU, left out\n");
		return (0);
	}

	if ((exit = calloc(1, sizeof(*exit))) == NULL)
		err(1, NULL);

	if (signal(SIGUSR1, handler) == SIG_ERR)
		err(1, "signal");
	if ((child = fork()) == -1)
		err(1, "fork");
	if (child == 0) {
		close(vm_fd);
		close(fd);
		while (getppid() == parent && kill(parent, SIGUSR1) == 0)
			continue;
		_exit(0);
	}

	memset(&vrunp, 0, sizeof(vrunp));
	vrunp.vrp_exit = exit;
	vrunp.vrp_irqready = 1;

	while (!done && !failed) {
		if (ioctl(vm_fd, VMM_IOC_RUN, &vrunp) == -1) {
			warn("VMM_IOC_RUN");
			failed = 1;
			break;
		}
		rip = exit->vrs.vrs_gprs[VCPU_REGS_RIP];

		switch (vrunp.vrp_exit_reason) {
		case VM_EXIT_NONE:
			yields++;
			/* The guest has interrupts enabled at the wrmsr. */
			if (rip != wrmsr_rip || vrunp.vrp_irqready)
				break;
			queued++;
			vrunp.vrp_inject.vie_type = VCPU_INJECT_INTR;
			vrunp.vrp_inject.vie_vector = 0x20;
			if (ioctl(vm_fd, VMM_IOC_RUN, &vrunp) != -1) {
				warnx("interrupt accepted on top of a queued "
				    "exception");
				failed = 1;
			} else if (errno != EBUSY) {
				warn("interrupt on top of a queued exception");
				failed = 1;
			}
			vrunp.vrp_inject.vie_type = VCPU_INJECT_NONE;
			break;
		case VMX_EXIT_IO:
		case SVM_VMEXIT_IOIO:
			if (exit->vei.vei_port != P_DONE) {
				warnx("unexpected port 0x%02x",
				    exit->vei.vei_port);
				failed = 1;
				break;
			}
			seen = exit->vrs.vrs_gprs[VCPU_REGS_RAX];
			done = 1;
			break;
		default:
			warnx("unexpected exit 0x%04x at rip 0x%llx",
			    vrunp.vrp_exit_reason, (unsigned long long)rip);
			failed = 1;
			break;
		}
	}

	if (kill(child, SIGKILL) == -1)
		warn("kill");
	while (waitpid(child, NULL, 0) == -1 && errno == EINTR)
		continue;

	printf("%d writes, %u #GP seen, %d yields, %d with #GP queued\n",
	    WRITES, seen, yields, queued);
	if (done && seen != WRITES) {
		warnx("exceptions lost or duplicated");
		failed = 1;
	}
	if (done && queued == 0) {
		warnx("no yield while an exception was queued");
		failed = 1;
	}

	return (failed);
}
