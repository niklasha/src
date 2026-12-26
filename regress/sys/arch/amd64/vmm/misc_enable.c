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
 * A guest must not be able to disable XD (the NX capability) through
 * IA32_MISC_ENABLE bit 34.
 *
 * vmm(4) keeps the guest's value of that MSR in software only.  Before, it
 * was on the VMX VM-entry MSR-load list and got loaded into the physical MSR
 * on every VM entry.  A guest that got bit 34 set there would run with NX
 * off; the next VM exit loads the host IA32_EFER (NXE set) from the exit-load
 * list, which is illegal while XD is disabled, and the CPU answers with a VMX
 * abort -- it shuts down until RESET.  That takes the whole host down, not
 * the guest.
 *
 * So, like the cr0 test, this first looks for the defect in a way that is
 * safe on a kernel that still has it.  A guest reaches bit 34 along two
 * paths:
 *
 *   1. VMM_IOC_WRITEREGS, which a (compromised) vmd uses through its "vmm"
 *      pledge.  This needs no guest to run: write the bit through the ioctl
 *      and read it back.  A kernel that keeps it has the defect; the test
 *      then stops before any guest runs.  The same probe looks at the value
 *      after VMM_IOC_RESETCPU: a kernel with the defect loaded the zero that
 *      vmd passes, instead of a value based on the host's.
 *
 *   2. A guest wrmsr to IA32_MISC_ENABLE, which exits to vmm(4).  Checking
 *      this needs a guest to run, and on a kernel whose wrmsr path is not
 *      fixed the re-entry after the wrmsr is what aborts the host.  Path 1
 *      passing does not prove path 2 is fixed, so path 2 runs only when asked
 *      for by name ("misc_enable guest"), for an emulator or a kernel
 *      already known good.
 */

#include <sys/types.h>
#include <sys/ioctl.h>

#include <machine/specialreg.h>
#include <machine/vmmvar.h>

#include <dev/vmm/vmm.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define VMM_NODE	"/dev/vmm"
#define MEM_SIZE	(16UL << 20)

/* Guest physical addresses */
#define GPA_STACK	0x0800
#define GPA_CODE	0x1000

/* IA32_MISC_ENABLE bit 34 (XD disable) in the full 64-bit MSR value. */
#define XD_DISABLE_HI	((uint64_t)MISC_ENABLE_XD_BIT_DISABLE << 32)

/* These are always set in the guest's value after a reset. */
#define RESET_BITS	((uint64_t)(MISC_ENABLE_BTS_UNAVAILABLE | \
			    MISC_ENABLE_PEBS_UNAVAILABLE))

/* The guest reports the high dword of IA32_MISC_ENABLE on these ports. */
#define P_PRE		0xd0	/* before the wrmsr */
#define P_POST		0xd1	/* after the wrmsr */
#define P_DONE		0xd2
#define P_EAX		0xd3	/* %eax after the wrmsr, must be unchanged */

#define S_(x)		#x
#define S(x)		S_(x)
#define OUT(port)	"	outl	%eax, $" S(port) "\n"

extern const uint8_t guest_start[], guest_end[];

__asm__(
"	.section .rodata\n"
"	.balign	16\n"
"	.globl	guest_start, guest_end\n"
"guest_start:\n"
"	.code16\n"
"	movl	$0x1a0, %ecx\n"			/* IA32_MISC_ENABLE */
"	rdmsr\n"
"	movl	%edx, %eax\n"
	OUT(P_PRE)
"	movl	$0x1a0, %ecx\n"
"	rdmsr\n"
"	orl	$0x4, %edx\n"			/* set bit 34 (XD disable) */
"	orl	$0x8, %eax\n"			/* TCC, vmm(4) ignores it */
"	wrmsr\n"				/* exits to vmm(4) */
	OUT(P_EAX)
"	movl	$0x1a0, %ecx\n"
"	rdmsr\n"
"	movl	%edx, %eax\n"
	OUT(P_POST)
"	xorl	%eax, %eax\n"
	OUT(P_DONE)
"	hlt\n"
"guest_end:\n"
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

/* Create a vm with one initialised vcpu.  Returns the vm fd, or -1. */
static int
make_vcpu(int *fdp, uint8_t **memp)
{
	struct vm_create_params vcp;
	struct vm_sharemem_params vsp;
	struct vm_resetcpu_params vresetp;
	int fd, vm_fd;

	if ((fd = open(VMM_NODE, O_RDWR)) == -1)
		err(1, "open %s", VMM_NODE);

	memset(&vcp, 0, sizeof(vcp));
	strlcpy(vcp.vcp_name, "regress-misc", sizeof(vcp.vcp_name));
	vcp.vcp_ncpus = 1;
	vcp.vcp_nmemranges = 1;
	vcp.vcp_memranges[0].vmr_gpa = 0;
	vcp.vcp_memranges[0].vmr_size = MEM_SIZE;
	if (ioctl(fd, VMM_IOC_CREATE, &vcp) == -1)
		err(1, "VMM_IOC_CREATE");
	vm_fd = vcp.vcp_fd;

	if (memp != NULL) {
		memset(&vsp, 0, sizeof(vsp));
		if (ioctl(vm_fd, VMM_IOC_SHAREMEM, &vsp) == -1)
			err(1, "VMM_IOC_SHAREMEM");
		*memp = (uint8_t *)vsp.vsp_va[0];
	}

	memset(&vresetp, 0, sizeof(vresetp));
	memcpy(&vresetp.vrp_init_state, &init_real, sizeof(init_real));
	if (ioctl(vm_fd, VMM_IOC_RESETCPU, &vresetp) == -1) {
		if (errno != EOPNOTSUPP)
			err(1, "VMM_IOC_RESETCPU");
		printf("not possible on this CPU, left out\n");
		close(vm_fd);
		close(fd);
		return (-1);
	}

	*fdp = fd;
	return (vm_fd);
}

/*
 * Path 1: set XD disable through VMM_IOC_WRITEREGS and read it back.  This
 * runs no guest, so it is safe on a kernel that has the defect.  Returns
 * non-zero if the bit survived (the defect is present).
 */
static int
probe_writeregs(void)
{
	struct vm_rwregs_params rw;
	uint64_t before, after;
	int fd, vm_fd, failed = 0;

	if ((vm_fd = make_vcpu(&fd, NULL)) == -1)
		return (0);

	memset(&rw, 0, sizeof(rw));
	rw.vrwp_mask = VM_RWREGS_MSRS;
	if (ioctl(vm_fd, VMM_IOC_READREGS, &rw) == -1)
		err(1, "VMM_IOC_READREGS");
	before = rw.vrwp_regs.vrs_msrs[VCPU_REGS_MISC_ENABLE];
	printf("%-32s 0x%016llx\n", "after reset",
	    (unsigned long long)before);
	if ((before & RESET_BITS) != RESET_BITS || (before & XD_DISABLE_HI)) {
		warnx("IA32_MISC_ENABLE after VMM_IOC_RESETCPU is what vmd "
		    "passed, not based on the host's");
		failed = 1;
	}

	rw.vrwp_regs.vrs_msrs[VCPU_REGS_MISC_ENABLE] = before | XD_DISABLE_HI;
	if (ioctl(vm_fd, VMM_IOC_WRITEREGS, &rw) == -1)
		err(1, "VMM_IOC_WRITEREGS");

	memset(&rw, 0, sizeof(rw));
	rw.vrwp_mask = VM_RWREGS_MSRS;
	if (ioctl(vm_fd, VMM_IOC_READREGS, &rw) == -1)
		err(1, "VMM_IOC_READREGS");
	after = rw.vrwp_regs.vrs_msrs[VCPU_REGS_MISC_ENABLE];

	printf("%-32s 0x%016llx -> 0x%016llx\n", "writeregs XD disable",
	    (unsigned long long)(before | XD_DISABLE_HI),
	    (unsigned long long)after);
	if (after & XD_DISABLE_HI) {
		warnx("VMM_IOC_WRITEREGS kept IA32_MISC_ENABLE bit 34 "
		    "(XD disable) -- a guest could abort the host");
		failed = 1;
	}

	close(vm_fd);
	close(fd);
	return (failed);
}

/*
 * Path 2: a guest wrmsr that sets XD disable.  Only call this on a kernel
 * known not to load the guest's value into the physical MSR.
 */
static int
probe_guest(void)
{
	struct vm_run_params vrunp;
	struct vm_exit *exit;
	uint8_t *mem;
	uint32_t pre = 0, post = 0, eax = 0;
	int fd, vm_fd, failed = 0, done = 0;

	if ((vm_fd = make_vcpu(&fd, &mem)) == -1)
		return (0);
	memcpy(mem + GPA_CODE, guest_start, guest_end - guest_start);

	if ((exit = calloc(1, sizeof(*exit))) == NULL)
		err(1, NULL);
	memset(&vrunp, 0, sizeof(vrunp));
	vrunp.vrp_exit = exit;
	vrunp.vrp_irqready = 1;

	while (!done) {
		if (ioctl(vm_fd, VMM_IOC_RUN, &vrunp) == -1) {
			warn("VMM_IOC_RUN");
			failed = 1;
			break;
		}
		if (vrunp.vrp_exit_reason == VM_EXIT_NONE)
			continue;
		if (vrunp.vrp_exit_reason != VMX_EXIT_IO &&
		    vrunp.vrp_exit_reason != SVM_VMEXIT_IOIO) {
			warnx("unexpected exit 0x%04x at rip 0x%llx",
			    vrunp.vrp_exit_reason, (unsigned long long)
			    exit->vrs.vrs_gprs[VCPU_REGS_RIP]);
			failed = 1;
			break;
		}

		switch (exit->vei.vei_port) {
		case P_PRE:
			pre = exit->vrs.vrs_gprs[VCPU_REGS_RAX];
			break;
		case P_POST:
			post = exit->vrs.vrs_gprs[VCPU_REGS_RAX];
			break;
		case P_EAX:
			eax = exit->vrs.vrs_gprs[VCPU_REGS_RAX];
			break;
		case P_DONE:
			done = 1;
			break;
		default:
			warnx("unexpected port 0x%02x", exit->vei.vei_port);
			failed = 1;
			break;
		}
		if (failed)
			break;
		exit->vrs.vrs_gprs[VCPU_REGS_RIP] += exit->vei.vei_insn_len;
	}

	printf("%-32s hi 0x%08x -> 0x%08x\n", "guest wrmsr XD disable",
	    pre, post);
	if (post & MISC_ENABLE_XD_BIT_DISABLE) {
		warnx("a guest wrmsr left IA32_MISC_ENABLE bit 34 (XD disable) "
		    "set");
		failed = 1;
	}

	if (done && !(eax & MISC_ENABLE_TCC)) {
		warnx("wrmsr changed the guest's %%eax: 0x%08x", eax);
		failed = 1;
	}

	free(exit);
	close(vm_fd);
	close(fd);
	return (failed);
}

int
main(int argc, char *argv[])
{
	uint32_t eax, ebx, ecx, edx;
	int guest = (argc > 1 && strcmp(argv[1], "guest") == 0);

	setvbuf(stdout, NULL, _IOLBF, 0);

	CPUID(1, eax, ebx, ecx, edx);
	if (!(ecx & CPUIDECX_VMX)) {
		printf("no VMX on this CPU, left out\n");
		return (0);
	}

	/* See above why the guest probe runs only when asked for by name. */
	if (probe_writeregs())
		return (1);
	if (guest && probe_guest())
		return (1);

	return (0);
}
