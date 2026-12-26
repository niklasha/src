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
 * A guest that sets CR0.CD must see it set, and must not switch the caches
 * of the host CPU off.
 *
 * On VMX neither VM entry nor VM exit changes CD and NW in the physical CR0.
 * A vmm(4) that lets the guest write them leaves the CPU uncached for the
 * host, and it stays so if the vcpu goes on to another CPU before the guest
 * clears CD again.
 *
 * That makes the test itself dangerous on a kernel with the defect, so it
 * first looks for the defect in a way that does no harm.  One vcpu starts
 * with CD and NW clear, another one with both set, and each must read what it
 * started with.  A guest that sees the bits of the physical CPU cannot pass
 * both.  The test then fails and stops before any guest has written CR0.
 *
 * The rest walks through CR0 writes that exit to vmm(4) because of CD and NW:
 * without NE as firmware does it, together with PE and with PG in both
 * directions, and one that must raise #GP.
 *
 * CR0 of the host is read with SMSW, which needs no privilege unless the CPU
 * has UMIP.  With UMIP that part of the test is left out.  If CD is set before
 * any guest has run, an earlier guest has probably left it behind.
 */

#include <sys/types.h>
#include <sys/ioctl.h>

#include <machine/specialreg.h>
#include <machine/vmmvar.h>

#include <dev/vmm/vmm.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define VMM_NODE	"/dev/vmm"
#define MEM_SIZE	(16UL << 20)

#define CACHE_BITS	(CR0_CD | CR0_NW)
#define CR0_BITS	(CACHE_BITS | CR0_PE | CR0_PG)
#define EFER_BITS	(EFER_LME | EFER_LMA)

/* Guest physical addresses */
#define GPA_STACK	0x0800
#define GPA_CODE	0x1000
#define GPA_PML4	0x10000
#define GPA_PDPT	0x11000
#define GPA_PD		0x12000

/*
 * The guest reports by writing %eax to one of these ports.  The assembler
 * below needs plain numbers.
 */
#define P_RESET		0xc0	/* first read of CR0 */
#define P_ON		0xc1	/* caches switched on, NE clear */
#define P_OFF		0xc2	/* caches switched off */
#define P_OFF2		0xc3	/* the same after a register round trip */
#define P_ON2		0xc4	/* caches switched on again */
#define P_NOGP		0xc5	/* NW without CD was accepted */
#define P_GP		0xc6	/* NW without CD raised #GP */
#define P_PROT		0xc7	/* PE and CD set in one write */
#define P_LONG		0xc8	/* PG set and CD cleared in one write */
#define P_LMA_ON	0xc9	/* EFER in long mode */
#define P_LONG_OFF	0xca	/* caches switched off in long mode */
#define P_LEFT		0xcb	/* PG and CD cleared in one write */
#define P_LMA_OFF	0xcc	/* EFER after long mode */
#define P_LEFT2		0xcd	/* PG cleared and CD set in one write */
#define P_LMA_OFF2	0xce	/* EFER after that */
#define P_DONE		0xcf

#define S_(x)		#x
#define S(x)		S_(x)
#define OUT(port)	"	outl	%eax, $" S(port) "\n"

extern const uint8_t guest_start[], guest_long[], guest_end[];

__asm__(
"	.section .rodata\n"
"	.balign	16\n"
"	.globl	guest_start, guest_long, guest_end\n"
"guest_start:\n"
"	.code16\n"
"	movl	%cr0, %eax\n"
	OUT(P_RESET)
"	andl	$0x9fffffdf, %eax\n"		/* ~(CD | NW | NE) */
"	movl	%eax, %cr0\n"
"	movl	%cr0, %eax\n"
	OUT(P_ON)
"	orl	$0x40000000, %eax\n"		/* CD */
"	movl	%eax, %cr0\n"
"	movl	%cr0, %eax\n"
	OUT(P_OFF)
"	movl	%cr0, %eax\n"
	OUT(P_OFF2)
"	andl	$0xbfffffff, %eax\n"		/* ~CD */
"	movl	%eax, %cr0\n"
"	movl	%cr0, %eax\n"
	OUT(P_ON2)
"	orl	$0x20000000, %eax\n"		/* NW */
"	movl	%eax, %cr0\n"
	OUT(P_NOGP)
"	hlt\n"
"guest_gp:\n"
"	movw	$" S(GPA_STACK) ", %sp\n"
"	movl	%cr0, %eax\n"
	OUT(P_GP)
"	lgdtl	(guest_gdtr - guest_start + " S(GPA_CODE) ")\n"
"	orl	$0x40000001, %eax\n"		/* CD | PE */
"	movl	%eax, %cr0\n"
"	ljmpl	$0x18, $(1f - guest_start + " S(GPA_CODE) ")\n"
"	.code32\n"
"1:	movw	$0x10, %ax\n"
"	movw	%ax, %ds\n"
"	movw	%ax, %es\n"
"	movw	%ax, %ss\n"
"	movl	$" S(GPA_STACK) ", %esp\n"
"	movl	%cr0, %eax\n"
	OUT(P_PROT)
"	movl	%cr4, %eax\n"
"	orl	$0x20, %eax\n"			/* PAE */
"	movl	%eax, %cr4\n"
"	movl	$" S(GPA_PML4) ", %eax\n"
"	movl	%eax, %cr3\n"
"	movl	$0xc0000080, %ecx\n"		/* EFER */
"	rdmsr\n"
"	orl	$0x100, %eax\n"			/* LME */
"	wrmsr\n"
"	movl	%cr0, %eax\n"
"	andl	$0xbfffffff, %eax\n"		/* ~CD */
"	orl	$0x80000000, %eax\n"		/* PG */
"	movl	%eax, %cr0\n"
"	ljmpl	$0x08, $(2f - guest_start + " S(GPA_CODE) ")\n"
"	.code64\n"
"2:	movq	%cr0, %rax\n"
	OUT(P_LONG)
"	movl	$0xc0000080, %ecx\n"
"	rdmsr\n"
	OUT(P_LMA_ON)
"	movq	%cr0, %rax\n"
"	orl	$0x40000020, %eax\n"		/* CD | NE */
"	movq	%rax, %cr0\n"
"	movq	%cr0, %rax\n"
	OUT(P_LONG_OFF)
"	pushq	$0x18\n"
"	pushq	$(3f - guest_start + " S(GPA_CODE) ")\n"
"	lretq\n"
"	.code32\n"
"3:	movl	%cr0, %eax\n"
"	andl	$0x3fffffff, %eax\n"		/* ~(PG | CD) */
"	movl	%eax, %cr0\n"
"	movl	%cr0, %eax\n"
	OUT(P_LEFT)
"	movl	$0xc0000080, %ecx\n"
"	rdmsr\n"
	OUT(P_LMA_OFF)
"	movl	%cr0, %eax\n"
"	orl	$0x80000000, %eax\n"		/* PG, does not exit */
"	movl	%eax, %cr0\n"
"	movl	%cr0, %eax\n"
"	andl	$0x7fffffff, %eax\n"		/* ~PG */
"	orl	$0x40000000, %eax\n"		/* CD */
"	movl	%eax, %cr0\n"
"	movl	%cr0, %eax\n"
	OUT(P_LEFT2)
"	movl	$0xc0000080, %ecx\n"
"	rdmsr\n"
	OUT(P_LMA_OFF2)
	OUT(P_DONE)
"	hlt\n"
"	.code64\n"
"guest_long:\n"					/* started in long mode */
"	movq	%cr0, %rax\n"
	OUT(P_RESET)
"	andl	$0x9fffffff, %eax\n"		/* ~(CD | NW) */
"	movq	%rax, %cr0\n"
"	movq	%cr0, %rax\n"
	OUT(P_ON)
"	andl	$0xffffffdf, %eax\n"		/* ~NE */
"	orl	$0x40000000, %eax\n"		/* CD */
"	movq	%rax, %cr0\n"
"	movq	%cr0, %rax\n"
	OUT(P_OFF)
"	movq	%cr0, %rax\n"
	OUT(P_OFF2)
"	orl	$0x20, %eax\n"			/* NE */
"	andl	$0xbfffffff, %eax\n"		/* ~CD */
"	movq	%rax, %cr0\n"
"	movq	%cr0, %rax\n"
	OUT(P_ON2)
	OUT(P_DONE)
"	hlt\n"
"	.balign	8\n"
"guest_gdt:\n"
"	.quad	0\n"
"	.quad	0x00af9b000000ffff\n"		/* 0x08: 64 bit code */
"	.quad	0x00cf93000000ffff\n"		/* 0x10: data */
"	.quad	0x00cf9b000000ffff\n"		/* 0x18: 32 bit code */
"guest_gdtr:\n"
"	.word	guest_gdtr - guest_gdt - 1\n"
"	.long	guest_gdt - guest_start + " S(GPA_CODE) "\n"
"guest_end:\n"
"	.previous\n"
);

extern const uint8_t guest_gp[];

struct step {
	uint16_t	 port;
	uint32_t	 mask;
	uint32_t	 want;
	const char	*what;
};

static const struct step steps_probe[] = {
	{ P_RESET, CR0_BITS, CR0_PG | CR0_PE, "CR0 at the start" },
	{ 0 }
};

static const struct step steps_real[] = {
	{ P_RESET, CR0_BITS, CACHE_BITS, "CR0 after reset" },
	{ P_ON, CR0_BITS, 0, "caches on, without NE" },
	{ P_OFF, CR0_BITS, CR0_CD, "caches off" },
	{ P_OFF2, CR0_BITS, CR0_CD, "caches still off" },
	{ P_ON2, CR0_BITS, 0, "caches on" },
	{ P_GP, CR0_BITS, 0, "NW without CD raises #GP" },
	{ P_PROT, CR0_BITS, CR0_CD | CR0_PE, "PE and CD set together" },
	{ P_LONG, CR0_BITS, CR0_PG | CR0_PE, "PG set, CD cleared together" },
	{ P_LMA_ON, EFER_BITS, EFER_BITS, "EFER in long mode" },
	{ P_LONG_OFF, CR0_BITS, CR0_CD | CR0_PG | CR0_PE,
	    "caches off in long mode" },
	{ P_LEFT, CR0_BITS, CR0_PE, "PG and CD cleared together" },
	{ P_LMA_OFF, EFER_BITS, EFER_LME, "EFER after long mode" },
	{ P_LEFT2, CR0_BITS, CR0_CD | CR0_PE, "PG cleared, CD set together" },
	{ P_LMA_OFF2, EFER_BITS, EFER_LME, "EFER after long mode" },
	{ P_DONE, 0, 0, "done" },
	{ 0 }
};

static const struct step steps_long[] = {
	{ P_RESET, CR0_BITS, CACHE_BITS | CR0_PG | CR0_PE,
	    "CR0 at the start" },
	{ P_ON, CR0_BITS, CR0_PG | CR0_PE, "caches on" },
	{ P_OFF, CR0_BITS, CR0_CD | CR0_PG | CR0_PE,
	    "caches off, without NE" },
	{ P_OFF2, CR0_BITS, CR0_CD | CR0_PG | CR0_PE, "caches still off" },
	{ P_ON2, CR0_BITS, CR0_PG | CR0_PE, "caches on" },
	{ P_DONE, 0, 0, "done" },
	{ 0 }
};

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

/* From vmd(8)'s vcpu_init_flat64.  run() adds CD and NW. */
static const struct vcpu_reg_state init_long = {
	.vrs_gprs[VCPU_REGS_RFLAGS] = 0x2,
	.vrs_gprs[VCPU_REGS_RSP] = GPA_STACK,
	.vrs_crs[VCPU_REGS_CR0] = CR0_ET | CR0_PE | CR0_PG,
	.vrs_crs[VCPU_REGS_CR3] = GPA_PML4,
	.vrs_crs[VCPU_REGS_CR4] = CR4_PAE | CR4_PSE,
	.vrs_sregs[VCPU_REGS_CS] = { 0x8, 0xFFFFFFFF, 0xA09B, 0x0},
	.vrs_sregs[VCPU_REGS_DS] = { 0x10, 0xFFFFFFFF, 0xC093, 0x0},
	.vrs_sregs[VCPU_REGS_ES] = { 0x10, 0xFFFFFFFF, 0xC093, 0x0},
	.vrs_sregs[VCPU_REGS_FS] = { 0x10, 0xFFFFFFFF, 0xC093, 0x0},
	.vrs_sregs[VCPU_REGS_GS] = { 0x10, 0xFFFFFFFF, 0xC093, 0x0},
	.vrs_sregs[VCPU_REGS_SS] = { 0x10, 0xFFFFFFFF, 0xC093, 0x0},
	.vrs_gdtr = { 0x0, 0xFFFF, 0x0, 0x0},
	.vrs_idtr = { 0x0, 0xFFFF, 0x0, 0x0},
	.vrs_sregs[VCPU_REGS_LDTR] = { 0x0, 0xFFFF, 0x0082, 0x0},
	.vrs_sregs[VCPU_REGS_TR] = { 0x0, 0xFFFF, 0x008B, 0x0},
	.vrs_msrs[VCPU_REGS_EFER] = EFER_LME | EFER_LMA,
	.vrs_drs[VCPU_REGS_DR6] = 0xFFFF0FF0,
	.vrs_drs[VCPU_REGS_DR7] = 0x400,
	.vrs_crs[VCPU_REGS_XCR0] = XFEATURE_X87,
};

static sigjmp_buf	umip_jmp;
static int		host_readable = 1;

static void
umip(int sig __unused)
{
	siglongjmp(umip_jmp, 1);
}

static uint64_t
host_cr0(void)
{
	uint64_t cr0;

	__asm__ volatile("smsw %0" : "=r" (cr0));
	return (cr0);
}

static void
probe_host_cr0(void)
{
	struct sigaction sa, segv, bus, ill;
	uint64_t cr0 = 0;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = umip;
	sigaction(SIGSEGV, &sa, &segv);
	sigaction(SIGBUS, &sa, &bus);
	sigaction(SIGILL, &sa, &ill);
	if (sigsetjmp(umip_jmp, 1) == 0)
		cr0 = host_cr0();
	sigaction(SIGSEGV, &segv, NULL);
	sigaction(SIGBUS, &bus, NULL);
	sigaction(SIGILL, &ill, NULL);

	/* The upper half is not guaranteed, but a host always has PG set. */
	if ((cr0 & (CR0_PG | CR0_PE)) != (CR0_PG | CR0_PE)) {
		host_readable = 0;
		printf("CR0 of the host is not readable here, not checked\n");
		return;
	}
	printf("%-28s host 0x%08x\n", "before any guest", (uint32_t)cr0);
	if (cr0 & CACHE_BITS)
		errx(1, "the caches of this CPU are off already");
}

/* Read the registers through the ioctl, check them and write them back. */
static int
round_trip(int vm_fd, uint32_t want)
{
	struct vm_rwregs_params rw;
	uint64_t cr0;

	memset(&rw, 0, sizeof(rw));
	rw.vrwp_mask = VM_RWREGS_CRS;
	if (ioctl(vm_fd, VMM_IOC_READREGS, &rw) == -1) {
		warn("VMM_IOC_READREGS");
		return (1);
	}
	cr0 = rw.vrwp_regs.vrs_crs[VCPU_REGS_CR0];
	if ((cr0 & CR0_BITS) != want) {
		warnx("VMM_IOC_READREGS: CR0 0x%llx, expected 0x%x",
		    (unsigned long long)cr0, want);
		return (1);
	}
	if (ioctl(vm_fd, VMM_IOC_WRITEREGS, &rw) == -1) {
		warn("VMM_IOC_WRITEREGS");
		return (1);
	}
	return (0);
}

static int
run(const char *name, const struct vcpu_reg_state *init, uint64_t cache_bits,
    uint64_t rip, const struct step *step)
{
	struct vm_create_params vcp;
	struct vm_sharemem_params vsp;
	struct vm_resetcpu_params vresetp;
	struct vm_run_params vrunp;
	struct vm_exit *exit;
	uint64_t cr0, *pt;
	uint32_t got, vmm_cr0;
	uint16_t *ivt;
	uint8_t *mem;
	int fd, vm_fd, failed = 0;

	printf("== %s\n", name);

	if ((fd = open(VMM_NODE, O_RDWR)) == -1)
		err(1, "open %s", VMM_NODE);

	memset(&vcp, 0, sizeof(vcp));
	strlcpy(vcp.vcp_name, "regress-cr0", sizeof(vcp.vcp_name));
	vcp.vcp_ncpus = 1;
	vcp.vcp_nmemranges = 1;
	vcp.vcp_memranges[0].vmr_gpa = 0;
	vcp.vcp_memranges[0].vmr_size = MEM_SIZE;
	if (ioctl(fd, VMM_IOC_CREATE, &vcp) == -1)
		err(1, "VMM_IOC_CREATE");
	vm_fd = vcp.vcp_fd;

	memset(&vsp, 0, sizeof(vsp));
	if (ioctl(vm_fd, VMM_IOC_SHAREMEM, &vsp) == -1)
		err(1, "VMM_IOC_SHAREMEM");
	mem = (uint8_t *)vsp.vsp_va[0];

	/* Code, a #GP handler for real mode, and 2 MB mapped 1:1. */
	memcpy(mem + GPA_CODE, guest_start, guest_end - guest_start);
	ivt = (uint16_t *)mem;
	ivt[VMM_EX_GP * 2] = guest_gp - guest_start + GPA_CODE;
	ivt[VMM_EX_GP * 2 + 1] = 0;
	pt = (uint64_t *)(mem + GPA_PML4);
	pt[0] = GPA_PDPT | PG_V | PG_RW;
	pt = (uint64_t *)(mem + GPA_PDPT);
	pt[0] = GPA_PD | PG_V | PG_RW;
	pt = (uint64_t *)(mem + GPA_PD);
	pt[0] = 0 | PG_V | PG_RW | PG_PS;

	memset(&vresetp, 0, sizeof(vresetp));
	memcpy(&vresetp.vrp_init_state, init, sizeof(*init));
	vresetp.vrp_init_state.vrs_gprs[VCPU_REGS_RIP] = rip;
	vresetp.vrp_init_state.vrs_crs[VCPU_REGS_CR0] |= cache_bits;
	if (ioctl(vm_fd, VMM_IOC_RESETCPU, &vresetp) == -1) {
		if (errno != EOPNOTSUPP)
			err(1, "VMM_IOC_RESETCPU");
		printf("not possible on this CPU, left out\n");
		close(vm_fd);
		close(fd);
		return (0);
	}

	if ((exit = calloc(1, sizeof(*exit))) == NULL)
		err(1, NULL);
	memset(&vrunp, 0, sizeof(vrunp));
	vrunp.vrp_exit = exit;
	vrunp.vrp_irqready = 1;

	while (step->what != NULL) {
		if (ioctl(vm_fd, VMM_IOC_RUN, &vrunp) == -1) {
			warn("VMM_IOC_RUN");
			failed = 1;
			break;
		}
		cr0 = host_readable ? host_cr0() : 0;

		if (vrunp.vrp_exit_reason == VM_EXIT_NONE)
			continue;
		if ((vrunp.vrp_exit_reason != VMX_EXIT_IO &&
		    vrunp.vrp_exit_reason != SVM_VMEXIT_IOIO) ||
		    exit->vei.vei_port != step->port) {
			warnx("%s: unexpected exit 0x%04x, port 0x%02x, "
			    "rip 0x%llx", step->what, vrunp.vrp_exit_reason,
			    exit->vei.vei_port, (unsigned long long)
			    exit->vrs.vrs_gprs[VCPU_REGS_RIP]);
			failed = 1;
			break;
		}

		got = exit->vrs.vrs_gprs[VCPU_REGS_RAX];
		vmm_cr0 = exit->vrs.vrs_crs[VCPU_REGS_CR0];
		printf("%-28s guest 0x%08x vmm 0x%08x", step->what, got,
		    vmm_cr0);
		if (host_readable)
			printf(" host 0x%08x", (uint32_t)cr0);
		printf("\n");

		if ((got & step->mask) != step->want) {
			warnx("%s: the guest has 0x%x, expected 0x%x",
			    step->what, got & step->mask, step->want);
			failed = 1;
		}
		if (step->mask == CR0_BITS &&
		    (vmm_cr0 & CR0_BITS) != step->want) {
			warnx("%s: vmm(4) reports 0x%x, expected 0x%x",
			    step->what, vmm_cr0 & (uint32_t)CR0_BITS,
			    step->want);
			failed = 1;
		}
		if (cr0 & CACHE_BITS) {
			warnx("%s: THE CACHES OF THE HOST CPU ARE OFF",
			    step->what);
			failed = 1;
		}
		/* Nothing has written CR0 yet.  Do not let it happen. */
		if (step->port == P_RESET && failed) {
			warnx("stopping before the guest changes CR0");
			break;
		}
		if (step->port == P_OFF && round_trip(vm_fd, step->want))
			failed = 1;
		exit->vrs.vrs_gprs[VCPU_REGS_RIP] += exit->vei.vei_insn_len;
		step++;
	}

	free(exit);
	close(vm_fd);
	close(fd);

	return (failed);
}

int
main(void)
{
	uint64_t long_rip = guest_long - guest_start + GPA_CODE;

	setvbuf(stdout, NULL, _IOLBF, 0);
	probe_host_cr0();

	/* In this order: the first two do no harm on a defective kernel. */
	if (run("start with CD and NW clear", &init_long, 0, long_rip,
	    steps_probe) ||
	    run("start with CD and NW set, long mode", &init_long, CACHE_BITS,
	    long_rip, steps_long) ||
	    run("start with CD and NW set, real mode", &init_real, CACHE_BITS,
	    GPA_CODE, steps_real))
		return (1);

	return (0);
}
