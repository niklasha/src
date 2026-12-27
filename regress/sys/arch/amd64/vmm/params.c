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
 * vmm(4) must refuse bad parameters: unknown types of guest memory at
 * VMM_IOC_CREATE, values of XCR0 at VMM_IOC_WRITEREGS that the CPU would
 * refuse when the vcpu runs, and addresses of the paravirtual clock outside
 * the memory of the guest at VMM_IOC_WRITEVMPARAMS.  No guest runs here.
 */

#include <sys/types.h>
#include <sys/ioctl.h>

#include <machine/specialreg.h>
#include <machine/vmmvar.h>

#include <dev/pv/pvreg.h>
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
#define MEM_SIZE	(1UL << 20)

static int failed;

/* Create a vm with memory of the given types.  Returns its fd, or -1. */
static int
create(int fd, const int *types, size_t ntypes)
{
	struct vm_create_params vcp;
	size_t i;

	memset(&vcp, 0, sizeof(vcp));
	strlcpy(vcp.vcp_name, "regress-params", sizeof(vcp.vcp_name));
	vcp.vcp_ncpus = 1;
	vcp.vcp_nmemranges = ntypes;
	for (i = 0; i < ntypes; i++) {
		vcp.vcp_memranges[i].vmr_gpa = i * MEM_SIZE;
		vcp.vcp_memranges[i].vmr_size = MEM_SIZE;
		vcp.vcp_memranges[i].vmr_type = types[i];
	}
	if (ioctl(fd, VMM_IOC_CREATE, &vcp) == -1)
		return (-1);
	return (vcp.vcp_fd);
}

static void
bad_type(int fd, int type)
{
	int types[2] = { VM_MEM_RAM, type };
	int vm_fd;

	if ((vm_fd = create(fd, types, 2)) != -1) {
		warnx("memory type %d accepted", type);
		failed = 1;
		close(vm_fd);
	} else if (errno != EINVAL) {
		warn("memory type %d", type);
		failed = 1;
	} else
		printf("memory type %d refused\n", type);
}

static void
xcr0(int vm_fd, uint64_t val, int expected)
{
	struct vm_rwregs_params rw;
	uint64_t before, after;
	int error = 0;

	memset(&rw, 0, sizeof(rw));
	rw.vrwp_mask = VM_RWREGS_CRS;
	if (ioctl(vm_fd, VMM_IOC_READREGS, &rw) == -1)
		err(1, "VMM_IOC_READREGS");
	before = rw.vrwp_regs.vrs_crs[VCPU_REGS_XCR0];

	rw.vrwp_regs.vrs_crs[VCPU_REGS_XCR0] = val;
	if (ioctl(vm_fd, VMM_IOC_WRITEREGS, &rw) == -1)
		error = errno;

	memset(&rw, 0, sizeof(rw));
	rw.vrwp_mask = VM_RWREGS_CRS;
	if (ioctl(vm_fd, VMM_IOC_READREGS, &rw) == -1)
		err(1, "VMM_IOC_READREGS");
	after = rw.vrwp_regs.vrs_crs[VCPU_REGS_XCR0];

	printf("xcr0 0x%016llx: error %d, 0x%llx -> 0x%llx\n",
	    (unsigned long long)val, error, (unsigned long long)before,
	    (unsigned long long)after);
	if (error != expected || after != (expected ? before : val)) {
		warnx("xcr0 0x%llx: expected error %d",
		    (unsigned long long)val, expected);
		failed = 1;
	}
}

static void
xcr0_ignored(int vm_fd)
{
	struct vm_rwregs_params rw;

	memset(&rw, 0, sizeof(rw));
	rw.vrwp_mask = VM_RWREGS_CRS;
	if (ioctl(vm_fd, VMM_IOC_READREGS, &rw) == -1)
		err(1, "VMM_IOC_READREGS");
	rw.vrwp_regs.vrs_crs[VCPU_REGS_XCR0] = XFEATURE_X87;
	if (ioctl(vm_fd, VMM_IOC_WRITEREGS, &rw) == -1)
		err(1, "VMM_IOC_WRITEREGS");
	if (ioctl(vm_fd, VMM_IOC_READREGS, &rw) == -1)
		err(1, "VMM_IOC_READREGS");
	printf("xcr0 without XSAVE: 0x%llx\n", (unsigned long long)
	    rw.vrwp_regs.vrs_crs[VCPU_REGS_XCR0]);
	if (rw.vrwp_regs.vrs_crs[VCPU_REGS_XCR0] != 0) {
		warnx("xcr0 kept on a CPU without XSAVE");
		failed = 1;
	}
}

/* Set the address of the paravirtual clock from outside the guest. */
static void
pvclock(int vm_fd, paddr_t gpa, int expected)
{
	struct vm_rwvmparams_params vpp;
	int error = 0;

	memset(&vpp, 0, sizeof(vpp));
	vpp.vpp_mask = VM_RWVMPARAMS_PVCLOCK_SYSTEM_GPA;
	vpp.vpp_pvclock_system_gpa = gpa | PVCLOCK_SYSTEM_TIME_ENABLE;
	if (ioctl(vm_fd, VMM_IOC_WRITEVMPARAMS, &vpp) == -1)
		error = errno;
	printf("pvclock at 0x%lx: error %d\n", gpa, error);
	if (error != expected) {
		warnx("pvclock at 0x%lx: expected error %d", gpa, expected);
		failed = 1;
	}
}

int
main(int argc, char *argv[])
{
	const int good[3] = { VM_MEM_RAM, VM_MEM_RESERVED, VM_MEM_MMIO };
	uint32_t eax, ebx, ecx, edx;
	int fd, vm_fd;

	setvbuf(stdout, NULL, _IOLBF, 0);

	if ((fd = open(VMM_NODE, O_RDWR)) == -1)
		err(1, "open %s", VMM_NODE);

	bad_type(fd, VM_MEM_MMIO + 1);
	bad_type(fd, -1);
	if ((vm_fd = create(fd, good, 3)) == -1)
		err(1, "VMM_IOC_CREATE");

	CPUID(1, eax, ebx, ecx, edx);
	if (!(ecx & CPUIDECX_OSXSAVE)) {
		/* The guest has no xcr0, whatever we ask for. */
		xcr0(vm_fd, 0, 0);
		xcr0_ignored(vm_fd);
	} else {
		xcr0(vm_fd, XFEATURE_X87, 0);
		xcr0(vm_fd, XFEATURE_X87 | XFEATURE_SSE, 0);
		xcr0(vm_fd, 0, EINVAL);
		xcr0(vm_fd, XFEATURE_SSE, EINVAL);
		xcr0(vm_fd, XFEATURE_X87 | XFEATURE_AVX, EINVAL);
		xcr0(vm_fd, 1ULL << 62 | XFEATURE_X87, EINVAL);
	}

	/* The clock takes 32 bytes, which must be memory of the guest. */
	pvclock(vm_fd, 0, 0);
	pvclock(vm_fd, MEM_SIZE - 32, 0);
	pvclock(vm_fd, 2 * MEM_SIZE - 32, 0);
	pvclock(vm_fd, 2 * MEM_SIZE, EINVAL);	/* MMIO */
	pvclock(vm_fd, 3 * MEM_SIZE, EINVAL);
	pvclock(vm_fd, 0xff0, EINVAL);		/* crosses a page */

	close(vm_fd);
	close(fd);
	return (failed);
}
