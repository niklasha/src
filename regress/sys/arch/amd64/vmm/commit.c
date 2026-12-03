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
 * vmm(4) refuses to create a vm whose guest memory does not fit in the
 * host's RAM next to the guest memory of the vms that exist.
 *
 * What this test shows: that a refusal comes at all, that it comes with
 * ENOMEM, that an MMIO range is not counted, and that the count of
 * committed guest memory balances: a create that fails late and a vm that
 * is closed give back what they took, no more and no less.
 *
 * What it does not show: that the limit is where it should be.  It only
 * requires the refusal somewhere between 40% and 100% of the host's RAM, in
 * steps of an eighth, so a kernel that ignored the buffer cache floor, the
 * free target and the reserve altogether would pass.  It says nothing about
 * what a host does with guests that touch their memory up to the limit:
 * no guest memory is touched here and no vcpu runs, which is also why the
 * test cannot hang the host and needs next to no memory itself.
 *
 * It is not run by "make regress", only by "make run-regress-commit":
 * while it runs it holds the host at its limit, and a vm that vmd starts
 * or restarts in that time is refused and stays down.  Other vms on the
 * host count too and can make it fail with "refused too early".  Run it on
 * a host without vms.  Each create leaves an unused mapping of the vm's
 * memory in this process, several times the host's RAM of address space
 * by the end; no pages are behind it.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/sysctl.h>

#include <machine/vmmvar.h>

#include <dev/vmm/vmm.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define MIB		(1UL << 20)
#define GIB		(1024 * MIB)
#define VMM_NODE	"/dev/vmm"

#define NCHUNK		8	/* a vm gets 1/NCHUNK of the host's RAM */
#define MAXVMS		(2 * NCHUNK)

int	vmm_fd;

/*
 * Create a vm with one vcpu, 'ram' bytes of RAM at 0 and, if 'mmio' is not
 * zero, an MMIO range of that size behind it.  Returns the vm's file
 * descriptor, or -1 with errno set.
 */
static int
create(size_t ram, size_t mmio)
{
	struct vm_create_params	 vcp;

	memset(&vcp, 0, sizeof(vcp));
	strlcpy(vcp.vcp_name, "regress-commit", sizeof(vcp.vcp_name));
	vcp.vcp_ncpus = 1;
	vcp.vcp_nmemranges = 1;
	vcp.vcp_memranges[0].vmr_gpa = 0;
	vcp.vcp_memranges[0].vmr_size = ram;
	vcp.vcp_memranges[0].vmr_type = VM_MEM_RAM;
	if (mmio != 0) {
		vcp.vcp_nmemranges = 2;
		vcp.vcp_memranges[1].vmr_gpa = ram;
		vcp.vcp_memranges[1].vmr_size = mmio;
		vcp.vcp_memranges[1].vmr_type = VM_MEM_MMIO;
	}

	if (ioctl(vmm_fd, VMM_IOC_CREATE, &vcp) == -1)
		return (-1);
	return (vcp.vcp_fd);
}

int
main(int argc, char **argv)
{
	const int		 mib[2] = { CTL_HW, HW_PHYSMEM64 };
	struct rlimit		 rl, orl;
	int64_t			 physmem;
	size_t			 len, chunk, mmio;
	int			 fds[MAXVMS], fd, i, n;

	len = sizeof(physmem);
	if (sysctl(mib, 2, &physmem, &len, NULL, 0) == -1)
		err(1, "sysctl hw.physmem");

	/* The last guest physical address must be below 128 GB. */
	chunk = physmem / NCHUNK;
	if (chunk > 32 * GIB)
		chunk = 32 * GIB;
	chunk &= ~(MIB - 1);
	if (chunk == 0)
		errx(1, "host too small");
	printf("host has %lld MB, a vm gets %zu MB\n",
	    (long long)(physmem / MIB), chunk / MIB);

	/*
	 * A vm cannot have much more than this, and vmm(4) refuses below
	 * the host's RAM.  If all of our vms together stay below that, the
	 * limit may be out of reach and there is nothing to test.
	 */
	if ((uint64_t)MAXVMS * chunk <= (uint64_t)physmem) {
		printf("%d vms of %zu MB cannot reach the limit of a host "
		    "this large\nSKIPPED\n", MAXVMS, chunk / MIB);
		return (0);
	}

	vmm_fd = open(VMM_NODE, O_RDWR);
	if (vmm_fd == -1)
		err(1, "open %s", VMM_NODE);

	/*
	 * 1. An MMIO range has no memory behind it and must not count: a vm
	 * with little RAM and an MMIO range as large as the host's RAM is
	 * created.
	 */
	mmio = physmem & ~(MIB - 1);
	if (mmio > 64 * GIB)
		mmio = 64 * GIB;
	fd = create(MIB, mmio);
	if (fd == -1)
		err(1, "create of a vm with %zu MB of MMIO", mmio / MIB);
	close(fd);
	printf("MMIO range of %zu MB not counted\n", mmio / MIB);

	/*
	 * 2. A create that fails late gives its memory back: without room
	 * for the vm's file descriptor the create fails with EMFILE after
	 * the memory was counted.  Do it for twice the host's RAM.
	 */
	if (getrlimit(RLIMIT_NOFILE, &orl) == -1)
		err(1, "getrlimit");
	rl = orl;
	rl.rlim_cur = 0;
	if (setrlimit(RLIMIT_NOFILE, &rl) == -1)
		err(1, "setrlimit");
	for (i = 0; i < MAXVMS; i++) {
		fd = create(chunk, 0);
		if (fd != -1)
			errx(1, "create %d without file descriptors "
			    "succeeded", i);
		if (errno != EMFILE)
			err(1, "create %d without file descriptors: "
			    "expected EMFILE", i);
	}
	if (setrlimit(RLIMIT_NOFILE, &orl) == -1)
		err(1, "setrlimit");
	printf("%d failed creates of %zu MB each left nothing behind\n",
	    MAXVMS, chunk / MIB);

	/*
	 * 3. Create vms until vmm(4) refuses.  It must refuse before the
	 * guest memory exceeds the host's RAM, with ENOMEM, and not before
	 * 40% of the RAM would be exceeded (the limit is never below half
	 * of the pages uvm manages).
	 */
	for (n = 0; n < MAXVMS; n++) {
		fds[n] = create(chunk, 0);
		if (fds[n] == -1)
			break;
	}
	if (n == MAXVMS)
		errx(1, "%d vms with %zu MB in total were not refused",
		    n, n * chunk / MIB);
	if (errno != ENOMEM)
		err(1, "create of vm %d: expected ENOMEM", n);
	printf("vm %d refused: %zu MB committed, %zu MB more do not fit\n",
	    n, n * chunk / MIB, chunk / MIB);
	if ((n + 1) * chunk <= (uint64_t)physmem / 10 * 4)
		errx(1, "refused too early (are there other vms?)");
	if (n * chunk >= (uint64_t)physmem)
		errx(1, "refused too late");

	/* 4. The refusal stands, and counts nothing. */
	for (i = 0; i < 3; i++) {
		fd = create(chunk, 0);
		if (fd != -1)
			errx(1, "repeated create succeeded");
		if (errno != ENOMEM)
			err(1, "repeated create: expected ENOMEM");
	}

	/* 5. Closing a vm makes room for exactly one. */
	close(fds[n - 1]);
	fds[n - 1] = create(chunk, 0);
	if (fds[n - 1] == -1)
		err(1, "create after closing a vm");
	fd = create(chunk, 0);
	if (fd != -1)
		errx(1, "second create after closing one vm succeeded");
	if (errno != ENOMEM)
		err(1, "second create after closing one vm: expected ENOMEM");
	printf("closing a vm made room for one vm\n");

	/* 6. Closing all of them makes room for all of them. */
	for (i = 0; i < n; i++)
		close(fds[i]);
	for (i = 0; i < n; i++) {
		fds[i] = create(chunk, 0);
		if (fds[i] == -1)
			err(1, "create %d of %d after closing all vms", i, n);
	}
	fd = create(chunk, 0);
	if (fd != -1)
		errx(1, "create %d after closing all vms succeeded", n);
	if (errno != ENOMEM)
		err(1, "create %d after closing all vms: expected ENOMEM", n);
	for (i = 0; i < n; i++)
		close(fds[i]);
	printf("closing all vms made room for %d vms again\n", n);

	close(vmm_fd);
	return (0);
}
