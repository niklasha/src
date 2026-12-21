/*	$OpenBSD$	*/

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
 * A tap(4) keeps its addresses and its switch membership when the vmd
 * that configured it exits, and the next vmd may give it to another VM.
 * Check that vm_priv_ifconfig() and the priv process clean that up.
 * The two cases seen on a real host after a vmd restart:
 * - a VM's local interface got a tap that was still a port of a switch
 *   from the last run; a switch port cannot have an address (EBUSY),
 *   so the VM's local address was never set;
 * - another tap still held the local address a VM was about to get,
 *   so adding it to the VM's tap failed.
 * Also: stale local addresses on the VM's own tap go, other addresses
 * stay, and a tap still joins the switch it is configured for.
 *
 * Needs root; uses its own interfaces tap950, tap951, veb950, veb951.
 * The 100.64.250.0/23 addresses (vm ids 250 and 251) must not be in use
 * on the host: the test removes them from every tap(4).
 */

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>

#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <assert.h>
#include <err.h>
#include <ifaddrs.h>
#include <imsg.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "proc.h"
#include "vmd.h"

extern struct vmd *env;
int	priv_dispatch_parent(int, struct privsep_proc *, struct imsg *);

static struct imsgbuf tx, rx;
static unsigned int ndispatched;

/* Deliver what the parent sends to the priv process right away. */
int
__wrap_proc_compose(struct privsep *ps, enum privsep_procid id,
    uint32_t type, void *data, size_t len)
{
	struct privsep_proc	 p;
	struct imsg		 imsg;

	assert(id == PROC_PRIV);
	memset(&p, 0, sizeof(p));
	p.p_ps = ps;
	assert(imsg_compose(&tx, type, 0, 0, -1, data, len) == 1);
	assert(imsgbuf_flush(&tx) == 0);
	assert(imsgbuf_read(&rx) == 1);
	assert(imsgbuf_get(&rx, &imsg) > 0);
	assert(priv_dispatch_parent(-1, &p, &imsg) == 0);
	imsg_free(&imsg);
	ndispatched++;
	return (0);
}

static void
sh(const char *fmt, ...)
{
	char	cmd[256];
	va_list	ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	if (system(cmd) != 0)
		errx(1, "failed: %s", cmd);
}

static void
cleanup(void)
{
	system("ifconfig veb950 destroy 2>/dev/null; "
	    "ifconfig veb951 destroy 2>/dev/null; "
	    "ifconfig tap950 destroy 2>/dev/null; "
	    "ifconfig tap951 destroy 2>/dev/null");
}

static int
hasaddr(const char *ifname, const char *addr)
{
	struct ifaddrs		*ifap, *ifa;
	struct in_addr		 a;
	int			 found = 0;

	assert(inet_pton(AF_INET, addr, &a) == 1);
	if (getifaddrs(&ifap) == -1)
		err(1, "getifaddrs");
	for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL ||
		    ifa->ifa_addr->sa_family != AF_INET ||
		    strcmp(ifa->ifa_name, ifname) != 0)
			continue;
		if (((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr ==
		    a.s_addr)
			found = 1;
	}
	freeifaddrs(ifap);
	return (found);
}

static int
ismember(const char *bridge, const char *ifname)
{
	char	cmd[128];

	snprintf(cmd, sizeof(cmd),
	    "ifconfig %s | grep -q '^	%s flags='", bridge, ifname);
	return (system(cmd) == 0);
}

static void
check(int cond, const char *what)
{
	printf("%s: %s\n", cond ? "ok" : "FAIL", what);
	if (!cond)
		exit(1);
}

int
main(void)
{
	struct vmd		 vmd;
	struct privsep		 ps;
	struct switchlist	 sws;
	struct vmd_switch	 swa, swb;
	struct vmd_vm		 vm;
	int			 pair[2];

	if (geteuid() != 0) {
		printf("SKIPPED: needs root\n");
		return (0);
	}
	log_init(2, LOG_DAEMON);

	cleanup();
	atexit(cleanup);
	sh("ifconfig tap950 create && ifconfig tap951 create");
	sh("ifconfig veb950 create up && ifconfig veb951 create up");

	memset(&vmd, 0, sizeof(vmd));
	env = &vmd;
	assert(inet_pton(AF_INET, "100.64.0.0",
	    &env->vmd_cfg.cfg_localprefix.lp_in) == 1);
	assert(inet_pton(AF_INET, "255.192.0.0",
	    &env->vmd_cfg.cfg_localprefix.lp_mask) == 1);
	if ((env->vmd_sock_fd = socket(AF_INET, SOCK_DGRAM, 0)) == -1 ||
	    (env->vmd_sock_fd6 = socket(AF_INET6, SOCK_DGRAM, 0)) == -1)
		err(1, "socket");

	TAILQ_INIT(&sws);
	env->vmd_switches = &sws;
	memset(&swa, 0, sizeof(swa));
	swa.sw_name = "a";
	strlcpy(swa.sw_ifname, "veb950", sizeof(swa.sw_ifname));
	TAILQ_INSERT_TAIL(&sws, &swa, sw_entry);
	memset(&swb, 0, sizeof(swb));
	swb.sw_name = "b";
	strlcpy(swb.sw_ifname, "veb951", sizeof(swb.sw_ifname));
	TAILQ_INSERT_TAIL(&sws, &swb, sw_entry);

	memset(&ps, 0, sizeof(ps));
	ps.ps_env = env;
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	assert(imsgbuf_init(&tx, pair[0]) == 0);
	assert(imsgbuf_init(&rx, pair[1]) == 0);

	/*
	 * What an earlier vmd run left: tap950 has an old local address
	 * and is a port of switch "b"; tap951 holds the local address that
	 * interface 0 of vm 250 is going to get.  tap950 also has an
	 * address outside the local prefix, which is not vmd's to remove.
	 */
	sh("ifconfig tap950 inet 100.64.251.2/31");
	sh("ifconfig tap950 inet 192.0.2.1/24 alias");
	sh("ifconfig veb951 add tap950");
	sh("ifconfig tap951 inet 100.64.250.2/31");

	/* vm 250: if0 = local interface on tap950, if1 = tap951 in "a" */
	memset(&vm, 0, sizeof(vm));
	vm.vm_vmid = 250;
	strlcpy(vm.vm_params.vmc_name, "tapclean",
	    sizeof(vm.vm_params.vmc_name));
	vm.vm_ifs[0].vif_name = "tap950";
	vm.vm_ifs[0].vif_flags = VMIFF_UP;
	vm.vm_params.vmc_ifflags[0] = VMIFF_LOCAL;
	vm.vm_ifs[1].vif_name = "tap951";
	vm.vm_ifs[1].vif_switch = "a";
	vm.vm_ifs[1].vif_flags = VMIFF_UP;

	assert(vm_priv_ifconfig(&ps, &vm) == 0);
	check(ndispatched > 0, "parent sent requests to priv");

	check(!ismember("veb951", "tap950"),
	    "local interface's tap left the stale switch");
	check(!hasaddr("tap950", "100.64.251.2"),
	    "stale local address removed from the VM's tap");
	check(hasaddr("tap950", "192.0.2.1"),
	    "non-local address on the VM's tap kept");
	check(!hasaddr("tap951", "100.64.250.2"),
	    "stale copy of the local address removed from another tap");
	check(hasaddr("tap950", "100.64.250.2"),
	    "local address added to the VM's tap");
	check(ismember("veb950", "tap951") && !ismember("veb951", "tap951"),
	    "switched interface's tap is a port of its switch only");

	/* Configuring the same VM again changes nothing. */
	assert(vm_priv_ifconfig(&ps, &vm) == 0);
	check(hasaddr("tap950", "100.64.250.2") &&
	    hasaddr("tap950", "192.0.2.1") && !ismember("veb951", "tap950") &&
	    ismember("veb950", "tap951") && !hasaddr("tap951", "100.64.250.2"),
	    "second run leaves the configuration as it is");

	imsgbuf_clear(&tx);
	imsgbuf_clear(&rx);
	return (0);
}
