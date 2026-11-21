/*	$OpenBSD$	*/

/*
 * Give vmd's DHCP server code, dhcp_request(), request frames whose option
 * area is laid out in different ways.  Every frame ends at the last byte of
 * a mapping that has an inaccessible page behind it, as a frame can end at
 * the last byte of a guest memory range, so an access beyond the frame is a
 * fault.  Of the reply, the DHCP message type is checked, and that it
 * answers this request (opcode, transaction, addresses); the link, IP and
 * UDP headers and the other options are not.
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/resource.h>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <arpa/inet.h>

#include <err.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dhcp.h"
#include "virtio.h"
#include "vmd.h"

#define HDRLEN		(ETHER_HDR_LEN + sizeof(struct ip) + \
			    sizeof(struct udphdr))
#define MINFRAME	(BOOTP_MIN_LEN + ETHER_HDR_LEN)	/* smallest accepted */
#define FIXEDLEN	offsetof(struct dhcp_packet, options)
/* Option bytes after the cookie in the smallest frame. */
#define MINOPTLEN	(MINFRAME - HDRLEN - FIXEDLEN - \
			    DHCP_OPTIONS_COOKIE_LEN)
#define LONGOPTS	480	/* more option bytes, for long options */

#define GUEST_ADDR	0x64400003	/* 100.64.0.3 */
#define HOST_ADDR	0x64400002	/* 100.64.0.2 */
#define OTHER_ADDR	0x0a000001	/* 10.0.0.1 */

/* An option the server does not use. */
#define DHO_IGNORED	DHO_DHCP_CLIENT_IDENTIFIER

static const uint8_t	 guest_mac[ETHER_ADDR_LEN] = { 0xfe, 0xe1, 0xba, 0xd0,
			    0x00, 0x01 };
static unsigned char	*guard;		/* the page behind the frame */
static size_t		 pagesize;

/* What dhcp.c needs from the rest of vmd. */
struct vmd_vm *
vm_getbyvmid(uint32_t id)
{
	return (NULL);
}

uint32_t
vm_priv_addr(struct local_prefix *lp, uint32_t vmid, int idx, int isvm)
{
	return (htonl(isvm ? GUEST_ADDR : HOST_ADDR));
}

static void
put(unsigned char *o, size_t off, uint8_t code, uint8_t len, const void *value,
    size_t valuelen)
{
	o[off] = code;
	o[off + 1] = len;
	memcpy(o + off + 2, value, valuelen);
}

static void
put_type(unsigned char *o, size_t off, uint8_t type)
{
	put(o, off, DHO_DHCP_MESSAGE_TYPE, 1, &type, 1);
}

static void
put_requested(unsigned char *o, size_t off, uint32_t addr)
{
	addr = htonl(addr);
	put(o, off, DHO_DHCP_REQUESTED_ADDRESS, sizeof(addr), &addr,
	    sizeof(addr));
}

/*
 * Each of these writes the options that follow the cookie.  The area is n
 * bytes long, ends with the frame and starts out as DHO_PAD.
 */

/* Terminated by DHO_END. */
static void
fill_end(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPDISCOVER);
	o[3] = DHO_END;
}

/* Padding up to the last byte, no DHO_END. */
static void
fill_pad(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPDISCOVER);
}

/* The last option ends with the frame, no DHO_END. */
static void
fill_exact(unsigned char *o, size_t n)
{
	put_type(o, n - 3, DHCPDISCOVER);
}

/* The same, with a long option that the server skips. */
static void
fill_exact_long(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPDISCOVER);
	o[3] = DHO_IGNORED;
	o[4] = n - 5;
	memset(o + 5, 0x55, n - 5);
}

/* An option code in the last byte: its length is not in the frame. */
static void
fill_cut_length(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPDISCOVER);
	o[n - 1] = DHO_IGNORED;
}

/* A requested address whose value is not in the frame: not an address. */
static void
fill_cut_value(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPREQUEST);
	o[n - 2] = DHO_DHCP_REQUESTED_ADDRESS;
	o[n - 1] = sizeof(struct in_addr);
}

/* A message type whose value is not in the frame: not a DHCP message. */
static void
fill_cut_type(unsigned char *o, size_t n)
{
	o[n - 2] = DHO_DHCP_MESSAGE_TYPE;
	o[n - 1] = 1;
}

/* A message type without a value in the last two bytes: not one. */
static void
fill_type_empty(unsigned char *o, size_t n)
{
	o[n - 2] = DHO_DHCP_MESSAGE_TYPE;
	o[n - 1] = 0;
}

/* A requested address of three bytes at the very end: not an address. */
static void
fill_addr_short(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPREQUEST);
	o[n - 5] = DHO_DHCP_REQUESTED_ADDRESS;
	o[n - 4] = 3;
	memset(o + n - 3, 0x0a, 3);
}

/* An option the server uses, behind one that it skips. */
static void
fill_after_skipped(unsigned char *o, size_t n)
{
	o[0] = DHO_IGNORED;
	o[1] = 2;
	put_type(o, 4, DHCPDISCOVER);
}

/*
 * Options behind DHO_END are not options.  The zero behind it is where a
 * walk that took DHO_END for an option would look for its length.
 */
static void
fill_after_end(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPDISCOVER);
	o[3] = DHO_END;
	o[4] = 0;
	put_type(o, 5, DHCPREQUEST);
	put_requested(o, 8, OTHER_ADDR);
}

/* Skipped options of 200 and of 255 bytes, then one the server uses. */
static void
fill_long_skipped(unsigned char *o, size_t n)
{
	o[0] = DHO_IGNORED;
	o[1] = 200;
	memset(o + 2, 0x55, 200);
	o[202] = DHO_IGNORED;
	o[203] = 255;
	memset(o + 204, 0x55, 255);
	put_type(o, 459, DHCPDISCOVER);
}

static void
fill_ack(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPREQUEST);
	put_requested(o, 3, GUEST_ADDR);
	o[9] = DHO_END;
}

static void
fill_nak(unsigned char *o, size_t n)
{
	put_type(o, 0, DHCPREQUEST);
	put_requested(o, 3, OTHER_ADDR);
	o[9] = DHO_END;
}

static const struct test {
	const char	*name;
	void		(*fill)(unsigned char *, size_t);
	size_t		 optlen;	/* option bytes after the cookie */
	int		 type;	/* message type in the reply, 0 if none */
} tests[] = {
	{ "end",		fill_end,		MINOPTLEN, DHCPOFFER },
	{ "pad",		fill_pad,		MINOPTLEN, DHCPOFFER },
	{ "exact",		fill_exact,		MINOPTLEN, DHCPOFFER },
	{ "exact-long",		fill_exact_long,	MINOPTLEN, DHCPOFFER },
	{ "cut-length",		fill_cut_length,	MINOPTLEN, DHCPOFFER },
	{ "cut-value",		fill_cut_value,		MINOPTLEN, DHCPACK },
	{ "cut-type",		fill_cut_type,		MINOPTLEN, 0 },
	{ "type-empty",		fill_type_empty,	MINOPTLEN, 0 },
	{ "addr-short",		fill_addr_short,	MINOPTLEN, DHCPACK },
	{ "after-skipped",	fill_after_skipped,	MINOPTLEN, DHCPOFFER },
	{ "after-end",		fill_after_end,		MINOPTLEN, DHCPOFFER },
	{ "long-skipped",	fill_long_skipped,	LONGOPTS, DHCPOFFER },
	{ "ack",		fill_ack,		MINOPTLEN, DHCPACK },
	{ "nak",		fill_nak,		MINOPTLEN, DHCPNAK },
};

static void
fault(int sig, siginfo_t *si, void *ctx)
{
	static const char msg[] =
	    "options: access beyond the end of the frame\n";
	unsigned char *addr = si->si_addr;

	if (addr >= guard && addr < guard + pagesize) {
		write(STDERR_FILENO, msg, sizeof(msg) - 1);
		_exit(1);
	}
	/* Not ours: take the default action when the access is retried. */
	signal(sig, SIG_DFL);
}

/* Returns the DHCP message type of a reply, 0 if it has none. */
static int
reply_type(const unsigned char *reply, size_t len, uint32_t xid)
{
	struct dhcp_packet resp;
	const unsigned char *o, *e;

	if (len < HDRLEN + FIXEDLEN + DHCP_OPTIONS_COOKIE_LEN)
		errx(1, "reply of %zu bytes is too short", len);
	memcpy(&resp, reply + HDRLEN, FIXEDLEN);
	if (resp.op != BOOTREPLY || resp.xid != xid ||
	    resp.yiaddr.s_addr != htonl(GUEST_ADDR) ||
	    resp.siaddr.s_addr != htonl(HOST_ADDR))
		errx(1, "reply does not answer the request");
	o = reply + HDRLEN + FIXEDLEN;
	e = reply + len;
	if (memcmp(o, DHCP_OPTIONS_COOKIE, DHCP_OPTIONS_COOKIE_LEN) != 0)
		errx(1, "reply has no option cookie");
	o += DHCP_OPTIONS_COOKIE_LEN;
	while (o < e && *o != DHO_END) {
		if (*o == DHO_PAD) {
			o++;
			continue;
		}
		if (e - o < 2 || e - o < 2 + o[1])
			errx(1, "reply options are malformed");
		if (*o == DHO_DHCP_MESSAGE_TYPE && o[1] == 1)
			return (o[2]);
		o += 2 + o[1];
	}
	return (0);
}

static void
run(const struct test *t)
{
	struct virtio_dev dev;
	struct packet_ctx pc;
	struct dhcp_packet req;
	struct sigaction sa;
	unsigned char *map, *frame;
	char *reply = NULL;
	size_t bodylen, framelen;
	ssize_t off, n;
	int type;

	pagesize = getpagesize();
	map = mmap(NULL, 2 * pagesize, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (map == MAP_FAILED)
		err(1, "mmap");
	guard = map + pagesize;
	if (mprotect(guard, pagesize, PROT_NONE) == -1)
		err(1, "mprotect");
	bodylen = FIXEDLEN + DHCP_OPTIONS_COOKIE_LEN + t->optlen;
	framelen = HDRLEN + bodylen;
	frame = guard - framelen;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = fault;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGSEGV, &sa, NULL) == -1 ||
	    sigaction(SIGBUS, &sa, NULL) == -1)
		err(1, "sigaction");

	memset(&dev, 0, sizeof(dev));
	dev.dev_type = VMD_DEVTYPE_NET;
	memcpy(dev.vionet.mac, guest_mac, sizeof(dev.vionet.mac));

	memset(&req, 0, sizeof(req));
	req.op = BOOTREQUEST;
	req.htype = HTYPE_ETHER;
	req.hlen = ETHER_ADDR_LEN;
	req.xid = htonl(0x20261121);
	memcpy(req.chaddr, guest_mac, ETHER_ADDR_LEN);
	memcpy(req.options, DHCP_OPTIONS_COOKIE, DHCP_OPTIONS_COOKIE_LEN);
	t->fill(req.options + DHCP_OPTIONS_COOKIE_LEN, t->optlen);

	memset(&pc, 0, sizeof(pc));
	memcpy(pc.pc_smac, guest_mac, ETHER_ADDR_LEN);
	memset(pc.pc_dmac, 0xff, ETHER_ADDR_LEN);
	ss2sin(&pc.pc_src)->sin_port = htons(CLIENT_PORT);
	ss2sin(&pc.pc_dst)->sin_addr.s_addr = htonl(INADDR_BROADCAST);
	ss2sin(&pc.pc_dst)->sin_port = htons(SERVER_PORT);
	if ((off = assemble_hw_header(frame, framelen, 0, &pc,
	    HTYPE_ETHER)) < 0 ||
	    (off = assemble_udp_ip_header(frame, framelen, off, &pc,
	    (unsigned char *)&req, bodylen)) < 0 || (size_t)off != HDRLEN)
		errx(1, "cannot build the request headers");
	memcpy(frame + off, &req, bodylen);

	n = dhcp_request(&dev, (char *)frame, framelen, &reply);
	if (n < 0 || reply == NULL)
		errx(1, "%s: the request was not answered", t->name);
	type = reply_type((unsigned char *)reply, n, req.xid);
	if (type != t->type)
		errx(1, "%s: reply has message type %d, expected %d", t->name,
		    type, t->type);
	free(reply);
}

int
main(int argc, char *argv[])
{
	struct rlimit nocore = { 0, 0 };
	size_t i;

	if (argc != 2)
		errx(1, "usage: options case");
	/* A fault that is not the one this test looks for leaves no core. */
	if (setrlimit(RLIMIT_CORE, &nocore) == -1)
		err(1, "setrlimit");
	for (i = 0; i < nitems(tests); i++) {
		if (strcmp(argv[1], tests[i].name) == 0) {
			run(&tests[i]);
			return (0);
		}
	}
	errx(1, "unknown case %s", argv[1]);
}
