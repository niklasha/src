/*	$OpenBSD: sync.c,v 1.26 2025/06/04 21:16:25 dlg Exp $	*/

/*
 * Copyright (c) 2008 Bob Beck <beck@openbsd.org>
 * Copyright (c) 2006, 2007 Reyk Floeter <reyk@openbsd.org>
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

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/queue.h>
#include <sys/socket.h>

#include <net/if.h>

#include <arpa/inet.h>

#include <netinet/in.h>

#include <openssl/hmac.h>

#include <endian.h>
#include <errno.h>
#include <netdb.h>
#include <sha1.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "dhcp.h"
#include "tree.h"
#include "dhcpd.h"
#include "log.h"
#include "bind.h"
#include "bound.h"
#include "sync.h"

int sync_debug;

u_int32_t sync_counter;
int syncfd = -1;
int sendmcast;

struct sockaddr_in sync_in;
struct sockaddr_in sync_out;
static char *sync_key;

/* The message that is being made. */
static u_int8_t	 sync_buf[DHCP_SYNC_MAXSIZE];
static size_t	 sync_len;

struct sync_host {
	LIST_ENTRY(sync_host)	h_entry;

	char			*h_name;
	struct sockaddr_in	sh_addr;
	time_t			h_failed;
};
LIST_HEAD(synchosts, sync_host) sync_hosts = LIST_HEAD_INITIALIZER(sync_hosts);

static int	 sync_complain(time_t *);
static int	 sync_num(u_int64_t, int64_t *);
static int	 sync_recv_hello(const u_int8_t *, size_t, struct in_addr);
static int	 sync_recv_server(const u_int8_t *, size_t, int *);
static int	 sync_recv_binding(const u_int8_t *, size_t, int);
static void	 sync_sendto(struct sockaddr_in *, const char *, time_t *);
static void	 sync_add(const void *, size_t);
void	 sync_recv(struct protocol *);

int
sync_addhost(const char *name, u_short port)
{
	struct addrinfo hints, *res, *res0;
	struct sync_host *shost;
	struct sockaddr_in *addr = NULL;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = PF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(name, NULL, &hints, &res0) != 0)
		return (EINVAL);
	for (res = res0; res != NULL; res = res->ai_next) {
		if (addr == NULL && res->ai_family == AF_INET) {
			addr = (struct sockaddr_in *)res->ai_addr;
			break;
		}
	}
	if (addr == NULL) {
		freeaddrinfo(res0);
		return (EINVAL);
	}
	if ((shost = (struct sync_host *)
	    calloc(1, sizeof(struct sync_host))) == NULL) {
		freeaddrinfo(res0);
		return (ENOMEM);
	}
	shost->h_name = strdup(name);
	if (shost->h_name == NULL) {
		free(shost);
		freeaddrinfo(res0);
		return (ENOMEM);
	}

	shost->sh_addr.sin_family = AF_INET;
	shost->sh_addr.sin_port = htons(port);
	shost->sh_addr.sin_addr.s_addr = addr->sin_addr.s_addr;
	freeaddrinfo(res0);

	LIST_INSERT_HEAD(&sync_hosts, shost, h_entry);

	if (sync_debug)
		log_info("added dhcp sync host %s (address %s, port %d)\n",
		    shost->h_name, inet_ntoa(shost->sh_addr.sin_addr), port);

	return (0);
}

/* Returns the address that this server has for the other one in *me. */
int
sync_init(const char *iface, const char *baddr, u_short port,
    struct in_addr *me)
{
	int one = 1;
	u_int8_t ttl, loop = 0;
	struct ifreq ifr;
	struct ip_mreq mreq;
	struct sockaddr_in *addr;
	char ifnam[IFNAMSIZ], *ttlstr;
	const char *errstr;
	struct in_addr ina;

	if (iface != NULL)
		sendmcast++;

	memset(&ina, 0, sizeof(ina));
	if (baddr != NULL) {
		if (inet_pton(AF_INET, baddr, &ina) != 1) {
			ina.s_addr = htonl(INADDR_ANY);
			if (iface == NULL)
				iface = baddr;
			else if (iface != NULL && strcmp(baddr, iface) != 0) {
				log_warnx("multicast interface does not "
				    "match");
				return (-1);
			}
		}
	}

	sync_key = SHA1File(DHCP_SYNC_KEY, NULL);
	if (sync_key == NULL) {
		if (errno != ENOENT) {
			log_warn("failed to open sync key");
			return (-1);
		}
		/* Use empty key by default */
		sync_key = "";
	}

	syncfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (syncfd == -1)
		return (-1);

	if (setsockopt(syncfd, SOL_SOCKET, SO_REUSEADDR, &one,
	    sizeof(one)) == -1)
		goto fail;

	memset(&sync_out, 0, sizeof(sync_out));
	sync_out.sin_family = AF_INET;
	sync_out.sin_len = sizeof(sync_out);
	sync_out.sin_addr.s_addr = ina.s_addr;
	if (baddr == NULL && iface == NULL)
		sync_out.sin_port = 0;
	else
		sync_out.sin_port = htons(port);

	if (bind(syncfd, (struct sockaddr *)&sync_out, sizeof(sync_out)) == -1)
		goto fail;

	/* Register a unicast listener. */
	if (iface == NULL) {
		*me = ina;
		add_protocol("sync", syncfd, sync_recv, NULL);
		return (syncfd);
	}

	strlcpy(ifnam, iface, sizeof(ifnam));
	ttl = DHCP_SYNC_MCASTTTL;
	if ((ttlstr = strchr(ifnam, ':')) != NULL) {
		*ttlstr++ = '\0';
		ttl = (u_int8_t)strtonum(ttlstr, 1, UINT8_MAX, &errstr);
		if (errstr) {
			log_warnx("invalid multicast ttl %s: %s", ttlstr,
			    errstr);
			goto fail;
		}
	}

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifnam, sizeof(ifr.ifr_name));
	if (ioctl(syncfd, SIOCGIFADDR, &ifr) == -1)
		goto fail;

	memset(&sync_in, 0, sizeof(sync_in));
	addr = (struct sockaddr_in *)&ifr.ifr_addr;
	sync_in.sin_family = AF_INET;
	sync_in.sin_len = sizeof(sync_in);
	sync_in.sin_addr.s_addr = addr->sin_addr.s_addr;
	sync_in.sin_port = htons(port);
	*me = sync_in.sin_addr;

	memset(&mreq, 0, sizeof(mreq));
	sync_out.sin_addr.s_addr = inet_addr(DHCP_SYNC_MCASTADDR);
	mreq.imr_multiaddr.s_addr = inet_addr(DHCP_SYNC_MCASTADDR);
	mreq.imr_interface.s_addr = sync_in.sin_addr.s_addr;

	if (setsockopt(syncfd, IPPROTO_IP,
	    IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == -1) {
		log_warn("failed to add multicast membership to %s",
		    DHCP_SYNC_MCASTADDR);
		goto fail;
	}
	if (setsockopt(syncfd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl,
	    sizeof(ttl)) == -1) {
		log_warn("failed to set multicast ttl to %u", ttl);
		setsockopt(syncfd, IPPROTO_IP,
		    IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
		goto fail;
	}

	/*
	 * Send on the sync interface.  Without this the kernel routes the
	 * group address, and the default 224/4 reject route to lo0 drops
	 * every message without an error.
	 */
	if (setsockopt(syncfd, IPPROTO_IP, IP_MULTICAST_IF,
	    &sync_in.sin_addr, sizeof(sync_in.sin_addr)) == -1) {
		log_warn("failed to set multicast interface %s", ifnam);
		setsockopt(syncfd, IPPROTO_IP,
		    IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
		goto fail;
	}

	/* I know what I have sent. */
	(void)setsockopt(syncfd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop,
	    sizeof(loop));

	if (sync_debug)
		log_debug("using multicast dhcp sync %smode "
		    "(ttl %u, group %s, port %d)\n",
		    sendmcast ? "" : "receive ",
		    ttl, inet_ntoa(sync_out.sin_addr), port);

	add_protocol("sync", syncfd, sync_recv, NULL);

	return (syncfd);

 fail:
	close(syncfd);
	return (-1);
}

/* A reason to complain, but not every time. */
static int
sync_complain(time_t *last)
{
	if (*last != 0 && cur_time >= *last && cur_time - *last < 600)
		return (0);
	*last = cur_time;
	return (1);
}

/* No number is as large as that. */
static int
sync_num(u_int64_t net, int64_t *v)
{
	u_int64_t n = betoh64(net);

	if (n > INT64_MAX / 4)
		return (0);
	*v = n;
	return (1);
}

static int
sync_recv_hello(const u_int8_t *p, size_t len, struct in_addr from)
{
	struct dhcp_synctlv_hello sl;
	struct bind_hello h;

	if (len < sizeof(sl))
		return (0);
	memcpy(&sl, p, sizeof(sl));
	memset(&h, 0, sizeof(h));
	h.half = sl.sl_half;
	h.flags = sl.sl_flags;
	h.from = betoh64(sl.sl_from);
	h.run = betoh64(sl.sl_run);
	h.to = betoh64(sl.sl_to);
	h.to_run = betoh64(sl.sl_to_run);
	h.peer = betoh64(sl.sl_peer);
	if (h.half > BIND_NOHALF || !sync_num(sl.sl_serial, &h.serial) ||
	    !sync_num(sl.sl_x, &h.x) || !sync_num(sl.sl_echo, &h.echo) ||
	    !sync_num(sl.sl_seen, &h.seen))
		return (0);
	bound_hello(&h, from);
	return (1);
}

static int
sync_recv_server(const u_int8_t *p, size_t len, int *server)
{
	struct dhcp_synctlv_server sv;
	int64_t serial;

	if (len < sizeof(sv))
		return (0);
	memcpy(&sv, p, sizeof(sv));
	if (!sync_num(sv.sv_serial, &serial))
		return (0);
	*server = bound_server(betoh64(sv.sv_from), betoh64(sv.sv_run),
	    serial);
	return (1);
}

static int
sync_recv_binding(const u_int8_t *p, size_t len, int server)
{
	struct dhcp_synctlv_binding sb;
	struct binding b;
	char name[256];

	if (len < sizeof(sb))
		return (0);
	memcpy(&sb, p, sizeof(sb));
	p += sizeof(sb);
	len -= sizeof(sb);
	memset(&b, 0, sizeof(b));
	if (sb.sb_hlen > sizeof(b.cli.haddr) || sb.sb_idlen > len ||
	    len - sb.sb_idlen >= sizeof(name) ||
	    !sync_num(sb.sb_ver, &b.ver) || !sync_num(sb.sb_end, &b.end) ||
	    !sync_num(sb.sb_starts, &b.starts) ||
	    !sync_num(sb.sb_avoid, &b.avoid))
		return (0);
	if (b.ver != BIND_NEVER && b.ver != BIND_CLASH) {
		b.cli.htype = sb.sb_htype;
		b.cli.hlen = sb.sb_hlen;
		memcpy(b.cli.haddr, sb.sb_haddr, sb.sb_hlen);
		b.cli.idlen = sb.sb_idlen;
		memcpy(b.cli.id, p, sb.sb_idlen);
		bind_name(&b.cli);
	}
	memcpy(name, p + sb.sb_idlen, len - sb.sb_idlen);
	name[len - sb.sb_idlen] = '\0';
	bound_binding(server, ntohl(sb.sb_addr), &b, name, sb.sb_want);
	return (1);
}

void
sync_recv(struct protocol *protocol)
{
	static time_t old, bad;
	struct dhcp_synchdr *hdr;
	struct sockaddr_in addr;
	struct dhcp_synctlv_hdr tlv;
	u_int8_t buf[DHCP_SYNC_MAXSIZE];
	u_int8_t hmac[2][DHCP_SYNC_HMAC_LEN];
	u_int8_t *p;
	socklen_t addr_len;
	ssize_t len;
	size_t left, tlen;
	u_int hmac_len;
	int ok = 1, server = 0;

	memset(&addr, 0, sizeof(addr));
	memset(buf, 0, sizeof(buf));

	addr_len = sizeof(addr);
	if ((len = recvfrom(syncfd, buf, sizeof(buf), 0,
	    (struct sockaddr *)&addr, &addr_len)) < 1)
		return;

	/* Ignore invalid or truncated packets */
	hdr = (struct dhcp_synchdr *)buf;
	if (len < sizeof(struct dhcp_synchdr) || hdr->sh_af != AF_INET ||
	    len < ntohs(hdr->sh_length) ||
	    ntohs(hdr->sh_length) < sizeof(struct dhcp_synchdr))
		goto trunc;
	if (hdr->sh_version != DHCP_SYNC_VERSION) {
		if (sync_complain(&old))
			log_warnx("%s runs another version of dhcpd, the "
			    "leases can not be shared until both run the "
			    "same, see dhcpd(8)",
			    inet_ntoa(addr.sin_addr));
		return;
	}
	len = ntohs(hdr->sh_length);

	/* Compute and validate HMAC */
	memcpy(hmac[0], hdr->sh_hmac, DHCP_SYNC_HMAC_LEN);
	explicit_bzero(hdr->sh_hmac, DHCP_SYNC_HMAC_LEN);
	if (HMAC(EVP_sha1(), sync_key, strlen(sync_key), buf, len,
	    hmac[1], &hmac_len) == NULL ||
	    timingsafe_bcmp(hmac[0], hmac[1], DHCP_SYNC_HMAC_LEN) != 0) {
		if (sync_complain(&bad))
			log_warnx("a message from %s was not made with the "
			    "key in %s", inet_ntoa(addr.sin_addr),
			    DHCP_SYNC_KEY);
		return;
	}

	if (sync_debug)
		log_info("%s(sync): received packet of %d bytes\n",
		    inet_ntoa(addr.sin_addr), (int)len);

	p = buf + sizeof(*hdr);
	for (left = len - sizeof(*hdr); ok && left >= sizeof(tlv);
	    left -= tlen) {
		memcpy(&tlv, p, sizeof(tlv));
		tlen = ntohs(tlv.st_length);
		if (tlen < sizeof(tlv) || tlen > left) {
			ok = 0;
			break;
		}
		switch (ntohs(tlv.st_type)) {
		case DHCP_SYNC_END:
			goto done;
		case DHCP_SYNC_HELLO:
			ok = sync_recv_hello(p, tlen, addr.sin_addr);
			break;
		case DHCP_SYNC_SERVER:
			ok = sync_recv_server(p, tlen, &server);
			break;
		case DHCP_SYNC_BINDING:
			if (server != 0)
				ok = sync_recv_binding(p, tlen, server);
			break;
		}
		p += tlen;
	}
 done:
	bound_flush();
	if (ok)
		return;
 trunc:
	if (sync_debug)
		log_info("%s(sync): truncated or invalid packet\n",
		    inet_ntoa(addr.sin_addr));
}

/* "failed" is when it has been logged that nothing can be sent there. */
static void
sync_sendto(struct sockaddr_in *sin, const char *name, time_t *failed)
{
	if (sync_debug)
		log_info("sending sync message to %s (%s)\n", name,
		    inet_ntoa(sin->sin_addr));
	if (sendto(syncfd, sync_buf, sync_len, 0, (struct sockaddr *)sin,
	    sizeof(*sin)) == -1 && sync_complain(failed))
		log_warn("sending a sync message to %s failed", name);
}

static void
sync_add(const void *p, size_t len)
{
	memcpy(sync_buf + sync_len, p, len);
	sync_len += len;
}

/* Send what has been put into the buffer. */
void
sync_flush(void)
{
	static time_t failed;
	struct sync_host *shost;
	struct dhcp_synchdr hdr;
	struct dhcp_synctlv_hdr end;
	u_int8_t hmac[DHCP_SYNC_HMAC_LEN];
	u_int hmac_len;

	if (sync_len == 0)
		return;

	/* Add end marker */
	end.st_type = htons(DHCP_SYNC_END);
	end.st_length = htons(sizeof(end));
	sync_add(&end, sizeof(end));

	memset(&hdr, 0, sizeof(hdr));
	hdr.sh_version = DHCP_SYNC_VERSION;
	hdr.sh_af = AF_INET;
	hdr.sh_counter = htonl(sync_counter++);
	hdr.sh_length = htons(sync_len);
	memcpy(sync_buf, &hdr, sizeof(hdr));
	if (HMAC(EVP_sha1(), sync_key, strlen(sync_key), sync_buf, sync_len,
	    hmac, &hmac_len) == NULL)
		log_warnx("cannot sign a sync message");
	else {
		memcpy(sync_buf + offsetof(struct dhcp_synchdr, sh_hmac),
		    hmac, sizeof(hmac));
		if (sendmcast)
			sync_sendto(&sync_out, "the sync interface", &failed);
		LIST_FOREACH(shost, &sync_hosts, h_entry)
			sync_sendto(&shost->sh_addr, shost->h_name,
			    &shost->h_failed);
	}
	sync_len = 0;
}

void
sync_hello(const struct bind_hello *h)
{
	struct dhcp_synctlv_hello sl;

	sync_flush();
	memset(&sl, 0, sizeof(sl));
	sl.sl_type = htons(DHCP_SYNC_HELLO);
	sl.sl_length = htons(sizeof(sl));
	sl.sl_half = h->half;
	sl.sl_flags = h->flags;
	sl.sl_from = htobe64(h->from);
	sl.sl_run = htobe64(h->run);
	sl.sl_serial = htobe64(h->serial);
	sl.sl_x = htobe64(h->x);
	sl.sl_to = htobe64(h->to);
	sl.sl_to_run = htobe64(h->to_run);
	sl.sl_echo = htobe64(h->echo);
	sl.sl_peer = htobe64(h->peer);
	sl.sl_seen = htobe64(h->seen);
	sync_len = sizeof(struct dhcp_synchdr);
	sync_add(&sl, sizeof(sl));
	sync_flush();
}

/* The caller calls sync_flush() after the last one. */
void
sync_binding(const struct bindsrv *s, u_int32_t addr, const struct binding *b,
    const char *name, int want)
{
	struct dhcp_synctlv_server sv;
	struct dhcp_synctlv_binding sb;
	size_t len, namelen = name != NULL ? strnlen(name, 255) : 0;

	len = sizeof(sb) + b->cli.idlen + namelen;
	if (sync_len + len + sizeof(struct dhcp_synctlv_hdr) >
	    sizeof(sync_buf))
		sync_flush();
	if (sync_len == 0) {
		memset(&sv, 0, sizeof(sv));
		sv.sv_type = htons(DHCP_SYNC_SERVER);
		sv.sv_length = htons(sizeof(sv));
		sv.sv_from = htobe64(s->id);
		sv.sv_run = htobe64(s->run);
		sv.sv_serial = htobe64(s->serial);
		sync_len = sizeof(struct dhcp_synchdr);
		sync_add(&sv, sizeof(sv));
	}
	memset(&sb, 0, sizeof(sb));
	sb.sb_type = htons(DHCP_SYNC_BINDING);
	sb.sb_length = htons(len);
	sb.sb_addr = htonl(addr);
	sb.sb_ver = htobe64(b->ver);
	sb.sb_end = htobe64(b->end);
	sb.sb_starts = htobe64(b->starts);
	sb.sb_avoid = htobe64(b->avoid);
	sb.sb_want = want;
	sb.sb_htype = b->cli.htype;
	sb.sb_hlen = b->cli.hlen;
	sb.sb_idlen = b->cli.idlen;
	memcpy(sb.sb_haddr, b->cli.haddr, sizeof(sb.sb_haddr));
	sync_add(&sb, sizeof(sb));
	sync_add(b->cli.id, b->cli.idlen);
	if (namelen != 0)
		sync_add(name, namelen);
}
