/*	$OpenBSD: sync.h,v 1.6 2025/06/04 21:16:25 dlg Exp $	*/

/*
 * Copyright (c) 2008, Bob Beck <beck@openbsd.org>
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

#ifndef _DHCPD_SYNC
#define _DHCPD_SYNC

/*
 * dhcpd(8) synchronisation protocol.
 *
 * This protocol has been designed for realtime synchronisation between
 * two machines running dhcpd(8), running the same config.
 * It is a simple Type-Length-Value based protocol, it allows easy
 * extension with future subtypes and bulk transfers by sending multiple
 * entries at once. The unencrypted messages will be authenticated using
 * HMAC-SHA1.
 *
 * bind.h tells what the messages mean.  An entry of an unknown type is
 * skipped.  Version 1 had leases only, and nobody could rely on them.
 */

#define DHCP_SYNC_VERSION	2
#define DHCP_SYNC_MCASTADDR	"224.0.1.240"	/* XXX choose valid address */
#define DHCP_SYNC_MCASTTTL	IP_DEFAULT_MULTICAST_TTL
#define DHCP_SYNC_HMAC_LEN	20	/* SHA1 */
#define DHCP_SYNC_MAXSIZE	1408
#define DHCP_SYNC_KEY		"/var/db/dhcpd.key"

#define DHCP_ALIGNBYTES		(15)
#define DHCP_ALIGN(p)		(((u_int)(p) + DHCP_ALIGNBYTES) &~ DHCP_ALIGNBYTES)

struct dhcp_synchdr {
	u_int8_t	sh_version;
	u_int8_t	sh_af;
	u_int16_t	sh_length;
	u_int32_t	sh_counter;
	u_int8_t	sh_hmac[DHCP_SYNC_HMAC_LEN];
	u_int8_t	sh_pad[4];
} __packed;

struct dhcp_synctlv_hdr {
	u_int16_t	st_type;
	u_int16_t	st_length;
} __packed;

/* struct bind_hello */
struct dhcp_synctlv_hello {
	u_int16_t	sl_type;
	u_int16_t	sl_length;
	u_int8_t	sl_half;
	u_int8_t	sl_flags;
	u_int8_t	sl_pad[2];
	u_int64_t	sl_from;
	u_int64_t	sl_run;
	u_int64_t	sl_serial;
	u_int64_t	sl_x;
	u_int64_t	sl_to;
	u_int64_t	sl_to_run;
	u_int64_t	sl_echo;
	u_int64_t	sl_peer;
	u_int64_t	sl_seen;
} __packed;

/* The bindings that follow are from this server. */
struct dhcp_synctlv_server {
	u_int16_t	sv_type;
	u_int16_t	sv_length;
	u_int8_t	sv_pad[4];
	u_int64_t	sv_from;
	u_int64_t	sv_run;
	u_int64_t	sv_serial;
} __packed;

/* struct binding, followed by the identifier and the name of the client */
struct dhcp_synctlv_binding {
	u_int16_t	sb_type;
	u_int16_t	sb_length;
	u_int32_t	sb_addr;
	u_int64_t	sb_ver;
	u_int64_t	sb_end;
	u_int64_t	sb_starts;
	u_int64_t	sb_avoid;
	u_int8_t	sb_want;	/* tell me what you know about it */
	u_int8_t	sb_htype;
	u_int8_t	sb_hlen;
	u_int8_t	sb_idlen;
	u_int8_t	sb_haddr[16];
} __packed;

#define DHCP_SYNC_END		0x0000
#define DHCP_SYNC_LEASE		0x0001	/* version 1 */
#define DHCP_SYNC_HELLO		0x0002
#define DHCP_SYNC_SERVER	0x0003
#define DHCP_SYNC_BINDING	0x0004

struct bind_hello;
struct binding;
struct bindsrv;

extern int	 sync_init(const char *, const char *, u_short,
		    struct in_addr *);
extern int	 sync_addhost(const char *, u_short);
extern void	 sync_hello(const struct bind_hello *);
extern void	 sync_binding(const struct bindsrv *, u_int32_t,
		    const struct binding *, const char *, int);
extern void	 sync_flush(void);
#endif /* _DHCPD_SYNC */
