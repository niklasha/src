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

#ifndef _DHCPD_BOUND
#define _DHCPD_BOUND

/*
 * The leases of a server that shares them with another one.  bind.h has the
 * rules, bindfile.h the lease file, sync.h the messages; this is what uses
 * them to serve clients.  If the leases are not shared, then nothing of this
 * is used.
 */

extern int	 syncing;	/* the leases are shared */

void	 bound_open(const char *, struct in_addr);
void	 bound_start(void);
void	 bound_now(void);

void	 bound_discover(struct packet *);
void	 bound_request(struct packet *, struct iaddr);
void	 bound_release(struct packet *);
void	 bound_decline(struct packet *);
void	 bound_pinged(struct iaddr);
int	 bound_bootp(struct packet *, struct iaddr);

void	 bound_hello(const struct bind_hello *, struct in_addr);
int	 bound_server(u_int64_t, u_int64_t, int64_t);
void	 bound_binding(int, u_int32_t, const struct binding *, const char *,
	    int);
void	 bound_flush(void);
void	 bound_interface(struct interface_info *);

#endif /* _DHCPD_BOUND */
