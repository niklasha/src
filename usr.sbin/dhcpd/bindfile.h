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

#ifndef _DHCPD_BINDFILE
#define _DHCPD_BINDFILE

/*
 * The lease file of a server that shares its leases with another one.
 *
 * It is a sequence of groups, each with some leases, the state of the server
 * and a commit line.  The first group is a complete picture, the others are
 * added one by one.  A group counts if its commit line is there and right.
 *
 * To write a new picture over the old one a complete copy is written first,
 * to a second file.  Then the first byte of the file is a zero until all of it
 * is there.  So whenever the machine stops, it is known which of them is good.
 */

/* What bf_load() has found. */
#define BF_NEW		0	/* nothing */
#define BF_OLD		1	/* a lease file of an older version */
#define BF_GOOD		2
#define BF_EDITED	3	/* not what I wrote, but it can be used */
#define BF_BAD		4	/* it can not be used */

typedef void (*bf_lease_fn)(u_int32_t, const struct binding *, const char *);

int	 bf_open(const char *);
void	 bf_close(void);
int	 bf_load(struct bindsrv *, bf_lease_fn);

int	 bf_away(const struct binding *);
void	 bf_begin(const struct bindsrv *);
void	 bf_lease(u_int32_t, const struct binding *, const char *);
void	 bf_forget(void);
int	 bf_commit(const struct bindsrv *);

int	 bf_failed(void);
void	 bf_break(void);
int	 bf_retry(void);
u_int	 bf_items(void);

#endif /* _DHCPD_BINDFILE */
