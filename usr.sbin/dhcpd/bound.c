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
 * The leases of a server that shares them with another one.  See bound.h.
 *
 * Everything here is done in the same order: read the clock, make the new
 * state and the new bindings, write them to the lease file, and only then
 * use them and tell anybody.  If they can not be written, then nothing has
 * happened.
 */

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/tree.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dhcp.h"
#include "tree.h"
#include "dhcpd.h"
#include "log.h"
#include "bind.h"
#include "bindfile.h"
#include "bound.h"
#include "sync.h"

#define OFFER_TIME	120	/* an address is kept for the client */
#define PING_TIME	1	/* time to answer a ping */
#define PINGED_TIME	60	/* it does not have to be pinged again */
#define THEIRS_TIME	3	/* the other server has a better offer */
#define REPLY_TIME	10	/* it is too late for an answer */
#define RETRY_TIME	5	/* try again to write the lease file */
#define RESEND_TIME	2	/* a message has been lost */
#define RESEND_MAX	500	/* leases sent in a second */
#define HURRY_TIME	60	/* a HELLO every second at the beginning */
#define ITEMS_MAX	1000	/* make a new lease file after so many */
#define ITEMS_TIME	3600	/* ... or after this time */
#define QUIET_TIME	600	/* do not log the same again */
#define STATUS_TIME	3	/* log only what lasts */

#define MAXIMUM(a, b)	((a) > (b) ? (a) : (b))
#define MINIMUM(a, b)	((a) < (b) ? (a) : (b))

#define NANO		1000000000LL
#define STEP		(2 * NANO)
#define DRIFT		(NANO / 10000)	/* in a second, of a common clock */
#ifndef SLEW
#define SLEW		(NANO / 200)	/* what adjtime(2) does in a second */
#endif

struct offer;

/* An address. */
struct bound {
	RB_ENTRY(bound)		 entry;
	TAILQ_ENTRY(bound)	 change;
	TAILQ_ENTRY(bound)	 tell;
	u_int32_t		 addr;
	struct lease		*lease;		/* NULL: not in any range */
	struct binding		 b;
	struct binding		 n;		/* to be written */
	char			*name;		/* the client's own name */
	struct offer		*offer;
	u_int8_t		 changing;
	u_int8_t		 telling;
#define TELL	1
#define ANSWER	2				/* the peer has asked */
	u_int8_t		 reserved;	/* a host has this address */
	u_int8_t		 leased;	/* pf(4) knows */
};

/* An address that has been offered, or will be when nobody answers a ping. */
struct offer {
	TAILQ_ENTRY(offer)	 entry;
	struct bound		*bound;
	struct bind_client	 cli;
	struct lease		 lease;		/* for the reply */
	time_t			 until;
	time_t			 pinged;	/* when, or 0 */
	u_int8_t		 waiting;	/* not sent yet */
	u_int8_t		 pinging;
};

static int		 bound_cmp(const struct bound *, const struct bound *);

RB_HEAD(bounds, bound);
RB_PROTOTYPE_STATIC(bounds, bound, entry, bound_cmp)

int			 syncing;

static struct bindsrv	 srv;
static struct bounds	 bounds = RB_INITIALIZER(&bounds);
static TAILQ_HEAD(, bound) changes = TAILQ_HEAD_INITIALIZER(changes);
static TAILQ_HEAD(, bound) tells = TAILQ_HEAD_INITIALIZER(tells);
static TAILQ_HEAD(, offer) offers = TAILQ_HEAD_INITIALIZER(offers);
static int		 loaded;	/* what the lease file was like */
static time_t		 began;		/* by a clock that nobody sets */
static time_t		 helloed;
static time_t		 written;	/* the last complete lease file */
static u_int		 pictured;	/* leases in it */
static int		 told;		/* what the log says about the file */
static int		 misleading;	/* ... for an older version */
static time_t		 replied;	/* to another server */
static int		 replying;	/* ... again, a little later */
static int		 met;		/* another server than the peer */
static u_int32_t	 resent;	/* the last address */

static int		 again(time_t *);
static void		 clock_step(int64_t);
static int		 late(void);
static u_int64_t	 new_id(void);

static struct bound	*find(struct iaddr);
static struct bound	*get(u_int32_t);
static void		 set_name(struct bound *, const char *, size_t);
static void		 change(struct bound *, const struct binding *);
static int		 commit(const struct bindsrv *);
static void		 file_error(void);
static int		 picture(void);
static int		 usable(void);
static void		 lost(void);
static void		 tell_pf(struct bound *, const struct binding *);
static void		 far_ends(void);

static void		 tell(struct bound *, int);
static void		 tell_all(void);
static int		 tick(void);
static void		 hello(int);
static void		 reply(void);
static const char	*status(void);
static void		 log_status(void);
static void		 bound_timer(void *);

static int		 client(struct packet *, struct bind_client *);
static struct lease	*fixed_lease(struct packet *, struct shared_network *);
static struct host_decl	*host_of(struct packet *);
static int		 allowed(struct packet *, struct lease *);
static int		 is_host(const struct bind_client *, struct iaddr,
			    struct shared_network *);
static const struct bind_client *host_client(const struct bound *,
			    const struct bind_client *);
static void		 not_yet(const struct bound *,
			    const struct bind_client *);
static int		 taken(struct packet *, struct iaddr,
			    struct shared_network *);
static int		 lease_make(struct packet *, struct lease *,
			    struct iaddr, struct subnet *, struct host_decl *,
			    unsigned int);
static void		 lease_done(struct lease *);
static void		 offer_host(struct packet *, struct bound *,
			    const struct bind_client *, struct host_decl *);

static struct offer	*offer_find(const struct bind_client *,
			    struct shared_network *);
static void		 offer_free(struct offer *);
static void		 offer_send(void *);
static struct bound	*choose(struct packet *, const struct bind_client *,
			    int *);
static void		 avoid(struct bound *, const char *);

static void		 load(u_int32_t, const struct binding *,
			    const char *);
static void		 import(struct lease *);

static int
bound_cmp(const struct bound *a, const struct bound *b)
{
	return (a->addr < b->addr ? -1 : a->addr > b->addr);
}

RB_GENERATE_STATIC(bounds, bound, entry, bound_cmp)

/*
 * Time.
 */

/*
 * Read the clock.  Every operation begins with this, and uses this time all
 * the way through.
 *
 * If the clock is wrong, but not by much, then ntpd(8) does not set it but
 * lets adjtime(2) correct it, which can take hours.  A lease that is given
 * meanwhile would seem to end too early or too late.  So what is still to be
 * corrected counts at once, as if the clock were set when that begins.
 *
 * CLOCK_BOOTTIME does not change when the clock is set, but adjtime(2) makes
 * both of them faster or slower.
 */
void
bound_now(void)
{
	static int64_t offset, todo, done;
	static int known;
	struct timespec real, boot;
	struct timeval left;
	int64_t now, n, max;

	if (clock_gettime(CLOCK_REALTIME, &real) == -1 ||
	    clock_gettime(CLOCK_BOOTTIME, &boot) == -1 ||
	    adjtime(NULL, &left) == -1)
		fatal("cannot read the clock");

	/* How much has been corrected since then?  The rest is new. */
	n = left.tv_sec * NANO + left.tv_usec * 1000LL;
	max = 2 * (boot.tv_sec - began + 1) * SLEW;
	done += MINIMUM(MAXIMUM(todo - n, MAXIMUM(MINIMUM(todo, 0), -max)),
	    MINIMUM(MAXIMUM(todo, 0), max));
	todo = n;

	cur_time = (real.tv_sec * NANO + real.tv_nsec + todo) / NANO;
	now = (real.tv_sec - boot.tv_sec) * NANO + real.tv_nsec -
	    boot.tv_nsec + todo + done;
	if (!known) {
		known = 1;
		offset = now;
	}
	/* A clock that is always a bit too fast or too slow is not set. */
	max = (boot.tv_sec - began) * DRIFT;
	offset += MINIMUM(MAXIMUM(now - offset, -max), max);
	began = boot.tv_sec;
	if (now - offset >= STEP || now - offset <= -STEP) {
		clock_step((now - offset) / NANO);
		offset = now;
	}
}

/* Somebody has set the clock, or has begun to correct it. */
static void
clock_step(int64_t step)
{
	struct bound *bp;
	struct offer *o;

	log_warnx("the clock has changed by %lld seconds", (long long)step);
	step_timeouts(step);
	TAILQ_FOREACH(o, &offers, entry) {
		o->until += step;
		if (o->pinged != 0)
			o->pinged += step;
	}
	helloed += step;
	written += step;
	bind_step(&srv, step, cur_time, new_id());
	srv.serial++;
	RB_FOREACH(bp, bounds, &bounds)
		bind_step_lease(&bp->b, step, cur_time);
	bf_break();
	(void)picture();
	if (step < 0)
		far_ends();
}

/* Has this operation taken too long for the client? */
static int
late(void)
{
	struct timespec boot;

	if (clock_gettime(CLOCK_BOOTTIME, &boot) == -1)
		fatal("clock_gettime");
	return (boot.tv_sec - began > REPLY_TIME);
}

/* Has it been some time since this was logged last? */
static int
again(time_t *last)
{
	if (*last != 0 && began - *last < QUIET_TIME)
		return (0);
	*last = began;
	return (1);
}

static u_int64_t
new_id(void)
{
	u_int64_t id;

	do
		arc4random_buf(&id, sizeof(id));
	while (id == 0);
	return (id);
}

/*
 * Addresses, and the lease file.
 */

static struct bound *
find(struct iaddr ia)
{
	struct bound key;
	u_int32_t addr;

	memcpy(&addr, ia.iabuf, sizeof(addr));
	key.addr = ntohl(addr);
	return (RB_FIND(bounds, &bounds, &key));
}

/* An address does not have to be in a range: the other server may differ. */
static struct bound *
get(u_int32_t addr)
{
	struct bound *bp, key;

	key.addr = addr;
	if ((bp = RB_FIND(bounds, &bounds, &key)) != NULL)
		return (bp);
	if ((bp = calloc(1, sizeof(*bp))) == NULL)
		fatal("no memory for an address");
	bp->addr = addr;
	RB_INSERT(bounds, &bounds, bp);
	return (bp);
}

static void
set_name(struct bound *bp, const char *name, size_t len)
{
	free(bp->name);
	bp->name = len != 0 && *name != '\0' ? strndup(name, len) : NULL;
}

/* This is what the binding will be once it is written. */
static void
change(struct bound *bp, const struct binding *n)
{
	bp->n = *n;
	if (!bp->changing) {
		bp->changing = 1;
		TAILQ_INSERT_TAIL(&changes, bp, change);
	}
}

/*
 * Write the state and all changes to the lease file.  Only then they are
 * true.  Returns 0 if that has failed: then none of them ever is.
 */
static int
commit(const struct bindsrv *s)
{
	struct bindsrv n = *s;
	struct bound *bp;
	int ok;

	n.serial = srv.serial + 1;
	TAILQ_FOREACH(bp, &changes, change)
		bf_lease(bp->addr, &bp->n, bp->name);
	if ((ok = bf_commit(&n)))
		srv = n;
	else
		file_error();
	while ((bp = TAILQ_FIRST(&changes)) != NULL) {
		TAILQ_REMOVE(&changes, bp, change);
		bp->changing = 0;
		if (!ok)
			continue;
		tell_pf(bp, &bp->n);
		if (bf_away(&bp->b) && bp->b.avoid > cur_time &&
		    !bf_away(&bp->n))
			misleading = 1;
		bp->b = bp->n;
	}
	return (ok);
}

static void
file_error(void)
{
	static const char *what[] = { "", "",
	    ", nobody gets a lease until I can",
	    ", nobody gets a lease before I am started again" };
	static time_t last;
	int n = 1;

	/* After an error of the disk fsync(2) fails until I have exited. */
	if (bf_failed())
		n = errno == EIO ? 3 : 2;
	if (n != told)
		last = 0;
	told = n;
	if (again(&last))
		log_warn("cannot write the lease file%s", what[n]);
}

/* Write a complete lease file.  This changes nothing. */
static int
picture(void)
{
	struct bound *bp;
	u_int n = 0;

	bf_begin(&srv);
	RB_FOREACH(bp, bounds, &bounds)
		if (bp->b.ver != BIND_NEVER || bp->b.avoid != 0) {
			bf_lease(bp->addr, &bp->b, bp->name);
			n++;
		}
	if (!bf_commit(&srv)) {
		file_error();
		return (0);
	}
	written = cur_time;
	pictured = n;
	misleading = 0;
	return (1);
}

/* Can the lease file be written?  If not, try to repair it now and then. */
static int
usable(void)
{
	static time_t tried;
	int r;

	if (!bf_failed())
		return (1);
	if (began - tried < RETRY_TIME)
		return (0);
	tried = began;
	if ((r = bf_retry()) == -1)
		r = picture();
	else if (r == 0)
		file_error();
	if (r) {
		log_warnx("the lease file has been written");
		told = 0;
	}
	return (r);
}

/* My lease file is not what I have to know.  Start with an empty one. */
static void
lost(void)
{
	struct bound *bp;
	struct offer *o;

	log_warnx("this is not my last lease file: the other server knows of "
	    "later changes, or has replaced me");
	log_warnx("starting with an empty one; for %d hours new clients only "
	    "get addresses of the other server that were free until now",
	    BIND_WAIT / 3600);
	while ((o = TAILQ_FIRST(&offers)) != NULL)
		offer_free(o);
	while ((bp = TAILQ_FIRST(&tells)) != NULL) {
		TAILQ_REMOVE(&tells, bp, tell);
		bp->telling = 0;
	}
	RB_FOREACH(bp, bounds, &bounds) {
		memset(&bp->b, 0, sizeof(bp->b));
		set_name(bp, NULL, 0);
	}
	bind_new(&srv, new_id(), new_id(), srv.myaddr, cur_time, 1);
	srv.serial = 1;
	bf_break();
	(void)picture();
}

/* The tables of pf(4).  "n" replaces the binding, if it is not NULL. */
static void
tell_pf(struct bound *bp, const struct binding *n)
{
	const struct binding *b = n != NULL ? n : &bp->b;
	struct lease l;
	u_int32_t addr = htonl(bp->addr);
	int leased = b->ver != BIND_NEVER && b->end > cur_time;

	memset(&l, 0, sizeof(l));
	l.ip_addr.len = sizeof(addr);
	memcpy(l.ip_addr.iabuf, &addr, sizeof(addr));
	if (b->avoid > cur_time && b->avoid > bp->b.avoid)
		pfmsg('A', &l);
	if (leased && (!bp->leased || b->end != bp->b.end))
		pfmsg('L', &l);
	if (leased && (b->cli.hlen != bp->b.cli.hlen ||
	    memcmp(b->cli.haddr, bp->b.cli.haddr, sizeof(b->cli.haddr)) != 0))
		pfmsg('C', &l);
	if (!leased && bp->leased)
		pfmsg('R', &l);
	bp->leased = leased;
}

/*
 * No lease is as long as that.  So a clock has been fast, and nobody else can
 * have these addresses until then.
 */
static void
far_ends(void)
{
	struct bound *bp;
	u_int n = 0;

	RB_FOREACH(bp, bounds, &bounds)
		if (bp->b.ver >= BIND_MADE && bp->b.end > cur_time + BIND_WAIT)
			n++;
	if (n != 0)
		log_warnx("%u leases end more than a day from now, has a "
		    "clock been fast?  See dhcpd(8)", n);
}

/*
 * The other server.
 */

/* It has to know about this one. */
static void
tell(struct bound *bp, int how)
{
	if (bp->telling == 0)
		TAILQ_INSERT_TAIL(&tells, bp, tell);
	if (how > bp->telling)
		bp->telling = how;
}

static void
tell_all(void)
{
	struct binding n;
	struct bound *bp;
	int ok = !bf_failed();

	/* What is sent may not be marked as unsent. */
	TAILQ_FOREACH(bp, &tells, tell)
		if (ok && bp->b.unsent && bind_may_send(&srv, &bp->b,
		    bp->telling == ANSWER, cur_time)) {
			n = bp->b;
			n.unsent = 0;
			change(bp, &n);
		}
	if (!TAILQ_EMPTY(&changes))
		ok = commit(&srv);
	while ((bp = TAILQ_FIRST(&tells)) != NULL) {
		TAILQ_REMOVE(&tells, bp, tell);
		if (ok && bind_may_send(&srv, &bp->b, bp->telling == ANSWER,
		    cur_time)) {
			bp->b.sent = cur_time;
			/* An answer does not ask, or it might never end. */
			sync_binding(&srv, bp->addr, &bp->b, bp->name,
			    bp->b.unconf && bp->telling == TELL);
		}
		bp->telling = 0;
	}
	sync_flush();
}

/* What has to be done every second, and before a HELLO is made. */
static int
tick(void)
{
	struct bindsrv s = srv;
	struct binding n;
	struct bound *bp;
	int r;

	if (bf_failed())
		return (0);
	r = bind_tick(&s, cur_time);
	RB_FOREACH(bp, bounds, &bounds)
		if (bind_raise(&s, &bp->b, bind_own(&s, bp->addr), cur_time,
		    &n))
			change(bp, &n);
	if (r & BIND_COMMIT || !TAILQ_EMPTY(&changes))
		return (commit(&s));
	srv = s;
	return (1);
}

/* Say hello to the peer, or answer another server. */
static void
hello(int other)
{
	struct bind_hello h;
	struct bind_sum sum;
	struct bound *bp;

	if (!tick())
		return;
	memset(&sum, 0, sizeof(sum));
	RB_FOREACH(bp, bounds, &bounds)
		bind_count(&sum, &bp->b, bind_own(&srv, bp->addr));
	bind_hello_make(&srv, &sum, other, cur_time, &h);
	sync_hello(&h);
	if (!other)
		helloed = cur_time;
}

/*
 * Answer another server than the peer.  There may be more of them, that all
 * hear this and answer it.  So this is done only once a second, and then once
 * more for the last one.
 */
static void
reply(void)
{
	replying = 0;
	replied = began;
	hello(1);
}

/* How is it going?  For the log. */
static const char *
status(void)
{
	if (srv.doubt || (srv.peer == 0 && srv.imported &&
	    bind_strange(&srv, cur_time)))
		return ("the other server does not know me: if one of us has "
		    "been out of use, then remove its lease file, see "
		    "dhcpd(8)");
	if (srv.holding && srv.answered != 0 && srv.skewed &&
	    bind_contact(&srv, cur_time)) {
		if (srv.serving || srv.skew < 0)
			return ("the clocks of the two servers differ, all "
			    "clients are left to the other one until they "
			    "agree");
		return ("the clocks of the two servers differ, waiting for a "
		    "minute");
	}
	if (srv.holding)
		return ("waiting for an answer of the other server");
	if (srv.peer == 0 && srv.replaced)
		return ("my lease file is new, waiting for the other server");
	if (srv.peer == 0)
		return ("there has never been another server, nobody gets a "
		    "lease until there is one");
	if (srv.conflict)
		return ("both servers have the same half of the addresses, "
		    "remove the lease file of one of them");
	if (bind_twin(&srv, cur_time))
		return ("another server runs with a copy of my lease file, "
		    "remove one of them");
	if (!srv.base1 && (!bind_contact(&srv, cur_time) ||
	    bind_deaf(&srv, cur_time)))
		return ("my lease file is new, new clients do not get an "
		    "address without the other server");
	if (!bind_contact(&srv, cur_time))
		return ("the other server does not answer, new clients get "
		    "addresses from my half only");
	if (bind_deaf(&srv, cur_time))
		return ("the other server does not hear me, new clients get "
		    "addresses from my half only");
	if (srv.skewed)
		return ("the clocks of the two servers differ, no address is "
		    "given to anybody else until they agree");
	if (!srv.base1)
		return ("in contact with the other server, new clients get "
		    "addresses from it only");
	if (srv.replaced)
		return ("in contact with the other server, but it is new: "
		    "for a day new clients only get my addresses that were "
		    "free before");
	return ("in contact with the other server");
}

static void
log_status(void)
{
	static const char *logged, *last;
	static time_t since;
	const char *is = status();

	if (is != last) {
		last = is;
		since = began;
	}
	if (is != logged && began - since >= STATUS_TIME) {
		logged = is;
		log_info("%s", is);
	}
}

/* Once a second. */
static void
bound_timer(void *arg)
{
	static time_t failed;
	struct bound *bp, key;
	struct offer *o, *no;
	int n;

	bound_now();
	add_timeout(cur_time + 1, bound_timer, NULL);
	if (!usable())
		return;

	TAILQ_FOREACH_SAFE(o, &offers, entry, no)
		if (!o->waiting && o->until <= cur_time)
			offer_free(o);

	if (srv.holding || srv.check != 0 || srv.moved || srv.peer == 0 ||
	    cur_time - srv.boot < HURRY_TIME ||
	    cur_time - srv.adopted < HURRY_TIME ||
	    cur_time - helloed >= BIND_HELLO) {
		hello(0);
		/* That was for the peer.  Others count on answers, too. */
		if (met && srv.peer != 0)
			replying = 1;
		met = 0;
	} else
		(void)tick();
	if (replying)
		reply();
	log_status();

	/* Send again what may have been lost, but not all at once. */
	if (bind_contact(&srv, cur_time)) {
		key.addr = resent;
		bp = RB_NFIND(bounds, &bounds, &key);
		for (n = 0; bp != NULL && n < RESEND_MAX;
		    bp = RB_NEXT(bounds, &bounds, bp))
			if (bp->b.unconf &&
			    cur_time - bp->b.sent >= RESEND_TIME) {
				tell(bp, TELL);
				n++;
			}
		resent = bp != NULL ? bp->addr : 0;
		tell_all();
	}

	RB_FOREACH(bp, bounds, &bounds)
		if (bp->leased && bp->b.end <= cur_time)
			tell_pf(bp, NULL);

	/* The file does without this, if there is no room for a copy. */
	if ((bf_items() >= MAXIMUM(ITEMS_MAX, pictured) || misleading ||
	    (bf_items() != 0 && cur_time - written >= ITEMS_TIME)) &&
	    (failed == 0 || began - failed >= QUIET_TIME))
		failed = picture() ? 0 : began;
}

/* Got a HELLO. */
void
bound_hello(const struct bind_hello *h, struct in_addr from)
{
	static time_t third;
	struct bindsrv s;
	struct bound *bp;
	int r;

	bound_flush();
	bound_now();
	if (bf_failed())
		return;
	s = srv;
	r = bind_hello_recv(&s, cur_time, h);
	if (r & BIND_THIRD && again(&third))
		log_warnx("%s is a third server, it is not used",
		    inet_ntoa(from));
	if (r & BIND_LOST) {
		lost();
		return;
	}
	if (r & BIND_RENAME) {
		srv = s;
		srv.id = new_id();
		srv.serial++;
		bf_break();
		(void)picture();
		return;
	}
	if (r & BIND_COMMIT) {
		if (!commit(&s))
			return;
	} else
		srv = s;
	if (h->from != srv.peer)
		met = 1;
	if (r & BIND_ADOPTED)
		log_info("the leases are shared with %s", inet_ntoa(from));
	if (r & BIND_RESEND) {
		RB_FOREACH(bp, bounds, &bounds)
			bind_unconfirm(&bp->b);
		resent = 0;
	}
	if (r & BIND_REPLY) {
		if (replied != began)
			reply();
		else
			replying = 1;
	} else if (h->flags & BIND_F_HOLDING && h->from == srv.peer &&
	    helloed != cur_time)
		hello(0);
}

/* Leases follow, from this server.  Returns 0 if I do not want them. */
int
bound_server(u_int64_t from, u_int64_t run, int64_t serial)
{
	/* What came before this in the same message has another time. */
	bound_flush();
	bound_now();
	if (bf_failed())
		return (0);
	return (bind_from(&srv, from, run, serial));
}

/* One of them.  "from" is what bound_server() has returned. */
void
bound_binding(int from, u_int32_t addr, const struct binding *m,
    const char *name, int want)
{
	struct bound *bp = get(addr);
	struct binding n;

	if (bind_recv(&srv, bp->changing ? &bp->n : &bp->b, m, from, &n)) {
		if (n.starts == m->starts && n.end == m->end)
			set_name(bp, name, strlen(name));
		change(bp, &n);
	} else if (bp->changing)
		bp->n = n;
	else
		bp->b = n;
	if (want)
		tell(bp, ANSWER);
}

/* That was all for now. */
void
bound_flush(void)
{
	if (!TAILQ_EMPTY(&changes) && !commit(&srv))
		log_debug("leases from the other server are ignored");
	tell_all();
}

/*
 * Clients.
 */

/* Who is it?  Returns 0 if it does not say. */
static int
client(struct packet *packet, struct bind_client *c)
{
	struct option_data *id = &packet->options[DHO_DHCP_CLIENT_IDENTIFIER];

	memset(c, 0, sizeof(*c));
	c->htype = packet->raw->htype;
	c->hlen = packet->raw->hlen;
	if (c->hlen > sizeof(c->haddr))
		return (0);
	memcpy(c->haddr, packet->raw->chaddr, c->hlen);
	if (id->len > 0 && id->len <= BIND_IDMAX) {
		c->idlen = id->len;
		memcpy(c->id, id->data, id->len);
	}
	bind_name(c);
	return (c->hlen != 0 || c->idlen != 0);
}

/* A host with a fixed address on this network, or NULL. */
static struct lease *
fixed_lease(struct packet *packet, struct shared_network *share)
{
	struct option_data *id = &packet->options[DHO_DHCP_CLIENT_IDENTIFIER];
	struct host_decl *hp;
	struct lease *l = NULL;

	if (id->len != 0 &&
	    (hp = find_hosts_by_uid(id->data, id->len)) != NULL)
		l = mockup_lease(packet, share, hp);
	if (l == NULL && packet->raw->hlen != 0 &&
	    (hp = find_hosts_by_haddr(packet->raw->htype, packet->raw->chaddr,
	    packet->raw->hlen)) != NULL)
		l = mockup_lease(packet, share, hp);
	return (l);
}

/* A host without a fixed address may have its own options. */
static struct host_decl *
host_of(struct packet *packet)
{
	struct option_data *id = &packet->options[DHO_DHCP_CLIENT_IDENTIFIER];
	struct host_decl *hp = NULL;

	if (id->len != 0)
		for (hp = find_hosts_by_uid(id->data, id->len); hp != NULL &&
		    hp->fixed_addr != NULL; hp = hp->n_ipaddr)
			;
	if (hp == NULL && packet->raw->hlen != 0)
		for (hp = find_hosts_by_haddr(packet->raw->htype,
		    packet->raw->chaddr, packet->raw->hlen); hp != NULL &&
		    hp->fixed_addr != NULL; hp = hp->n_ipaddr)
			;
	return (hp);
}

static int
allowed(struct packet *packet, struct lease *l)
{
	char *hw = print_hw_addr(packet->raw->htype, packet->raw->hlen,
	    packet->raw->chaddr);

	if (l->host == NULL && !l->subnet->group->boot_unknown_clients) {
		log_info("Ignoring unknown client %s", hw);
		return (0);
	}
	if (l->host != NULL && !l->host->group->allow_booting) {
		log_info("Declining to boot client %s",
		    l->host->name != NULL ? l->host->name : hw);
		return (0);
	}
	return (1);
}

/*
 * Hosts with a fixed address.  If that is not in a range then nobody else can
 * get it, so both servers give it to the host at any time, and it is not
 * recorded.
 *
 * If it is in a range then nobody else gets it from me, but the other server
 * may have another configuration.  So it is leased to the host in the same way
 * as any other address, which means that only the owner can begin with that.
 */

/* Does the configuration give this address to the client? */
static int
is_host(const struct bind_client *client, struct iaddr ia,
    struct shared_network *share)
{
	struct bind_client c = *client;
	struct host_decl *hp[2] = { NULL, NULL };
	struct iaddr fixed;
	int i;

	if (c.hlen == 0 && c.idlen == 0)
		return (0);
	if (c.hlen != 0)
		hp[0] = find_hosts_by_haddr(c.htype, c.haddr, c.hlen);
	if (c.idlen == 0) {
		/* See bind_name(). */
		c.id[0] = c.htype;
		memcpy(c.id + 1, c.haddr, c.hlen);
		c.idlen = c.hlen + 1;
	}
	hp[1] = find_hosts_by_uid(c.id, c.idlen);
	for (i = 0; i < 2; i++)
		if (hp[i] != NULL && find_host_for_network(&hp[i], &fixed,
		    share) != NULL && addr_eq(fixed, ia))
			return (1);
	return (0);
}

/*
 * Whose lease is it?  One host may come with several identifiers, for example
 * when it boots over the network.  Then it goes on with the lease that it has.
 */
static const struct bind_client *
host_client(const struct bound *bp, const struct bind_client *c)
{
	const struct bind_client *has = &bp->b.cli;

	if (bind_same(&bp->b, c) || !bind_same(&bp->b, has) ||
	    !is_host(has, bp->lease->ip_addr, bp->lease->shared_network))
		return (c);
	return (has);
}

/* Why does the host not get its address? */
static void
not_yet(const struct bound *bp, const struct bind_client *c)
{
	if (bind_taken(&srv, &bp->b, c, cur_time))
		log_warnx("%s is still leased to another client",
		    piaddr(bp->lease->ip_addr));
	else
		log_info("%s is left to the other server",
		    piaddr(bp->lease->ip_addr));
}

/*
 * The address is not in a range, but it may have been.  Is there still a lease
 * for somebody else?
 */
static int
taken(struct packet *packet, struct iaddr ia, struct shared_network *share)
{
	struct bind_client c;
	struct bound *bp = find(ia);

	if (bp == NULL)
		return (0);
	if (srv.holding) {
		log_info("not ready to give %s to a host", piaddr(ia));
		return (1);
	}
	if (client(packet, &c) && (!bind_taken(&srv, &bp->b, &c, cur_time) ||
	    is_host(&bp->b.cli, ia, share)))
		return (0);
	log_warnx("%s is still leased to another client", piaddr(ia));
	return (1);
}

/*
 * May this host have its address, by BOOTP?  It does not say for how long, and
 * never comes back to ask for more.
 */
int
bound_bootp(struct packet *packet, struct iaddr ia)
{
	const struct bind_client *has;
	struct bind_client c;
	struct binding n;
	struct bound *bp = find(ia);

	bound_now();
	if (bp == NULL || bp->lease == NULL)
		return (!taken(packet, ia, packet->shared_network));
	if (srv.holding || srv.peer == 0 || bf_failed() ||
	    !client(packet, &c)) {
		log_info("not ready to give a lease");
		return (0);
	}
	has = host_client(bp, &c);
	if (bind_grant(&srv, &bp->b, bind_own(&srv, bp->addr), has,
	    BIND_LEASE, cur_time, 0, &n) != BIND_YES) {
		not_yet(bp, has);
		return (0);
	}
	if (!bind_same(&bp->b, has))
		set_name(bp, NULL, 0);
	change(bp, &n);
	if (!commit(&srv))
		return (0);
	if (bind_contact(&srv, cur_time))
		tell(bp, TELL);
	tell_all();
	return (!late());
}

/*
 * Make the reply.  Returns 0 if there is none: the client is not to be
 * served, or wants to be served by another server.  Nothing is recorded, and
 * l->state->length tells how long the lease is in the reply.
 */
static int
lease_make(struct packet *packet, struct lease *l, struct iaddr ia,
    struct subnet *subnet, struct host_decl *host, unsigned int type)
{
	struct bound *bp = find(ia);

	memset(l, 0, sizeof(*l));
	l->ip_addr = ia;
	l->subnet = subnet;
	l->shared_network = subnet->shared_network;
	l->host = host;
	if (bp != NULL && bp->lease != NULL)
		l->hostname = bp->lease->hostname;
	l->flags = BOUND_LEASE;
	packet->got_requested_address =
	    packet->options[DHO_DHCP_REQUESTED_ADDRESS].len == 4;
	ack_lease(packet, l, type, 0);
	return (l->state != NULL);
}

static void
lease_done(struct lease *l)
{
	if (l->state != NULL)
		free_lease_state(l->state, "lease_done");
	free(l->client_hostname);
	free(l->client_identifier);
	memset(l, 0, sizeof(*l));
}

/*
 * Offers.  They are not in the lease file: if I forget one, then the client
 * asks somebody else.
 */

static struct offer *
offer_find(const struct bind_client *c, struct shared_network *share)
{
	struct offer *o;

	TAILQ_FOREACH(o, &offers, entry)
		if (bind_client_same(&o->cli, c) &&
		    o->bound->lease->shared_network == share)
			break;
	return (o);
}

static void
offer_free(struct offer *o)
{
	if (o->waiting)
		cancel_timeout(offer_send, o);
	if (o->pinging)
		outstanding_pings--;
	lease_done(&o->lease);
	o->bound->offer = NULL;
	TAILQ_REMOVE(&offers, o, entry);
	free(o);
}

/* Nobody has answered the ping. */
static void
offer_send(void *arg)
{
	struct offer *o = arg;

	o->waiting = 0;
	if (o->pinging) {
		o->pinging = 0;
		outstanding_pings--;
	}
	if (bf_failed())
		offer_free(o);
	else
		dhcp_reply(&o->lease);
}

/*
 * Offer the address to the host that it belongs to.  I do not have to remember
 * that, because nobody else gets an offer for it.
 */
static void
offer_host(struct packet *packet, struct bound *bp,
    const struct bind_client *c, struct host_decl *host)
{
	struct lease l;
	int own = bind_own(&srv, bp->addr);

	c = host_client(bp, c);
	if (bind_same(&bp->b, c) ?
	    !bind_may_extend(&srv, &bp->b, own, c, cur_time, 0) :
	    !bind_may_create(&srv, &bp->b, own, cur_time)) {
		not_yet(bp, c);
		return;
	}
	if (lease_make(packet, &l, bp->lease->ip_addr, bp->lease->subnet,
	    host, DHCPOFFER) && allowed(packet, &l))
		dhcp_reply(&l);
	lease_done(&l);
}

/*
 * Which address does the client get?  The one that it has, or had, or has
 * been offered, or would like to have, or the one that has not been used for
 * the longest time.  An offer promises nothing: the other server may have
 * given the address to somebody else meanwhile.
 */
static struct bound *
choose(struct packet *packet, const struct bind_client *c, int *theirs)
{
	struct option_data *od = &packet->options[DHO_DHCP_REQUESTED_ADDRESS];
	struct bound *bp, *has = NULL, *offered = NULL, *wants = NULL;
	struct bound *any = NULL;
	u_int32_t want = 0;
	int own;

	*theirs = 0;
	if (od->len == sizeof(want)) {
		memcpy(&want, od->data, sizeof(want));
		want = ntohl(want);
	}
	RB_FOREACH(bp, bounds, &bounds) {
		if (bp->lease == NULL || bp->reserved ||
		    bp->lease->shared_network != packet->shared_network ||
		    bp->b.avoid > cur_time)
			continue;
		if (bp->offer != NULL &&
		    !bind_client_same(&bp->offer->cli, c))
			continue;
		own = bind_own(&srv, bp->addr);
		if (bind_same(&bp->b, c)) {
			if (!bind_may_extend(&srv, &bp->b, own, c, cur_time,
			    0))
				*theirs = 1;
			else if (has == NULL || bp->b.end > has->b.end)
				has = bp;
		} else if (bind_may_create(&srv, &bp->b, own, cur_time)) {
			if (bp->offer != NULL)
				offered = bp;
			if (bp->addr == want)
				wants = bp;
			if (any == NULL || bp->b.end < any->b.end)
				any = bp;
		}
	}
	if (has != NULL)
		*theirs = 0;
	return (has != NULL ? has : offered != NULL ? offered :
	    wants != NULL ? wants : any);
}

/* Somebody uses the address without a lease. */
static void
avoid(struct bound *bp, const char *why)
{
	struct binding n;
	time_t length = bp->lease->subnet->group->default_lease_time;

	if (length > BIND_LEASE)
		length = BIND_LEASE;
	log_warnx("Abandoning IP address %s for %lld seconds: %s",
	    piaddr(bp->lease->ip_addr), (long long)length, why);
	if (bp->offer != NULL)
		offer_free(bp->offer);
	if (!bind_avoid(&bp->b, cur_time + length, &n))
		return;
	change(bp, &n);
	if (commit(&srv) && bind_contact(&srv, cur_time))
		tell(bp, TELL);
	tell_all();
}

void
bound_pinged(struct iaddr from)
{
	struct bound *bp = find(from);

	bound_now();
	if (bp == NULL || bp->offer == NULL || !bp->offer->pinging) {
		log_info("unexpected ICMP Echo Reply from %s", piaddr(from));
		return;
	}
	avoid(bp, "pinged before offer");
}

/*
 * The messages of the clients.
 */

void
bound_discover(struct packet *packet)
{
	struct shared_network *share = packet->shared_network;
	struct bind_client c;
	struct bound *bp;
	struct lease *fixed;
	struct offer *o;
	int delay = 0, theirs;

	bound_now();
	if (!client(packet, &c)) {
		log_info("Ignoring a client without any identification");
		return;
	}
	if ((fixed = fixed_lease(packet, share)) != NULL &&
	    ((bp = find(fixed->ip_addr)) == NULL || bp->lease == NULL)) {
		if (allowed(packet, fixed) &&
		    !taken(packet, fixed->ip_addr, share))
			ack_lease(packet, fixed, DHCPOFFER, 0);
		return;
	}
	if (srv.holding || srv.peer == 0 || bf_failed()) {
		log_info("not ready to offer an address");
		return;
	}
	if (fixed != NULL) {
		offer_host(packet, bp, &c, fixed->host);
		return;
	}

	bp = choose(packet, &c, &theirs);
	if ((o = offer_find(&c, share)) != NULL && o->bound != bp)
		offer_free(o);
	if (bp == NULL) {
		if (theirs)
			log_info("the other server knows more about this "
			    "client");
		else if (!srv.base1)
			log_info("no address for a new client yet");
		else
			log_info("no free leases on subnet %s in my half",
			    share->name);
		return;
	}
	if ((o = bp->offer) == NULL) {
		if ((o = calloc(1, sizeof(*o))) == NULL)
			fatal("no memory for an offer");
		o->bound = bp;
		o->cli = c;
		bp->offer = o;
		TAILQ_INSERT_TAIL(&offers, o, entry);
	}
	lease_done(&o->lease);
	if (!lease_make(packet, &o->lease, bp->lease->ip_addr,
	    bp->lease->subnet, host_of(packet), DHCPOFFER) ||
	    !allowed(packet, &o->lease)) {
		offer_free(o);
		return;
	}
	o->until = cur_time + OFFER_TIME;
	if (o->waiting)
		return;

	/* The client itself may answer if it still has the address. */
	if (!(bind_same(&bp->b, &c) && bp->b.end > cur_time) &&
	    (o->pinged == 0 || cur_time - o->pinged > PINGED_TIME)) {
		icmp_echorequest(&o->lease.ip_addr);
		outstanding_pings++;
		o->pinging = 1;
		o->pinged = cur_time;
		delay = PING_TIME;
	}
	if (theirs && bind_contact(&srv, cur_time))
		delay = THEIRS_TIME;
	o->waiting = 1;
	if (delay != 0)
		add_timeout(cur_time + delay, offer_send, o);
	else
		offer_send(o);
}

/*
 * The client takes an offer, or it has the address already and wants to keep
 * it.  In the first case it says which server it means.
 */
void
bound_request(struct packet *packet, struct iaddr ia)
{
	struct option_data *name = &packet->options[DHO_HOST_NAME];
	struct subnet *subnet = find_subnet(ia);
	struct bind_client c;
	struct binding n;
	struct bound *bp = find(ia);
	struct lease l, *fixed;
	struct offer *o;
	int holds, offered, ok, r = BIND_NO;

	bound_now();
	if (subnet == NULL || !client(packet, &c))
		return;
	holds = packet->options[DHO_DHCP_SERVER_IDENTIFIER].len != 4;

	fixed = fixed_lease(packet, subnet->shared_network);
	if (fixed != NULL && !addr_eq(fixed->ip_addr, ia)) {
		/* Is it for me? */
		if (lease_make(packet, &l, fixed->ip_addr, fixed->subnet,
		    fixed->host, DHCPACK))
			nak_client(packet, &ia,
			    "requested address is incorrect");
		lease_done(&l);
		return;
	}
	if (bp == NULL || bp->lease == NULL) {
		if (fixed != NULL && allowed(packet, fixed) &&
		    !taken(packet, ia, subnet->shared_network))
			ack_lease(packet, fixed, DHCPACK, 0);
		return;
	}

	ok = lease_make(packet, &l, ia, bp->lease->subnet,
	    fixed != NULL ? fixed->host : host_of(packet), DHCPACK);
	if (!ok || !allowed(packet, &l)) {
		/* It has chosen another server. */
		if (!holds &&
		    (o = offer_find(&c, bp->lease->shared_network)) != NULL)
			offer_free(o);
		lease_done(&l);
		return;
	}
	offered = bp->offer != NULL && bind_client_same(&bp->offer->cli, &c);
	if (srv.holding || srv.peer == 0 || bf_failed())
		log_info("not ready to give a lease");
	else if (fixed != NULL) {
		offered = !holds;
		r = bind_grant(&srv, &bp->b, bind_own(&srv, bp->addr),
		    host_client(bp, &c), l.state->length, cur_time, holds, &n);
	} else if (bp->reserved)
		r = BIND_OTHER;
	else if ((offered || bp->offer == NULL) && (offered || holds ||
	    bind_same(&bp->b, &c) || bp->b.avoid <= cur_time))
		r = bind_grant(&srv, &bp->b, bind_own(&srv, bp->addr), &c,
		    l.state->length, cur_time, holds, &n);

	if (r == BIND_YES) {
		set_name(bp, (char *)name->data, name->len);
		change(bp, &n);
		if (commit(&srv)) {
			if (offered && bp->offer != NULL)
				offer_free(bp->offer);
			if (late())
				log_warnx("no answer to %s, it took too long "
				    "to write the lease file",
				    print_hw_addr(c.htype, c.hlen, c.haddr));
			else
				dhcp_reply(&l);
			if (bind_contact(&srv, cur_time))
				tell(bp, TELL);
			tell_all();
		}
	} else if (r == BIND_OTHER || (offered && !holds))
		nak_client(packet, &ia, "requested address is not available");
	else
		log_info("%s is left to the other server", piaddr(ia));
	lease_done(&l);
}

/*
 * The lease of a client that does not need it any more ends when it would
 * have ended anyway, because the other server may have made it longer.
 */
void
bound_release(struct packet *packet)
{
	log_info("DHCPRELEASE of %s from %s",
	    inet_ntoa(packet->raw->ciaddr), print_hw_addr(packet->raw->htype,
	    packet->raw->hlen, packet->raw->chaddr));
}

/* The client has found somebody else at its address. */
void
bound_decline(struct packet *packet)
{
	struct bind_client c;
	struct bound *bp;
	struct iaddr ia;

	if (packet->options[DHO_DHCP_REQUESTED_ADDRESS].len != 4)
		return;
	bound_now();
	ia.len = 4;
	memcpy(ia.iabuf, packet->options[DHO_DHCP_REQUESTED_ADDRESS].data, 4);
	log_info("DHCPDECLINE on %s from %s", piaddr(ia),
	    print_hw_addr(packet->raw->htype, packet->raw->hlen,
	    packet->raw->chaddr));
	if ((bp = find(ia)) == NULL || bp->lease == NULL || bp->reserved ||
	    bf_failed() || !client(packet, &c))
		return;
	if (bind_same(&bp->b, &c) ||
	    (bp->offer != NULL && bind_client_same(&bp->offer->cli, &c)))
		avoid(bp, "declined.");
	else
		log_info("it is not the address of this client");
}

/* The interface is not there any more, so nothing can be sent there. */
void
bound_interface(struct interface_info *ip)
{
	struct offer *o, *no;

	TAILQ_FOREACH_SAFE(o, &offers, entry, no)
		if (o->waiting && o->lease.state->ip == ip)
			offer_free(o);
}

/*
 * The start.
 */

/* A lease from the lease file. */
static void
load(u_int32_t addr, const struct binding *b, const char *name)
{
	struct bound *bp = get(addr);

	bp->b = *b;
	set_name(bp, name, name != NULL ? strlen(name) : 0);
}

/*
 * A lease from the lease file of an older version.  The last one for an
 * address counts.  If it is abandoned, but has a client, then the client has
 * got it later: the older version forgets to take that back.
 */
static void
import(struct lease *l)
{
	struct bound *bp;
	struct binding *b;
	u_int32_t addr;
	int unknown = l->hardware_addr.hlen == 0 && l->uid_len == 0;

	memcpy(&addr, l->ip_addr.iabuf, sizeof(addr));
	bp = get(ntohl(addr));
	b = &bp->b;
	memset(b, 0, sizeof(*b));
	set_name(bp, NULL, 0);
	if (unknown && l->ends <= cur_time)
		goto done;
	b->starts = l->starts > 0 ? l->starts : 0;
	b->end = l->ends > 0 ? l->ends : 0;
	b->cli.htype = l->hardware_addr.htype;
	b->cli.hlen = l->hardware_addr.hlen;
	memcpy(b->cli.haddr, l->hardware_addr.haddr, sizeof(b->cli.haddr));
	if (l->uid_len > 0 && l->uid_len <= BIND_IDMAX) {
		b->cli.idlen = l->uid_len;
		memcpy(b->cli.id, l->uid, l->uid_len);
	}
	bind_name(&b->cli);
	bind_import(b, cur_time);
	if (l->client_hostname != NULL)
		set_name(bp, l->client_hostname, strlen(l->client_hostname));
 done:
	free(l->uid);
	free(l->hostname);
	free(l->client_hostname);
}

/*
 * Read the lease file, or make one.  "sync" is my address on the network
 * between the servers.
 */
void
bound_open(const char *path, struct in_addr sync)
{
	struct bindsrv s;
	struct bound *bp;
	struct host_decl *hp;
	struct lease *l;
	struct shared_network *share;
	struct iaddr ia;
	u_int32_t addr;
	int i, n[2], inside = 0;

	bound_now();
	if (!bf_open(path))
		fatalx("no lease file");

	for (share = shared_networks; share != NULL; share = share->next) {
		n[0] = n[1] = 0;
		for (l = share->leases; l != NULL; l = l->next) {
			memcpy(&addr, l->ip_addr.iabuf, sizeof(addr));
			get(ntohl(addr))->lease = l;
			n[ntohl(addr) & 1]++;
		}
		if ((n[0] == 0) != (n[1] == 0))
			log_warnx("%s: all addresses are in the half of one "
			    "server", share->name);
	}
	ia.len = 4;
	for (hp = hosts; hp != NULL; hp = hp->n_host)
		if (hp->fixed_addr != NULL && tree_evaluate(hp->fixed_addr))
			for (i = 0; i + 4 <= hp->fixed_addr->len; i += 4) {
				memcpy(ia.iabuf, hp->fixed_addr->value + i, 4);
				if ((bp = find(ia)) != NULL && !bp->reserved) {
					bp->reserved = 1;
					inside++;
				}
			}
	if (inside != 0)
		log_info("%d fixed addresses of hosts are inside a range, so "
		    "they are leased like the others there", inside);

	loaded = bf_load(&s, load);
	if (loaded == BF_GOOD || loaded == BF_EDITED) {
		srv = s;
		bind_start(&srv, new_id(), ntohl(sync.s_addr), cur_time);
	} else {
		bind_new(&srv, new_id(), new_id(), ntohl(sync.s_addr),
		    cur_time, loaded == BF_BAD);
		srv.serial = 1;
	}
	if (loaded == BF_OLD) {
		/* It will be replaced, so nothing in it may be ignored. */
		read_leases(import);
		if (warnings_occurred)
			fatalx("%s: some leases can not be read; correct "
			    "that, or remove them", path);
		srv.imported = 1;
	}
	RB_FOREACH(bp, bounds, &bounds)
		bind_start_lease(&bp->b, cur_time);
	/* If there is no room for it, then it is tried again later. */
	(void)picture();
}

/* Everything is ready. */
void
bound_start(void)
{
	struct bound *bp;
	u_int n = 0;

	/* The tables of pf(4) are still what they were when I stopped. */
	RB_FOREACH(bp, bounds, &bounds) {
		if (bp->b.ver != BIND_NEVER || bp->b.avoid != 0)
			n++;
		bp->leased = bp->b.ver != BIND_NEVER;
	}
	log_info("sharing %u leases", n);
	if (loaded == BF_BAD)
		log_warnx("the lease file could not be read, all leases in it "
		    "are lost");
	else if (loaded == BF_EDITED)
		log_warnx("somebody has changed the lease file");
	else if (loaded == BF_OLD)
		log_info("the leases are from an older version");
	far_ends();
	add_timeout(cur_time, bound_timer, NULL);
}
