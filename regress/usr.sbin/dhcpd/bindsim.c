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
 * Two servers that run the code in dhcpd's bind.c, some clients, and a world
 * that does its worst: clocks that are wrong within the allowed limits,
 * messages that are lost, late, repeated and reordered, servers that crash
 * between any two steps, lease files that are lost, edited, copied from the
 * other server or restored from backups, and servers that ran an older version
 * or alone meanwhile.  No two clients may ever have a lease for the same
 * address.  When the world calms down everything has to work again within a
 * certain time.
 *
 * First some things are tried that have to work: that the servers can go on
 * when one of them is dead, deaf, new or restarted.
 *
 * With -a it takes some time in all runs before the servers meet, and their
 * clocks are set meanwhile.
 *
 * usage: bindsim [-av] [-n steps] [-r runs] [-s seed] [-t seconds]
 */

#include <sys/types.h>

#include <err.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "bind.h"

#define NADDR		4
#define NCLI		5
#define NMSG		64
#define NSNAP		6
#define NOLD		32

#define MAXIMUM(a, b)	((a) > (b) ? (a) : (b))
#define MINIMUM(a, b)	((a) < (b) ? (a) : (b))

struct disk {
	struct bindsrv	s;
	struct binding	b[NADDR];
};

struct server {
	struct bindsrv	s;
	struct binding	b[NADDR];
	struct disk	d;
	struct disk	snap[NSNAP];
	int		nsnap;
	int		up;
	int		bad;		/* the file is not the right one */
	u_int32_t	addr;
	int64_t		off;		/* the clock is wrong by this much */
	int64_t		wrong;		/* ... and by this, until it is set */
	u_int64_t	oldid;		/* before it took another one */
	int		setback;	/* the clock, when it was down */
};

struct msg {
	int		used, to;
	int		hello, want, addr;
	struct bind_hello h;
	struct binding	b;
};

static struct server	 srv[2];
/*
 * The rules can do something about a clock that has been wrong, and about a
 * lost lease file, but not about both together with a client that comes back
 * after its lease has ended.  A lease of the fast clock may look as if it
 * were running, and only the lost file knew who got the address after that.
 * It is the same if a fast clock is set right while the server is down, some
 * time after it has written the lease file.
 */
static int		 waswrong, waslost;
/*
 * The servers have started with copies of one lease file.  If they are also
 * restarted in the first second then the wrong one may take a new id.  That
 * costs a lease time without new addresses, but nothing else.
 */
static int		 twins;
static struct bind_client cli[NCLI];
static int		 samehw;
static int64_t		 held[NCLI][NADDR];
static struct msg	 net[NMSG];
static struct msg	 old[NOLD + 1];
static int64_t		 T;
static int		 lossy;		/* percent */
static int		 calm, verbose, always;
static int		 cut[2];	/* nobody hears this server */
static u_int32_t	 nextaddr;
static u_int64_t	 rnd_state, seed, step;

enum { C_NEW, C_NEWUNSENT, C_EXTOWN, C_EXTOTHER, C_REVOWN, C_REVOTHER,
	C_EARLY, C_NO, C_OTHER, C_HOLD, C_CLASH, C_ADOPT, C_REPLACE, C_LOSE,
	C_RESTORE, C_REPLACED, C_STRANGE, C_COPY, C_EDIT, C_IMPORT, C_FOUND,
	C_CRASH, C_BASE1, C_BASE2, C_THIRD, C_TWIN, C_ALONE, C_LEARN,
	C_SKEWED, C_RENUMBER, C_WRONG, C_RIGHT, C_RAISE, C_AVOID, C_CALM,
	C_RENAME, C_SINGLE, C_REPLAY, C_HUMAN, C_MAX };
static const char	*cname[C_MAX] = { "new", "new-unsent", "extend-own",
	"extend-other", "revive-own", "revive-other", "early", "refused",
	"refused-other", "holding", "clash", "adopt", "replace", "lose",
	"restore", "restore-replaced", "restore-strange", "copy", "edit",
	"import", "found", "crash", "base1", "base2", "third", "twin",
	"alone", "learn", "skewed", "renumber", "clock-wrong", "clock-right",
	"raise", "avoid", "calm", "rename", "single", "replay", "human" };
static u_int64_t	 cnt[C_MAX];

static u_int64_t
rnd(u_int64_t n)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return ((rnd_state >> 11) % n);
}

static int
pct(int p)
{
	return ((int)rnd(100) < p);
}

/* The clocks are not read at the same time, so this has to be less. */
#define OFF_CALM	(BIND_E - BIND_HELLO)

static int64_t
off(int max)
{
	return ((int64_t)rnd(2 * max + 1) - max);
}

#define NOW(i)	(T + srv[i].off + srv[i].wrong)
#define WRONG	(srv[0].wrong != 0 || srv[1].wrong != 0)

static void
fail(const char *why)
{
	printf("FAIL seed %" PRIu64 " step %" PRIu64 " time %lld: %s\n",
	    seed, step, (long long)T, why);
	exit(1);
}

static void
say(int i, const char *what, int a, int c, int64_t v)
{
	if (verbose)
		printf("%8" PRIu64 " %7lld  s%d(%+3lld) %-12s a%d c%d %lld\n",
		    step, (long long)T, i, (long long)srv[i].off, what, a, c,
		    (long long)v);
}

/* What survives a restart. */
static void
to_disk(struct bindsrv *d, const struct bindsrv *s)
{
	memset(d, 0, sizeof(*d));
	d->id = s->id;
	d->peer = s->peer;
	d->serial = s->serial;
	d->check = s->check;
	d->seen = s->seen;
	d->adopted = s->adopted;
	d->z = s->z;
	d->vouched = s->vouched;
	d->limit = s->limit;
	d->addr = s->addr;
	d->half = s->half;
	d->replaced = s->replaced;
	d->imported = s->imported;
	d->doubt = s->doubt;
	d->base1 = s->base1;
	d->base2 = s->base2;
}

static void
crash(int i)
{
	cnt[C_CRASH]++;
	say(i, "crash", 0, 0, 0);
	srv[i].up = 0;
}

/*
 * Write the state, and a record if b is not NULL.  Returns 0 if the server
 * did not survive that.
 */
static int
commit(int i, struct bindsrv *s, int a, const struct binding *b)
{
	if (!calm && rnd(800) == 0) {
		crash(i);
		return (0);
	}
	s->serial++;
	to_disk(&srv[i].d.s, s);
	if (b != NULL) {
		srv[i].d.b[a] = *b;
		srv[i].d.b[a].unconf = 0;
		srv[i].d.b[a].sent = 0;
	}
	if (!calm && rnd(800) == 0) {
		crash(i);
		return (0);
	}
	return (1);
}

static void
unconfirm(int i)
{
	int a;

	for (a = 0; a < NADDR; a++)
		bind_unconfirm(&srv[i].b[a]);
}

static void
start(int i)
{
	struct server *v = &srv[i];
	int a;

	if (v->setback && v->d.s.limit <= NOW(i) + BIND_AHEAD + 2 * BIND_E)
		waslost = 1;
	v->setback = 0;
	v->s = v->d.s;
	memcpy(v->b, v->d.b, sizeof(v->b));
	for (a = 0; a < NADDR; a++)
		bind_start_lease(&v->b[a], NOW(i));
	bind_start(&v->s, 1 + rnd(1ULL << 40), v->addr, NOW(i));
	v->up = 1;
	say(i, "start", v->s.moved, v->s.holding, v->s.check);
	if (commit(i, &v->s, 0, NULL))
		for (a = 0; a < NADDR; a++)
			v->d.b[a].mine = v->b[a].mine;
}

/* A new lease file, because the old one is no good or has been lost. */
static void
fresh(int i, int known)
{
	struct server *v = &srv[i];

	bind_new(&v->s, 1 + rnd(1ULL << 40), 1 + rnd(1ULL << 40), v->addr,
	    NOW(i), known);
	v->s.serial = 1;
	memset(v->b, 0, sizeof(v->b));
	memset(v->d.b, 0, sizeof(v->d.b));
	to_disk(&v->d.s, &v->s);
	v->up = 1;
	v->bad = 0;
	waslost = 1;
	say(i, "fresh", 0, 0, 0);
}

static struct msg *
newmsg(int i)
{
	struct msg *m;
	int k;

	for (k = 0; k < NMSG; k++)
		if (!net[k].used)
			break;
	if (k == NMSG)
		k = rnd(NMSG);
	m = &net[k];
	memset(m, 0, sizeof(*m));
	m->to = !i;
	m->used = !cut[i] && !pct(lossy);
	return (m);
}

/* Somebody keeps some of the messages, and sends them again much later. */
static void
keep(const struct msg *m)
{
	if (pct(5))
		old[rnd(NOLD)] = *m;
}

static int
tick(int i)
{
	struct bindsrv n = srv[i].s;
	struct binding b;
	int a, r;

	r = bind_tick(&n, NOW(i));
	if (r & BIND_ALONE)
		cnt[C_ALONE]++;
	if (r & BIND_COMMIT && !commit(i, &n, 0, NULL))
		return (0);
	srv[i].s = n;
	for (a = 0; a < NADDR; a++)
		if (bind_raise(&srv[i].s, &srv[i].b[a],
		    bind_own(&srv[i].s, a), NOW(i), &b)) {
			cnt[C_RAISE]++;
			if (!commit(i, &srv[i].s, a, &b))
				return (0);
			srv[i].b[a] = b;
		}
	return (1);
}

/* Some time goes by.  Sometimes the servers do nothing meanwhile. */
static void
wait_for(int n)
{
	int i, k;

	if (pct(10)) {
		T += n;
		return;
	}
	for (; n > 0; n -= k) {
		k = 1 + rnd(MINIMUM(n, BIND_CONTACT - 2));
		T += k;
		for (i = 0; i < 2; i++)
			if (srv[i].up == 1)
				tick(i);
	}
}

static void
send_hello(int i, int other)
{
	struct bind_sum sum;
	struct msg *m;
	int a;

	memset(&sum, 0, sizeof(sum));
	for (a = 0; a < NADDR; a++)
		bind_count(&sum, &srv[i].b[a], bind_own(&srv[i].s, a));
	m = newmsg(i);
	m->hello = 1;
	bind_hello_make(&srv[i].s, &sum, other, NOW(i), &m->h);
	keep(m);
}

/* [MarkSent, SendRec] */
static void
send_rec(int i, int a, int asked)
{
	struct binding *b = &srv[i].b[a], n;
	struct msg *m;

	if (!bind_may_send(&srv[i].s, b, asked, NOW(i)))
		return;
	if (b->unsent) {
		n = *b;
		n.unsent = 0;
		if (!commit(i, &srv[i].s, a, &n))
			return;
		*b = n;
	}
	b->sent = NOW(i);
	m = newmsg(i);
	m->addr = a;
	m->want = b->unconf;
	m->b = *b;
	m->b.unconf = m->b.unsent = 0;
	m->b.sent = m->b.mine = 0;
	m->h.from = srv[i].s.id;
	m->h.run = srv[i].s.run;
	m->h.serial = srv[i].s.serial;
	keep(m);
}

static void
got_hello(int i, const struct bind_hello *h)
{
	struct bindsrv n = srv[i].s;
	int r;

	r = bind_hello_recv(&n, NOW(i), h);
	if (r & BIND_THIRD)
		cnt[C_THIRD]++;
	if (r & BIND_SKEWED)
		cnt[C_SKEWED]++;
	if (r & BIND_SAMEID)
		cnt[C_TWIN]++;
	if (r & BIND_LOST) {
		/* The other one may know a copy by the name it had before. */
		if (!srv[i].bad && !(twins && (srv[i].s.peer == 0 ||
		    h->peer == srv[i].oldid)))
			fail("a good lease file is taken for a bad one");
		cnt[C_FOUND]++;
		fresh(i, 1);
		return;
	}
	if (r & BIND_CHECKED && srv[i].bad)
		fail("a bad lease file is taken for a good one");
	if (r & BIND_ADOPTED) {
		if (!n.imported)
			srv[i].bad = 0;
		cnt[n.replaced ? C_REPLACE : C_ADOPT]++;
		say(i, "adopt", n.replaced, 0, n.peer);
	}
	if (n.base1 && !srv[i].s.base1)
		cnt[C_BASE1]++;
	if (n.base2 && !srv[i].s.base2)
		cnt[C_BASE2]++;
	if (r & BIND_RENAME) {
		cnt[C_RENAME]++;
		srv[i].oldid = n.id;
		n.id = 1 + rnd(1ULL << 40);
		if (commit(i, &n, 0, NULL))
			srv[i].s = n;
		return;
	}
	if (r & BIND_COMMIT && !commit(i, &n, 0, NULL))
		return;
	srv[i].s = n;
	if (r & BIND_RESEND)
		unconfirm(i);
	if (r & BIND_REPLY && tick(i))
		send_hello(i, 1);
}

static void
got_rec(int i, const struct msg *m)
{
	struct server *v = &srv[i];
	struct binding n;
	int from, r;

	from = bind_from(&v->s, m->h.from, m->h.run, m->h.serial);
	if (from == 0)
		return;
	r = bind_recv(&v->s, &v->b[m->addr], &m->b, from, &n);
	if (n.ver == BIND_CLASH && v->b[m->addr].ver != BIND_CLASH)
		cnt[C_CLASH]++;
	if (r) {
		cnt[C_LEARN]++;
		if (!commit(i, &v->s, m->addr, &n))
			return;
	}
	v->b[m->addr] = n;
	if (m->want)
		send_rec(i, m->addr, 1);
}

/* A client asks a server for an address. */
static void
ask(int i, int c, int a)
{
	struct server *v = &srv[i];
	struct binding n, *b = &v->b[a];
	int own = bind_own(&v->s, a), holds, r, len, d;
	int64_t ahead = NOW(!i) - NOW(i);

	if (b->avoid > NOW(i) && !bind_same(b, &cli[c]))
		return;
	/*
	 * Some clients come back after their lease has ended.  If they do so
	 * with one that an older version gave to somebody else as well, then
	 * there is nothing that we can do about it.
	 */
	holds = held[c][a] > T ? !pct(20) : !WRONG && !(waswrong && waslost) &&
	    b->ver != BIND_RUNNING && pct(20);
	len = 1 + rnd(BIND_LEASE);
	if (v->s.holding)
		cnt[C_HOLD]++;
	r = bind_grant(&v->s, b, own, &cli[c], len, NOW(i), holds, &n);
	if (r != BIND_YES) {
		cnt[r == BIND_NO ? C_NO : C_OTHER]++;
		return;
	}
	if (v->s.peer == 0 || v->s.holding)
		fail("somebody is served too early");
	if (n.ver != b->ver)
		cnt[b->end + BIND_GM <= v->s.z ? C_NEW : C_NEWUNSENT]++;
	else if (own ? !v->s.base1 : !v->s.base2)
		cnt[C_EARLY]++;
	else if (b->end > NOW(i))
		cnt[own ? C_EXTOWN : C_EXTOTHER]++;
	else
		cnt[own ? C_REVOWN : C_REVOTHER]++;
	/* If I can hear a server with a later time then I use that. */
	if (bind_contact(&v->s, NOW(i)) && v->s.skew > 4 * BIND_E &&
	    v->s.skew > ahead - BIND_GM && n.end < NOW(!i) + len -
	    2 * BIND_GM - MAXIMUM(ahead - BIND_LEASE, 0))
		fail("a lease ends too early for the other server");
	say(i, n.ver != b->ver ? "NEW" : "extend", a, c, len);
	if (!commit(i, &v->s, a, &n))
		return;
	v->b[a] = n;

	/* The ACK is on its way.  From now on the client may use it. */
	for (d = 0; d < NCLI; d++)
		if (d != c && held[d][a] > T)
			fail("two clients have the same address");
	held[c][a] = MAXIMUM(held[c][a],
	    T + (int64_t)rnd(BIND_DL + 1) + len);
	if (bind_contact(&v->s, NOW(i)))
		send_rec(i, a, 0);
}

/* The address does not seem to be free. */
static void
avoid(int i, int a)
{
	struct server *v = &srv[i];
	struct binding n;

	if (!bind_avoid(&v->b[a], NOW(i) + rnd(BIND_LEASE), &n))
		return;
	cnt[C_AVOID]++;
	if (commit(i, &v->s, a, &n))
		v->b[a] = n;
}

/* The clock is set, to the wrong time or to the right one. */
static void
set_clock(int i, int64_t by)
{
	struct server *v = &srv[i];
	int a;

	v->wrong += by;
	waswrong = 1;
	cnt[v->wrong != 0 ? C_WRONG : C_RIGHT]++;
	say(i, "clock", 0, 0, by);
	if (!v->up) {
		v->setback |= by < 0;
		return;
	}
	bind_step(&v->s, by, NOW(i), 1 + rnd(1ULL << 40));
	v->s.serial++;
	to_disk(&v->d.s, &v->s);
	for (a = 0; a < NADDR; a++) {
		bind_step_lease(&v->b[a], by, NOW(i));
		v->d.b[a] = v->b[a];
		v->d.b[a].unconf = 0;
	}
}

/*
 * A server of an older version, or one that does not share its leases, gives
 * the addresses to anybody when it knows nothing of a lease.  That it does the
 * right thing as far as it can is not tested here.
 */
static void
old_server(int i, int n)
{
	struct binding *b;
	int a, c, d, len;

	while (n-- > 0) {
		T += rnd(pct(10) ? BIND_LEASE : 20);
		if (srv[!i].up == 1 && !tick(!i))
			start(!i);
		a = rnd(NADDR);
		c = samehw ? 1 + rnd(NCLI - 1) : rnd(NCLI);
		b = &srv[i].b[a];
		for (d = 0; d < NCLI; d++)
			if (d != c && held[d][a] > T)
				break;
		if (d < NCLI)
			continue;
		if (held[c][a] > T && pct(20)) {
			say(i, "old-release", a, c, 0);
			held[c][a] = 0;
			b->end = NOW(i);
			continue;
		}
		len = 1 + rnd(BIND_LEASE);
		say(i, "old-lease", a, c, len);
		memset(b, 0, sizeof(*b));
		b->cli = cli[c];
		b->end = NOW(i) + len;
		/* The client uses what it was told last. */
		held[c][a] = T + (int64_t)rnd(BIND_DL + 1) + len;
	}
}

/* Its lease file is taken over. */
static void
take_over(int i)
{
	struct server *v = &srv[i];
	int a;

	for (a = 0; a < NADDR; a++) {
		if (v->b[a].end != 0) {
			v->b[a].ver = 0;
			v->b[a].starts = v->b[a].mine = v->b[a].avoid = 0;
			v->b[a].unsent = 0;
			bind_import(&v->b[a], NOW(i));
		}
		v->d.b[a] = v->b[a];
	}
	v->s.imported = v->d.s.imported = 1;
	unconfirm(i);
}

static void
lose(int i)
{
	if (WRONG)
		return;
	/* The other one must have had a peer, and a good file. */
	if (srv[!i].d.s.peer == 0 || srv[!i].bad || srv[i].bad)
		return;
	cnt[C_LOSE]++;
	say(i, "lose", 0, 0, 0);
	fresh(i, 0);
}

static void
deliver(struct msg *m)
{
	struct msg c = *m;

	if (!pct(5))
		m->used = 0;
	if (!srv[c.to].up)
		return;
	if (c.hello)
		got_hello(c.to, &c.h);
	else
		got_rec(c.to, &c);
}

/* Is there anything that should not have to wait? */
static int
hurry(int i)
{
	return (srv[i].s.peer == 0 || srv[i].s.holding || srv[i].s.check ||
	    !srv[i].s.base1 || !srv[i].s.base2);
}

/* A second goes by, and everything works as it should. */
static void
second(void)
{
	struct msg m;
	int i, k, a, again;

	T++;
	for (i = 0; i < 2; i++) {
		if (srv[i].up == -1)
			continue;
		if (!srv[i].up)
			start(i);
		tick(i);
		if (T % BIND_HELLO == 0 || hurry(i))
			send_hello(i, 0);
		for (a = 0; a < NADDR; a++)
			if (srv[i].b[a].unconf &&
			    NOW(i) - srv[i].b[a].sent >= 2)
				send_rec(i, a, 0);
	}
	for (again = 0; again < 4; again++)
		for (k = 0; k < NMSG; k++)
			if (net[k].used) {
				m = net[k];
				net[k].used = 0;
				if (srv[m.to].up != 1)
					continue;
				if (m.hello)
					got_hello(m.to, &m.h);
				else
					got_rec(m.to, &m);
			}
}

/*
 * A server that has just been started meets one that has imported an old lease
 * file.  Neither of them can know who is right, so somebody has to remove one
 * of the files.
 */
static void
human(void)
{
	int i;

	for (i = 0; i < 2; i++)
		if (srv[i].bad && srv[i].s.peer == 0 && srv[!i].s.holding &&
		    srv[!i].s.doubt) {
			cnt[C_HUMAN]++;
			fresh(i, 0);
		}
}

static void
calm_down(void)
{
	int i, a, k, wait;

	k = lossy;
	calm = 1;
	lossy = 0;
	for (i = 0; i < 2; i++) {
		if (!srv[i].up)
			start(i);
		if (srv[i].wrong != 0)
			set_clock(i, -srv[i].wrong);
		srv[i].off = off(OFF_CALM);
	}
	/* start alone, replace a peer, wait, and let the last lease end */
	wait = BIND_CHECK + 2 * BIND_GONE + BIND_WAIT + BIND_LEASE +
	    2 * BIND_GM + 60;
	for (i = 0; i < wait; i++) {
		second();
		if (i == BIND_CHECK + BIND_GONE)
			human();
	}
	for (i = 0; i < 2; i++) {
		if (srv[i].bad)
			fail("calm: a bad lease file has not been found");
		if (srv[i].s.holding || srv[i].s.check || srv[i].s.moved)
			fail("calm: not checked");
		if (!srv[i].s.base1 || !srv[i].s.base2)
			fail("calm: no base");
		if (srv[i].s.half == srv[!i].s.half)
			fail("calm: same half");
		for (a = 0; a < NADDR; a++) {
			if (srv[i].b[a].unconf || srv[i].b[a].unsent)
				fail("calm: not confirmed");
			if (!bind_equal(&srv[i].b[a], &srv[!i].b[a]))
				fail("calm: the servers disagree");
			if (bind_own(&srv[i].s, a) &&
			    srv[i].b[a].end + BIND_GM + 4 * BIND_E + 10 < T &&
			    !bind_may_create(&srv[i].s, &srv[i].b[a], 1,
			    NOW(i)))
				fail("calm: a free address cannot be used");
		}
	}
	cnt[C_CALM]++;
	lossy = k;
	calm = 0;
}

/*
 * The server is started with a file that is not its own newest one.  It must
 * find out, or, if both servers have been replaced since then, wait until
 * somebody removes the file.
 */
static void
start_bad(int i)
{
	int k, away, n = lossy;

	srv[i].bad = 1;
	calm = 1;
	lossy = 0;
	if (!srv[!i].up)
		start(!i);
	start(i);
	/* It does nothing for some time, and then it is asked first. */
	if (pct(20)) {
		T += rnd(3 * BIND_CHECK);
		tick(i);
		ask(i, rnd(NCLI), rnd(NADDR));
	}
	for (k = 0; k < BIND_CHECK - 5 && srv[i].bad; k++) {
		if (pct(30))
			ask(rnd(2), rnd(NCLI), rnd(NADDR));
		second();
	}
	/* If it has got no peer then it is a newcomer to the other one. */
	if (srv[i].bad && srv[i].s.peer != 0) {
		cnt[C_STRANGE]++;
		/* It does not forget that when the other one is gone. */
		away = pct(50);
		if (away)
			srv[!i].up = -1;
		for (k = 0; k < 3 * BIND_GONE && srv[i].bad; k++) {
			if (!srv[i].s.holding || !srv[i].s.doubt)
				fail("a bad lease file has not been found");
			if (pct(30))
				ask(away ? i : rnd(2), rnd(NCLI), rnd(NADDR));
			if (rnd(100) == 0)
				srv[i].up = 0;
			second();
		}
		if (away)
			srv[!i].up = 0;
		if (srv[i].bad)
			fresh(i, 0);
	}
	lossy = n;
	calm = 0;
}

static struct bindsrv *
state(int i)
{
	return (srv[i].up ? &srv[i].s : &srv[i].d.s);
}

/*
 * The file is replaced by a backup.  What the other server has not heard of
 * cannot be found out, so it must have heard something since then.
 */
static void
restore(int i)
{
	struct bindsrv *o = state(!i);
	struct disk *d;
	int k = rnd(NSNAP);

	if (WRONG)
		return;
	if (k >= srv[i].nsnap || srv[!i].bad || srv[i].bad || o->peer == 0)
		return;
	d = &srv[i].snap[k];
	if (d->s.id == o->peer ? o->seen <= (d->s.check != 0 ? d->s.check :
	    d->s.serial) : d->s.id == state(i)->id)
		return;
	if (d->s.peer == 0) {
		/* What it does not know it finds out when it is adopted. */
		cnt[C_IMPORT]++;
		say(i, "restore-first", k, d->s.id == o->peer, d->s.serial);
		srv[i].d = *d;
		start(i);
		srv[i].bad = 1;
		if (d->s.id == o->peer)
			start_bad(i);
		return;
	}
	say(i, "restore", k, d->s.id == o->peer, d->s.serial);
	srv[i].d = *d;
	cnt[d->s.id == o->peer ? C_RESTORE : C_REPLACED]++;
	start_bad(i);
}

/* The file is replaced by that of the other server. */
static void
copy(int i)
{
	if (WRONG || srv[!i].bad || srv[i].bad || srv[!i].d.s.peer == 0 ||
	    srv[!i].d.s.addr != srv[!i].addr || srv[!i].d.s.check != 0)
		return;
	cnt[C_COPY]++;
	say(i, "copy", 0, 0, 0);
	srv[i].d = srv[!i].d;
	start_bad(i);
}

/* Somebody deletes an entry from the file.  The other server has it. */
static void
edit(int i)
{
	int a, k, n = lossy;

	if (WRONG || srv[!i].bad || srv[i].bad || !srv[i].up || !srv[!i].up ||
	    srv[i].s.check != 0 || srv[!i].s.check != 0 ||
	    srv[i].s.peer != srv[!i].s.id || srv[!i].s.peer != srv[i].s.id)
		return;
	for (a = 0; a < NADDR; a++)
		if (srv[i].b[a].unconf || srv[i].b[a].unsent ||
		    srv[i].b[a].mine > srv[i].b[a].end)
			return;
	cnt[C_EDIT]++;
	a = rnd(NADDR);
	say(i, "edit", a, 0, 0);
	memset(&srv[i].d.b[a], 0, sizeof(srv[i].d.b[a]));
	calm = 1;
	lossy = 0;
	start(i);
	for (k = 0; k < BIND_CHECK; k++) {
		if (pct(30))
			ask(rnd(2), rnd(NCLI), rnd(NADDR));
		second();
	}
	lossy = n;
	calm = 0;
}

/*
 * The file is lost, and one of the old version is found in a backup.  That is
 * only seen when the other server takes this one as its new peer.
 */
static void
import(int i)
{
	struct server *v = &srv[i];
	int a, k = rnd(NSNAP);

	if (samehw || WRONG || srv[!i].d.s.peer == 0 || srv[!i].bad || v->bad ||
	    k >= v->nsnap)
		return;
	cnt[C_IMPORT]++;
	fresh(i, 0);
	v->bad = 1;
	for (a = 0; a < NADDR; a++) {
		v->b[a] = v->snap[k].b[a];
		if (v->b[a].ver == BIND_NEVER || v->b[a].ver == BIND_CLASH)
			memset(&v->b[a], 0, sizeof(v->b[a]));
		else {
			if (pct(50)) {
				v->b[a].cli.idlen = 0;
				bind_name(&v->b[a].cli);
			}
			v->b[a].avoid = v->b[a].unsent = 0;
			bind_import(&v->b[a], NOW(i));
		}
		v->d.b[a] = v->b[a];
	}
	v->s.imported = v->d.s.imported = 1;
	unconfirm(i);
}

/*
 * The other server is out of use for a day or more.  Then this one is started
 * alone, without the options for sharing its leases, and gives addresses of
 * both halves to anybody.  Later they are to share their leases again, but
 * somebody forgets to remove the old lease file of the other one.
 */
static void
single(int i)
{
	struct server *v = &srv[i];
	int k;

	if (samehw || WRONG || !v->up || v->bad || srv[!i].bad ||
	    v->s.holding || v->s.peer == 0 || srv[!i].d.s.peer == 0)
		return;
	cnt[C_SINGLE]++;
	say(i, "single", 0, 0, 0);
	srv[!i].up = -1;
	for (k = rnd(20); k > 0; k--) {
		T += rnd(40);
		if (!tick(i))
			start(i);
		ask(i, rnd(NCLI), rnd(NADDR));
		if (!v->up)
			start(i);
	}
	T += BIND_WAIT;
	old_server(i, rnd(40));
	bind_new(&v->s, 1 + rnd(1ULL << 40), 1 + rnd(1ULL << 40), v->addr,
	    NOW(i), 0);
	v->s.serial = 1;
	to_disk(&v->d.s, &v->s);
	take_over(i);
	srv[!i].up = 0;
	start_bad(!i);
}

static void
init(void)
{
	struct binding *b;
	int a, c, i, k, h;

	twins = pct(10);
	memset(srv, 0, sizeof(srv));
	memset(net, 0, sizeof(net));
	memset(old, 0, sizeof(old));
	memset(held, 0, sizeof(held));
	memset(cli, 0, sizeof(cli));
	T = 1000000;
	calm = 1;
	lossy = 0;
	/* One machine that is two clients, one of them with an identifier. */
	samehw = pct(30);
	for (c = 0; c < NCLI; c++) {
		cli[c].htype = 1;
		cli[c].hlen = 6;
		cli[c].haddr[5] = samehw && c == 1 ? 1 : c + 1;
		if (c & 1) {
			cli[c].idlen = 8;
			memcpy(&cli[c].id[1], cli[c].haddr, 6);
		}
		bind_name(&cli[c]);
	}
	nextaddr = 1;
	for (i = 0; i < 2; i++) {
		srv[i].off = off(OFF_CALM);
		srv[i].addr = nextaddr++;
		fresh(i, 0);
	}
	/* Two lease files of the old version, which need not agree. */
	for (a = 0; a < NADDR; a++) {
		h = twins ? 0 : rnd(2);
		for (i = 0; i < 2; i++) {
			if (pct(30))
				continue;
			b = &srv[i].b[a];
			c = samehw ? 1 + rnd(NCLI - 1) : rnd(NCLI);
			b->cli = cli[c];
			b->end = T - 300 + rnd(300 + BIND_LEASE);
			if (!samehw && pct(30)) {
				b->cli.idlen = 0;
				bind_name(&b->cli);
			}
			if (i == h) {
				k = b->end + rnd(BIND_E + BIND_DL + 1);
				held[c][a] = k;
			}
			if (pct(10))		/* abandoned */
				memset(&b->cli, 0, sizeof(b->cli));
			bind_import(b, NOW(i));
			if (b->ver == BIND_NEVER && i == h)
				held[c][a] = 0;
			srv[i].d.b[a] = *b;
		}
		/* the same client, known by its hardware address only */
		if (!samehw && pct(50) && srv[h].b[a].ver != BIND_NEVER) {
			b = &srv[!h].b[a];
			*b = srv[h].b[a];
			b->cli.idlen = 0;
			bind_name(&b->cli);
			b->end -= rnd(50);
			b->ver = 0;
			bind_import(b, NOW(!h));
			srv[!h].d.b[a] = *b;
		}
	}
	for (i = 0; i < 2; i++) {
		srv[i].s.imported = srv[i].d.s.imported = 1;
		unconfirm(i);
	}
	/* The other one goes on with the old version for some time. */
	if (!twins && pct(50)) {
		i = rnd(2);
		srv[i].up = -1;
		old_server(i, rnd(40));
		take_over(i);
		srv[i].up = 1;
	}
	/* Somebody thinks that the second server needs a copy of the file. */
	if (twins) {
		srv[1].d = srv[0].d;
		start(1);
	}
	calm = 0;
	waswrong = waslost = 0;
}

/*
 * What may happen, and how often.  Every run has its own mixture: some of the
 * rare things do not happen at all, and others all the time.
 */
enum { E_TIME, E_WHILE, E_AGES, E_OFF, E_LOSSY, E_CRASH, E_LOSE, E_RESTORE,
	E_COPY, E_EDIT, E_IMPORT, E_RENUMBER, E_SNAP, E_CALM, E_WRONG, E_BOTH,
	E_RIGHT, E_AVOID, E_SINGLE, E_REPLAY, E_DELIVER, E_HELLO, E_SEND,
	E_ASK, E_MAX };
static const struct {
	int		weight, rare;
} event[E_MAX] = {
	[E_TIME] =	{ 1500, 0 },
	[E_WHILE] =	{ 80, 0 },
	[E_AGES] =	{ 30, 0 },
	[E_OFF] =	{ 90, 0 },
	[E_LOSSY] =	{ 30, 0 },
	[E_CRASH] =	{ 10, 1 },
	[E_LOSE] =	{ 2, 1 },
	[E_RESTORE] =	{ 8, 1 },
	[E_COPY] =	{ 1, 1 },
	[E_EDIT] =	{ 4, 1 },
	[E_IMPORT] =	{ 1, 1 },
	[E_RENUMBER] =	{ 2, 1 },
	[E_SNAP] =	{ 22, 0 },
	[E_CALM] =	{ 1, 0 },
	[E_WRONG] =	{ 3, 1 },
	[E_BOTH] =	{ 2, 1 },
	[E_RIGHT] =	{ 10, 1 },
	[E_AVOID] =	{ 16, 1 },
	[E_SINGLE] =	{ 1, 1 },
	[E_REPLAY] =	{ 100, 0 },
	[E_DELIVER] =	{ 4190, 0 },
	[E_HELLO] =	{ 1200, 0 },
	[E_SEND] =	{ 1400, 0 },
	[E_ASK] =	{ 1400, 0 },
};

/* Two clocks are wrong by the same amount, or they differ a lot. */
static int64_t
wrong_by(void)
{
	return (4 * BIND_GM * (1 + rnd(pct(50) ? 2 : 8)));
}

static void
clock_wrong(int i)
{
	/* If it is fast at the start then nobody can tell. */
	if (srv[i].wrong == 0 && !srv[i].bad && (srv[i].up || pct(50)))
		set_clock(i, srv[i].up && pct(50) ? wrong_by() : -wrong_by());
}

/*
 * Is it all right if the clock is set when the server is down?  Not if it is
 * slow and somebody has got a lease from it, as the end in the lease file is
 * too early.
 */
static int
unseen(int i)
{
	int a, c;

	for (a = 0; a < NADDR; a++)
		for (c = 0; c < NCLI; c++)
			if (held[c][a] > T &&
			    srv[i].d.b[a].end + BIND_GM - BIND_E <
			    held[c][a])
				return (0);
	return (1);
}

static void
clock_right(int i)
{
	if (srv[i].wrong != 0 && (srv[i].up || unseen(i)))
		set_clock(i, -srv[i].wrong);
}

/*
 * It takes some time before the servers hear each other well, and meanwhile
 * they are restarted, and their clocks are set.
 */
static void
apart(void)
{
	int i, k, n = 1 + rnd(16), some = pct(50);

	lossy = 100;
	while (n-- > 0) {
		i = rnd(2);
		switch (rnd(5 + some)) {
		case 5:
			lossy = 50 + rnd(50);
			for (k = rnd(6); k > 0; k--)
				second();
			lossy = 100;
			break;
		case 0:
			if (srv[i].up)
				crash(i);
			break;
		case 1:
			if (!srv[i].up)
				start(i);
			break;
		case 2:
			clock_wrong(i);
			break;
		case 3:
			clock_right(i);
			break;
		case 4:
			wait_for(rnd(pct(50) ? 40 : BIND_LEASE));
			break;
		}
	}
	for (i = 0; i < 2; i++) {
		if (!srv[i].up)
			start(i);
		clock_right(i);
	}
	lossy = pct(50) ? 80 : 0;
}

static void
run(u_int64_t steps)
{
	static const int l[] = { 0, 0, 10, 40, 80, 100 };
	static const int f[] = { 0, 1, 1, 4, 16 };
	int64_t by;
	int weight[E_MAX], sum, e, i, k, best;

	init();
	for (e = sum = 0; e < E_MAX; e++) {
		weight[e] = event[e].weight;
		if (event[e].rare)
			weight[e] *= f[rnd(5)];
		sum += weight[e];
	}
	steps = steps / 20 + rnd(steps);
	step = 0;
	if (!twins && (pct(20) || always))
		apart();
	for (; step < steps; step++) {
		i = rnd(2);
		k = rnd(sum);
		for (e = 0; k >= weight[e]; e++)
			k -= weight[e];
		switch (e) {
		case E_TIME:
			T += rnd(3);
			break;
		case E_WHILE:
			wait_for(rnd(40));
			break;
		case E_AGES:
			wait_for(rnd(3 * BIND_LEASE));
			break;
		case E_OFF:
			srv[i].off = off(BIND_E);
			break;
		case E_LOSSY:
			lossy = l[rnd(6)];
			break;
		case E_CRASH:
			if (srv[i].up)
				crash(i);
			break;
		case E_LOSE:
			lose(i);
			break;
		case E_RESTORE:
			restore(i);
			break;
		case E_COPY:
			copy(i);
			break;
		case E_EDIT:
			edit(i);
			break;
		case E_IMPORT:
			import(i);
			break;
		case E_RENUMBER:
			/* new addresses on the sync network */
			cnt[C_RENUMBER]++;
			srv[0].addr = nextaddr++;
			srv[1].addr = nextaddr++;
			srv[0].up = srv[1].up = 0;
			break;
		case E_SNAP:
			if (srv[i].nsnap < NSNAP)
				srv[i].snap[srv[i].nsnap++] = srv[i].d;
			else
				srv[i].snap[rnd(NSNAP)] = srv[i].d;
			break;
		case E_CALM:
			calm_down();
			break;
		case E_WRONG:
			clock_wrong(i);
			break;
		case E_BOTH:
			/* they ask the same time server */
			if (WRONG || srv[0].bad || srv[1].bad || !srv[0].up ||
			    !srv[1].up)
				break;
			by = pct(50) ? wrong_by() : -wrong_by();
			set_clock(0, by);
			set_clock(1, by);
			break;
		case E_RIGHT:
			clock_right(i);
			break;
		case E_AVOID:
			if (srv[i].up)
				avoid(i, rnd(NADDR));
			break;
		case E_SINGLE:
			single(i);
			break;
		case E_REPLAY:
			/* anybody may get it, also the one who has sent it */
			old[NOLD] = old[rnd(NOLD)];
			if (old[NOLD].h.from == 0)
				break;
			cnt[C_REPLAY]++;
			old[NOLD].to = i;
			deliver(&old[NOLD]);
			break;
		case E_DELIVER:
			/* usually the oldest one first */
			for (best = -1, k = 0; k < NMSG; k++)
				if (net[k].used && (best == -1 || pct(20)))
					best = k;
			if (best != -1)
				deliver(&net[best]);
			break;
		default:
			if (!srv[i].up) {
				if (pct(10))
					start(i);
				break;
			}
			if (!tick(i))
				break;
			k = rnd(NADDR);
			if (e == E_HELLO)
				send_hello(i, 0);
			else if (e == E_ASK)
				ask(i, rnd(NCLI), k);
			else if (srv[i].b[k].unconf)
				send_rec(i, k, 0);
			break;
		}
	}
	calm_down();
}

/*
 * Things that have to work.
 */

static void
pass(int seconds)
{
	while (seconds-- > 0)
		second();
}

/* Does the client get the address from this server, for so long? */
static int
lease(int i, int c, int a, int len)
{
	struct server *v = &srv[i];
	struct binding n;
	int d;

	if (bind_grant(&v->s, &v->b[a], bind_own(&v->s, a), &cli[c], len,
	    NOW(i), held[c][a] > T, &n) != BIND_YES)
		return (0);
	commit(i, &v->s, a, &n);
	v->b[a] = n;
	for (d = 0; d < NCLI; d++)
		if (d != c && held[d][a] > T)
			fail("two clients have the same address");
	held[c][a] = MAXIMUM(held[c][a], T + len);
	send_rec(i, a, 0);
	return (1);
}

static void
must(int ok, const char *what)
{
	if (!ok)
		fail(what);
}

static void
two_new(void)
{
	int i;

	init();
	memset(held, 0, sizeof(held));
	for (i = 0; i < 2; i++)
		fresh(i, 0);
	calm = 1;
	lossy = 0;
	pass(4);
	for (i = 0; i < 2; i++)
		must(srv[i].s.base1 && srv[i].s.base2, "no base");
}

static void
availability(void)
{
	int a, i, k, x, y;

	/* An address of my own, and one of the other server. */
	two_new();
	for (i = 0; i < 2; i++) {
		a = bind_own(&srv[i].s, 0) ? 0 : 1;
		must(lease(i, i, a, 100), "new client");
		must(!lease(i, 2, !a, 100), "address of the other server");
		pass(3);
		must(lease(!i, i, a, 100), "renewal from the other server");
		must(!lease(i, 3, a, 100), "address in use");
	}
	pass(100 + BIND_GM + 2 * BIND_E + BIND_HELLO + 1);
	for (i = 0; i < 2; i++) {
		a = bind_own(&srv[i].s, 0) ? 0 : 1;
		must(lease(i, 3, a, 100), "address that is free again");
	}

	/* The other server is dead (0), deaf (1) or mute (2). */
	for (k = 0; k < 3; k++) {
		two_new();
		x = bind_own(&srv[0].s, 0) ? 0 : 1;
		y = !x;
		must(lease(0, 0, x, 100) && lease(1, 1, y, 100), "new client");
		pass(3);
		if (k == 0)
			srv[1].up = -1;
		else
			cut[k == 1 ? 0 : 1] = 1;
		for (i = 0; i < 20; i++) {
			pass(50);
			must(lease(0, 1, y, 100), "client of the other one");
			must(!lease(0, 2, y, 100), "not mine");
		}
		/* The first one was given while the other one was there. */
		must(!lease(0, 2, x, 100), "it may have been renewed");
		for (i = 0; i < 5; i++) {
			must(lease(0, 2 + i % 2, x + 2, 100), "reuse alone");
			pass(100 + BIND_GM + 2 * BIND_E);
		}
		/* I am restarted, and somebody comes back late. */
		pass(500);
		srv[0].up = 0;
		pass(BIND_CHECK + 1);
		must(lease(0, 1, y, 100), "back after a restart");
		must(lease(0, 0, x, 100), "back after a restart");
		/* The other one comes back. */
		if (k == 0)
			srv[1].up = 0;
		cut[0] = cut[1] = 0;
		pass(2 * BIND_HELLO + 3);
		must(lease(1, 1, y, 100) && lease(1, 0, x, 100), "both back");
		pass(100 + BIND_GM + 2 * BIND_E + BIND_HELLO + 1);
		must(lease(1, 3, y, 100) && lease(0, 4, x, 100), "all is well");
	}

	/* Both are restarted, with new addresses. */
	two_new();
	must(lease(0, 0, x = bind_own(&srv[0].s, 0) ? 0 : 1, 100), "new");
	pass(3);
	srv[0].addr = nextaddr++;
	srv[1].addr = nextaddr++;
	srv[0].up = srv[1].up = 0;
	pass(5);
	must(lease(1, 0, x, 100) && lease(0, 1, x + 2, 100), "new addresses");

	/*
	 * Somebody starts a copy of a server when it is not connected, and
	 * connects it later.  Nobody new gets an address from either.
	 */
	two_new();
	x = bind_own(&srv[0].s, 0) ? 0 : 1;
	must(lease(0, 0, x, 100), "new client");
	pass(3);
	srv[1].d = srv[0].d;
	srv[1].up = 0;
	cut[0] = cut[1] = 1;
	pass(BIND_CHECK + 1);
	must(lease(1, 1, x + 2, 100), "it can not know");
	must(!srv[0].s.holding && !srv[1].s.holding, "both serve");
	cut[0] = cut[1] = 0;
	pass(2 * BIND_HELLO + 3);
	for (i = 0; i < 20; i++) {
		must(srv[0].s.id == srv[1].s.id, "still twins");
		must(!lease(0, 2, x + 2, 10) && !lease(1, 2, x, 10), "twins");
		pass(10);
	}

	/*
	 * A server is started with a wrong clock.  It leaves everything to the
	 * other one, unless that is dead.
	 */
	for (k = 0; k < 4; k++) {
		two_new();
		x = bind_own(&srv[0].s, 0) ? 0 : 1;
		y = !x;
		must(lease(0, 0, x, 100) && lease(1, 1, y, 100), "new client");
		pass(3);
		srv[1].up = 0;
		srv[1].wrong = k & 1 ? -1000 : 1000;
		if (k & 2)
			srv[0].up = -1;
		pass(1);
		for (i = 0; i < 2 * BIND_CHECK; i += 10) {
			pass(10);
			if ((k & 2) == 0) {
				must(!lease(1, 0, x, 100) &&
				    !lease(1, 1, y, 100), "wrong clock");
				must(lease(0, 0, x, 100) &&
				    lease(0, 1, y, 100), "right clock");
			}
		}
		if (k & 2)
			must(!srv[1].s.holding, "alone with a wrong clock");
		else {
			set_clock(1, -srv[1].wrong);
			pass(2 * BIND_HELLO);
			must(lease(1, 1, y, 100), "right clock again");
		}
	}

	/*
	 * Both are started, and their clocks differ.  The one that is behind
	 * goes on, and the other one waits until they agree.
	 */
	for (k = 0; k < 2; k++) {
		two_new();
		x = bind_own(&srv[0].s, 0) ? 0 : 1;
		y = !x;
		must(lease(0, 0, x, 100) && lease(1, 1, y, 100), "new client");
		pass(3);
		srv[0].up = srv[1].up = 0;
		srv[1].wrong = k ? -1000 : 1000;
		for (i = 0; i < 2 * BIND_SETTLE; i += 10) {
			pass(10);
			if (i < BIND_CHECK - 10)
				continue;
			must(!lease(!k, 0, x, 100) && !lease(!k, 1, y, 100),
			    "the clock that is ahead");
			/* The other lease may be over, says the other clock. */
			if (i >= BIND_CHECK)
				must(lease(k, k, k ? y : x, 100),
				    "the clock that is behind");
		}
		set_clock(1, -srv[1].wrong);
		pass(2 * BIND_HELLO);
		must(lease(0, 0, x, 100) && lease(1, 1, y, 100),
		    "right clocks again");
		pass(100 + BIND_GM + 2 * BIND_E + BIND_HELLO + BIND_LEASE);
		must(lease(0, 2, x, 100) && lease(1, 3, y, 100), "no harm");
	}

	/*
	 * Somebody sends an old message again and again, from a server that
	 * had another peer.  That does not keep me from serving my clients.
	 */
	two_new();
	x = bind_own(&srv[0].s, 0) ? 0 : 1;
	must(lease(0, 0, x, 100), "new client");
	pass(3);
	send_hello(1, 0);
	for (k = 0; !net[k].used; k++)
		;
	old[NOLD] = net[k];
	old[NOLD].h.from++;
	old[NOLD].h.peer++;
	srv[1].up = -1;
	srv[0].up = 0;
	for (i = 0; i <= BIND_CHECK; i++) {
		pass(1);
		got_hello(0, &old[NOLD].h);
		if (i % 20 == 0)
			lease(0, 0, x, 100);
	}
	must(lease(0, 0, x, 100), "an old message");

	/* The other server is replaced. */
	two_new();
	x = bind_own(&srv[0].s, 0) ? 0 : 1;
	y = !x;
	must(lease(0, 0, x, 100) && lease(1, 1, y, 100), "new client");
	pass(3);
	fresh(1, 0);
	pass(BIND_GONE + 2 * BIND_HELLO);
	must(srv[0].s.peer == srv[1].s.id && srv[1].s.peer == srv[0].s.id,
	    "replaced");
	for (i = 0; i * 10 < BIND_WAIT - 20; i++) {
		if (i % 5 == 0)
			must(lease(0, 1, y, 100), "client of the lost one");
		if (i % 10 == 0)
			must(lease(0, 2 + i / 10 % 2, x + 2, 1), "reuse");
		pass(10);
	}
	pass(60);
	must(lease(1, 3, y + 2, 100) && lease(1, 1, y, 100) &&
	    lease(0, 4, x, 100), "the new one is as good as the old one");
}

/* The first meeting, and things that go wrong then. */
static void
first(void)
{
	int a, i, k;

	/* They are started with the same lease file, both or only one. */
	for (k = 0; k < 20; k++) {
		init();
		memset(held, 0, sizeof(held));
		fresh(0, 0);
		srv[1].d = srv[0].d;
		start(1);
		if (k & 1)
			start(0);
		calm = 1;
		lossy = 0;
		pass(3 * BIND_HELLO);
		for (i = 0; i < 2; i++)
			must(srv[i].s.base1 && srv[i].s.base2 &&
			    !srv[i].s.replaced, "copies at the start");
	}

	/* One is restarted, again and again, before it could take the peer. */
	for (k = 0; k < 20; k++) {
		init();
		memset(held, 0, sizeof(held));
		for (i = 0; i < 2; i++)
			fresh(i, 0);
		calm = 1;
		lossy = 0;
		for (a = 0; a < 5 && srv[0].s.peer == 0; a++)
			pass(1);
		srv[1].d.s.peer = srv[1].d.s.adopted = 0;
		srv[1].d.s.half = BIND_NOHALF;
		for (a = 0; a < k % 4; a++)
			start(1);
		pass(2 * BIND_HELLO);
		for (i = 0; i < 2; i++)
			must(srv[i].s.base1 && srv[i].s.base2 &&
			    !srv[i].s.replaced, "restarted at the start");
	}

	/*
	 * They have been started with the same lease file, and one of them has
	 * taken another id.  Now it gets that file again.
	 */
	for (k = 0; k < 20; k++) {
		init();
		memset(held, 0, sizeof(held));
		fresh(0, 0);
		srv[1].d = srv[1].snap[0] = srv[0].d;
		start(1);
		calm = 1;
		lossy = 0;
		pass(3 * BIND_HELLO);
		a = srv[0].s.id == srv[1].snap[0].s.id;
		srv[a].d = srv[1].snap[0];
		start(a);
		/* and hears the other one before that hears it */
		cut[a] = k & 1;
		pass(2 * BIND_HELLO);
		cut[a] = 0;
		pass(BIND_GONE + 3 * BIND_HELLO);
		must(srv[0].s.peer == srv[1].s.id &&
		    srv[1].s.peer == srv[0].s.id, "the first file again");
	}

	/* One goes on with the old version, and gives an address away. */
	two_new();
	for (i = 0; i < 2; i++) {
		fresh(i, 0);
		srv[i].b[0].cli = cli[2];
		srv[i].b[0].end = NOW(i) + 100;
		take_over(i);
	}
	srv[1].up = -1;
	pass(100 + 2 * BIND_GM);
	must(!lease(0, 2, 0, 100) && !lease(0, 3, 1, 100),
	    "a server that is alone from the start");
	srv[1].up = 1;
	fresh(1, 0);
	srv[1].b[0].cli = cli[3];
	srv[1].b[0].end = NOW(1) + 150;
	held[3][0] = T + 150;
	take_over(1);
	pass(3 * BIND_HELLO);
	for (i = 0; i < 2; i++)
		must(lease(i, 3, 0, 150), "client of the old version");

	/* The lease file of one of them is broken, that of the other is not. */
	for (k = 0; k < 2; k++) {
		two_new();
		fresh(k, 1);
		fresh(!k, 0);
		srv[!k].b[0].cli = cli[2];
		srv[!k].b[0].end = NOW(!k) + 100;
		held[2][0] = T + 100;
		take_over(!k);
		pass(3 * BIND_HELLO);
		for (i = 0; i < 2; i++) {
			must(!lease(i, 3, 0, 100) && !lease(i, 3, 1, 100),
			    "nobody knows who has it");
			must(lease(i, 2, 0, 100), "the only one who knows");
		}
	}

	/* Both have thrown their lease files away. */
	two_new();
	a = bind_own(&srv[0].s, 0) ? 0 : 1;
	must(lease(0, 0, a, 100) && lease(1, 1, !a, 100), "new client");
	for (i = 0; i < 2; i++)
		fresh(i, 1);
	for (k = 0; k < BIND_LEASE + BIND_GM; k += 10) {
		for (i = 0; i < 2; i++)
			for (a = 0; a < NADDR; a++)
				must(!lease(i, 2, a, 10), "nobody can know");
		pass(10);
	}
	pass(3 * BIND_GM);
	for (i = 0; i < 2; i++)
		must(lease(i, 2 + i, bind_own(&srv[i].s, 0) ? 0 : 1, 100),
		    "both without a lease file");
}

int
main(int argc, char *argv[])
{
	u_int64_t steps = 20000, runs = 0, r;
	time_t limit = 0, t0 = time(NULL);
	int ch, i;

	seed = 1;
	while ((ch = getopt(argc, argv, "an:r:s:t:v")) != -1)
		switch (ch) {
		case 'a':
			always = 1;
			break;
		case 'n':
			steps = strtoull(optarg, NULL, 10);
			break;
		case 'r':
			runs = strtoull(optarg, NULL, 10);
			break;
		case 's':
			seed = strtoull(optarg, NULL, 10);
			break;
		case 't':
			limit = strtoull(optarg, NULL, 10);
			break;
		case 'v':
			verbose = 1;
			break;
		default:
			errx(2, "usage: bindsim [-av] [-n steps] [-r runs] "
			    "[-s seed] [-t seconds]");
		}
	if (runs == 0 && limit == 0)
		runs = 100;
	rnd_state = 1;
	first();
	availability();
	for (r = 0; (runs == 0 || r < runs) &&
	    (limit == 0 || time(NULL) - t0 < limit); r++) {
		rnd_state = seed * 0x9e3779b97f4a7c15ULL + 1;
		for (i = 0; i < 10; i++)
			rnd(2);
		run(steps);
		seed++;
	}
	printf("OK %" PRIu64 " runs:", r);
	for (i = 0; i < C_MAX; i++)
		printf(" %s %" PRIu64, cname[i], cnt[i]);
	printf("\n");
	return (0);
}
