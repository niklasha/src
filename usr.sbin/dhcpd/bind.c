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


/* The rules for leases that two servers share.  See bind.h. */

#include <sys/types.h>

#include <string.h>

#include "bind.h"

#define MAXIMUM(a, b)	((a) > (b) ? (a) : (b))
#define MINIMUM(a, b)	((a) < (b) ? (a) : (b))

static int	 client_cmp(const struct bind_client *,
		    const struct bind_client *);
static int	 client_same(const struct bind_client *,
		    const struct bind_client *, int);
static int64_t	 bind_age(const struct bindsrv *);
static int	 bind_rename(struct bindsrv *, int64_t);
static int	 bind_counting(const struct bindsrv *, int64_t);
static int	 bind_vouched(const struct bindsrv *, const struct binding *);
static int	 bind_yield(const struct bindsrv *, const struct bind_hello *);

/*
 * Clients.
 */

/*
 * A client is its identifier if it sends one, else its hardware address.  An
 * identifier that is just the hardware address says nothing more than that;
 * the firmware and the system of one machine often differ in this.
 */
void
bind_name(struct bind_client *c)
{
	if (c->hlen > sizeof(c->haddr))
		c->hlen = sizeof(c->haddr);
	if (c->hlen != 0 && c->idlen == c->hlen + 1 && c->id[0] == c->htype &&
	    memcmp(c->id + 1, c->haddr, c->hlen) == 0)
		c->idlen = 0;
	memset(c->haddr + c->hlen, 0, sizeof(c->haddr) - c->hlen);
	memset(c->id + c->idlen, 0, sizeof(c->id) - c->idlen);
}

/* Any total order in which a client with an identifier comes last. */
static int
client_cmp(const struct bind_client *a, const struct bind_client *b)
{
	if (a->idlen != b->idlen)
		return (a->idlen < b->idlen ? -1 : 1);
	if (a->idlen != 0)
		return (memcmp(a->id, b->id, a->idlen));
	if (a->htype != b->htype)
		return (a->htype < b->htype ? -1 : 1);
	if (a->hlen != b->hlen)
		return (a->hlen < b->hlen ? -1 : 1);
	return (memcmp(a->haddr, b->haddr, sizeof(a->haddr)));
}

/*
 * Older versions did not send the identifier to the other server.  So for an
 * imported binding without one the hardware address has to do.
 */
static int
client_same(const struct bind_client *a, const struct bind_client *b,
    int imported)
{
	if (client_cmp(a, b) == 0)
		return (1);
	if (!imported || (a->idlen != 0 && b->idlen != 0) || a->hlen == 0)
		return (0);
	return (a->htype == b->htype && a->hlen == b->hlen &&
	    memcmp(a->haddr, b->haddr, sizeof(a->haddr)) == 0);
}

int
bind_client_same(const struct bind_client *a, const struct bind_client *b)
{
	return (client_cmp(a, b) == 0);
}

/* Does the binding name this client? */
int
bind_same(const struct binding *b, const struct bind_client *c)
{
	if (b->ver == BIND_NEVER || b->ver == BIND_CLASH)
		return (0);
	/* An imported identifier is as good as one that we wrote. */
	return (client_same(&b->cli, c, b->ver < BIND_MADE &&
	    b->cli.idlen == 0));
}

/*
 * Time.
 */

/* The last bit of the address (in host order) tells who the owner is. */
int
bind_own(const struct bindsrv *s, u_int32_t addr)
{
	return (s->half != BIND_NOHALF && (addr & 1) == s->half);
}

/* Do I hear the peer? */
int
bind_contact(const struct bindsrv *s, int64_t now)
{
	return (s->peer != 0 && s->heard != 0 &&
	    now - s->heard <= BIND_CONTACT);
}

/* Do the peer's statements let me reuse my addresses? */
static int
bind_counting(const struct bindsrv *s, int64_t now)
{
	return (s->counted != 0 && now - s->counted <= BIND_CONTACT);
}

/* I hear the peer.  Does it not hear me? */
int
bind_deaf(const struct bindsrv *s, int64_t now)
{
	return (bind_contact(s, now) && now - s->boot > BIND_CONTACT &&
	    now - s->answered > 2 * BIND_CONTACT);
}

/* Is somebody else running with a copy of my lease file? */
int
bind_twin(const struct bindsrv *s, int64_t now)
{
	return (s->twin != 0 && now - s->twin <= BIND_GONE);
}

/*
 * Is there another server that shares its leases with somebody else, or that
 * has some that it has never shared?  As long as I have not heard my peer,
 * that is a reason to doubt my lease file.
 */
int
bind_strange(const struct bindsrv *s, int64_t now)
{
	return (s->strange != 0 && now - s->strange <= BIND_GONE);
}

/*
 * Do I still have to wait for the peer after the start?  Not for ever, unless
 * I have met a server that shares its leases with somebody else.  Then one of
 * us has an old lease file, and only the administrator can tell who.
 *
 * If the peer serves everybody meanwhile, and its clock differs from mine,
 * then mine is the one that is likely to be wrong.  If it is waiting, too,
 * then the clock that is behind does less harm: a lease that ends too late in
 * the lease file keeps the address from everybody else until then.
 */
int
bind_waiting(const struct bindsrv *s, int64_t now)
{
	if (s->doubt || now - s->boot < BIND_CHECK)
		return (1);
	return (bind_contact(s, now) && s->answered != 0 && s->skewed &&
	    (s->serving || (s->skew < 0 && now - s->boot < BIND_SETTLE)));
}

/*
 * Is there a lease for somebody else that may still be running?  This is only
 * for addresses that are not leased any more, by nobody, but have been.
 */
int
bind_taken(const struct bindsrv *s, const struct binding *b,
    const struct bind_client *c, int64_t now)
{
	/* The clock of the other server may be behind mine. */
	if (s->skew < 0)
		now += MAXIMUM(s->skew, -BIND_LEASE);
	return (b->ver != BIND_NEVER && !bind_same(b, c) &&
	    MAXIMUM(b->end, b->mine) + BIND_GM > now);
}

/*
 * The later one of the two clocks, and not before the peer has seen mine.  A
 * lease that ends too late in the file does no harm.  If my clock was wrong
 * already when I started, then only the peer can tell me.
 */
int64_t
bind_late(const struct bindsrv *s, int64_t now)
{
	if (s->skew > 0 && bind_contact(s, now))
		now += MINIMUM(s->skew, BIND_LEASE);
	return (MAXIMUM(now, s->z));
}

/*
 * Without a peer nobody has to know me by my id.  I may have had a later lease
 * file, and I do not know what I said when I had that one.
 */
static int
bind_rename(struct bindsrv *s, int64_t now)
{
	s->newid = 1;
	s->limit = s->before = MAXIMUM(s->limit, now + 2 * BIND_E);
	return (BIND_RENAME);
}

/*
 * How new is my lease file?  If it has not been checked yet then what I have
 * written since does not count.
 */
static int64_t
bind_age(const struct bindsrv *s)
{
	return (s->check != 0 ? s->check : s->serial);
}

/*
 * Have I told the owner of the address that the lease is over?  After a
 * restart I may not know that.  Returns 1 if I have, and 2 if I may have.
 */
static int
bind_vouched(const struct bindsrv *s, const struct binding *b)
{
	if (b->end + BIND_GM <= s->vouched)
		return (1);
	return (b->end + BIND_GM <= s->before ? 2 : 0);
}

/*
 * The state of a server.
 */

/* A new lease file: the first one, or instead of one that is lost.  [Lose] */
void
bind_new(struct bindsrv *s, u_int64_t id, u_int64_t run, u_int32_t addr,
    int64_t now, int lost)
{
	memset(s, 0, sizeof(*s));
	s->id = id;
	s->run = run;
	s->addr = s->myaddr = addr;
	s->boot = s->ticked = now;
	s->half = BIND_NOHALF;
	s->newid = s->skewed = 1;
	s->replaced = lost ? BIND_R_FILE : 0;
	s->limit = s->before = now + 2 * BIND_E;
}

/*
 * The state has been read from the lease file.  [Crash]  The records are all
 * unconfirmed.  The caller has zeroed what is not in the file.
 *
 * The file may be an old one, from a backup, or that of a server that has
 * been replaced meanwhile.  The peer can tell.  So there is no service until
 * it has, and until I know everything that it knows, or it does not answer.
 *
 * The clock may have been set back while I was down.  If the limit shows that
 * then I do the same as in bind_step().
 */
void
bind_start(struct bindsrv *s, u_int64_t run, u_int32_t addr, int64_t now)
{
	s->run = run;
	s->boot = s->ticked = now;
	s->before = s->limit;
	if (s->limit > now + BIND_AHEAD + 2 * BIND_E) {
		s->vouched = MAXIMUM(s->vouched, s->limit);
		s->limit = now + BIND_AHEAD;
	}
	s->myaddr = addr;
	if (s->addr == 0)
		s->addr = addr;
	s->moved = addr != 0 && s->addr != addr;
	if (s->check == 0)
		s->check = s->serial;
	s->holding = s->peer != 0 || s->moved;
	s->skewed = 1;
	/* My clock has been fast when this is in the future. */
	s->z = MINIMUM(s->z, now);
	s->adopted = MINIMUM(s->adopted, now);
}

/*
 * The same for each binding.  If my clock was set while I was down then I can
 * not tell which end was measured by it, but no lease is longer than this.
 */
void
bind_start_lease(struct binding *b, int64_t now)
{
	b->mine = MAXIMUM(b->mine, b->end);
	bind_step_lease(b, 0, now);
	bind_unconfirm(b);
}

/* The peer may not know about this binding. */
void
bind_unconfirm(struct binding *b)
{
	b->unconf = b->ver != BIND_NEVER || b->avoid != 0;
	b->sent = 0;
}

/* To be called at least once a second, before anything else.  [RaiseQ] */
int
bind_tick(struct bindsrv *s, int64_t now)
{
	int r = 0;

	/* Nobody could tell me anything meanwhile, so I begin again. */
	if (now - s->ticked > BIND_CONTACT)
		s->boot = now;
	s->ticked = now;

	if (s->holding && !bind_waiting(s, now)) {
		s->holding = 0;
		r |= BIND_ALONE;
		if (s->moved) {
			s->moved = 0;
			s->addr = s->myaddr;
			r |= BIND_COMMIT;
		}
	}
	if (bind_contact(s, now) && !s->skewed &&
	    s->limit < now + BIND_AHEAD / 2) {
		s->limit = now + BIND_AHEAD;
		r |= BIND_COMMIT;
	}
	return (r);
}

/*
 * Somebody has set the clock, by "step", and now it is "now".  So everything
 * that I have measured with it was wrong by as much.  If it was fast, then
 * the statements that I have got are older than I think.
 *
 * No reading of the old clock is accepted any more, because a new run has
 * begun.  The caller does the same for all bindings with bind_step_lease(),
 * and writes a new lease file, before anything else.
 */
void
bind_step(struct bindsrv *s, int64_t step, int64_t now, u_int64_t run)
{
	s->lastrun = s->run;
	s->run = run;
	s->boot += step;
	s->ticked += step;
	if (s->peer != 0)
		s->adopted = MINIMUM(s->adopted + step, now);
	if (s->heard != 0)
		s->heard += step;
	if (s->answered != 0)
		s->answered += step;
	if (s->counted != 0)
		s->counted += step;
	if (s->twin != 0)
		s->twin += step;
	if (s->strange != 0)
		s->strange += step;
	s->skew -= step;
	s->skewed = 1;			/* until I know better */
	if (step < 0) {
		s->z = MAXIMUM(s->z + step, 0);
		/* From now on the clock does not tell what I may have said. */
		s->vouched = MAXIMUM(s->vouched, s->before);
		s->limit = MINIMUM(s->limit, now + BIND_AHEAD);
	}
}

/* The leases that I know of last as long as before. */
void
bind_step_lease(struct binding *b, int64_t step, int64_t now)
{
	b->sent = 0;
	b->mine = MINIMUM(b->mine + step, now + BIND_LEASE);
	if (b->mine + BIND_GM <= now)
		b->mine = 0;
}

/*
 * If the clock was slow, then the leases that I know of end later than what
 * we have written down.  I do not say that the peer knows everything until I
 * have told it so, or until they are over.  It is told when both clocks
 * agree, in case that mine is wrong only now.  I can not take back that a
 * lease is over, if I may have said that about one of its addresses, or if
 * it may have said that about one of mine to a server that I have replaced.
 *
 * As long as I have had no peer, and served nobody, it is as if the leases of
 * an older version were imported now.  [Init]
 *
 * Returns non-zero if *n is to be written to the lease file.
 */
int
bind_raise(const struct bindsrv *s, const struct binding *b, int own,
    int64_t now, struct binding *n)
{
	*n = *b;
	if (s->peer == 0 && b->ver == BIND_RUNNING &&
	    MAXIMUM(b->end, b->mine) + BIND_GM <= now) {
		n->ver = BIND_OVER;
		n->mine = 0;
		return (1);
	}
	if (b->mine <= b->end)
		return (0);
	if (b->mine + BIND_GM <= now) {
		n->mine = 0;
		return (1);
	}
	if (!bind_contact(s, now) || s->skewed ||
	    (own ? !s->base1 : bind_vouched(s, b)))
		return (0);
	n->end = b->mine;
	n->unconf = 1;
	n->sent = 0;
	return (1);
}

/*
 * A binding from a lease file of an older version.  Without a client nobody
 * may use the address until the end.  [Init]
 */
void
bind_import(struct binding *b, int64_t now)
{
	if (b->cli.idlen == 0 && b->cli.hlen == 0) {
		int64_t avoid = b->end;

		memset(b, 0, sizeof(*b));
		b->avoid = avoid;
	} else if (b->end + BIND_GM > now) {
		b->ver = BIND_RUNNING;
		b->mine = b->end;
	} else
		b->ver = BIND_OVER;
}

/*
 * Leases.
 */

/*
 * May I serve the client that has the address?  "holds" tells that the
 * client says that it has the address, that is, that it is renewing it or
 * coming back with it.  [Extend1, Extend2, Early1, Early2]
 *
 * Without a peer nobody is served.  There may be another server that still
 * runs an older version.  It would not know that the lease has been extended,
 * and give the address to somebody else.
 */
int
bind_may_extend(const struct bindsrv *s, const struct binding *b, int own,
    const struct bind_client *c, int64_t now, int holds)
{
	int vouched = own ? 0 : bind_vouched(s, b);

	if (s->holding || s->peer == 0 || !bind_same(b, c) || vouched == 1)
		return (0);
	if (!s->conflict && !bind_twin(s, now) && vouched == 0 &&
	    (own ? s->base1 : s->base2))
		return (1);
	/*
	 * A lease that was over when it was imported may seem to be running
	 * after the clock has been set, and the other server may know of a
	 * later one.
	 */
	if (b->ver == BIND_OVER && s->imported)
		return (0);
	/*
	 * I may not have heard everything yet, or not know any more what I
	 * have said.  But nobody else gets the address before the lease is
	 * over.
	 */
	return (holds && bind_late(s, now) < b->end);
}

/* May I give the address to any client?  [Create] */
int
bind_may_create(const struct bindsrv *s, const struct binding *b, int own,
    int64_t now)
{
	int64_t end = MAXIMUM(b->end, b->mine);

	if (!own || !s->base1 || s->holding || s->conflict ||
	    bind_twin(s, now))
		return (0);
	return (end + BIND_GM <= s->z ||
	    (b->unsent && end + BIND_GM <= now));
}

/*
 * Give the address to the client for some time, in *n.
 *
 * As long as the peer does not know about a new binding I can end it all by
 * myself.  So it is only told when I hear from it when I can reuse it.
 */
int
bind_grant(const struct bindsrv *s, const struct binding *b, int own,
    const struct bind_client *c, int64_t length, int64_t now, int holds,
    struct binding *n)
{
	int64_t end = bind_late(s, now) + length;

	*n = *b;
	if (length > BIND_LEASE)
		return (BIND_NO);
	if (bind_may_extend(s, b, own, c, now, holds)) {
		n->cli = *c;
		n->mine = MAXIMUM(b->mine, now + length);
	} else if (!bind_same(b, c) && bind_may_create(s, b, own, now)) {
		n->ver = MAXIMUM(b->ver + 1, now);
		n->cli = *c;
		n->mine = now + length;
		n->avoid = 0;
		n->unsent = !bind_counting(s, now);
	} else
		return (s->peer != 0 && b->end > bind_late(s, now) &&
		    !bind_same(b, c) && (!s->skewed || s->heard == 0) ?
		    BIND_OTHER : BIND_NO);
	if (end > n->end) {
		n->starts = now;
		n->end = end;
	}
	n->unconf = 1;
	n->sent = 0;
	return (BIND_YES);
}

/*
 * Somebody uses the address without a lease.  It is not given to anybody new
 * for some time.  This is only advice, and never taken back.  Returns
 * non-zero if *n is to be written to the lease file.
 */
int
bind_avoid(const struct binding *b, int64_t until, struct binding *n)
{
	*n = *b;
	if (until <= b->avoid)
		return (0);
	n->avoid = until;
	n->unconf = 1;
	n->sent = 0;
	return (1);
}

/*
 * Records from the peer.
 */

/* Do two servers with these bindings know the same? */
int
bind_equal(const struct binding *a, const struct binding *b)
{
	return (a->ver == b->ver && a->end == b->end &&
	    a->avoid == b->avoid && (a->ver == BIND_NEVER ||
	    a->ver == BIND_CLASH || client_cmp(&a->cli, &b->cli) == 0));
}

/* What the two of them say together.  Returns non-zero if it is not *a. */
int
bind_join(const struct binding *a, const struct binding *b, struct binding *n)
{
	int cmp, newer;

	*n = *a;
	if (a->ver == BIND_RUNNING && b->ver == BIND_RUNNING &&
	    !client_same(&a->cli, &b->cli, 1)) {
		n->ver = BIND_CLASH;
		memset(&n->cli, 0, sizeof(n->cli));
		n->avoid = MAXIMUM(a->avoid, b->avoid);
	} else {
		cmp = client_cmp(&b->cli, &a->cli);
		newer = b->ver > a->ver || (b->ver == a->ver && cmp > 0);
		if (newer)
			n->ver = b->ver;
		/* The hardware address may change; the last one counts. */
		if (newer || (b->ver == a->ver && cmp == 0 &&
		    b->end > a->end))
			n->cli = b->cli;
		if (a->ver == b->ver)
			n->avoid = MAXIMUM(a->avoid, b->avoid);
		else if (newer)
			n->avoid = b->avoid;
	}
	if (b->end > a->end) {
		n->end = b->end;
		n->starts = b->starts;
	}
	n->unsent = a->unsent && n->ver == a->ver;
	return (!bind_equal(a, n));
}

/*
 * May the peer be told now, or if it has asked?  If the binding is marked as
 * unsent, then the file has to say that it is not before it is sent.
 * [MarkSent, SendRec]
 */
int
bind_may_send(const struct bindsrv *s, const struct binding *b, int asked,
    int64_t now)
{
	return (s->peer != 0 && s->check == 0 && !s->moved &&
	    (!b->unsent || asked || bind_counting(s, now)));
}

/*
 * Records have come from a server.  Returns 0 if it is not my peer, and else
 * 1, or 2 if it has sent them since it was started last.
 */
int
bind_from(struct bindsrv *s, u_int64_t from, u_int64_t run, int64_t serial)
{
	if (s->peer == 0 || from != s->peer)
		return (0);
	s->seen = MAXIMUM(s->seen, serial);
	return (run == s->peer_run ? 2 : 1);
}

/*
 * The peer has sent *m, and "from" is what bind_from() has returned.  What
 * the peer knew before it was restarted it may have forgotten, if somebody
 * has edited its lease file.  Returns non-zero if *n is to be written to the
 * lease file.  [RecvRec]
 */
int
bind_recv(const struct bindsrv *s, const struct binding *b,
    const struct binding *m, int from, struct binding *n)
{
	int changed;

	changed = bind_join(b, m, n);
	n->unconf = (b->unconf || changed) &&
	    (from != 2 || !bind_equal(n, m));
	if (!s->skewed && n->mine < n->end) {
		n->mine = n->end;
		changed = 1;
	}
	return (changed);
}

/*
 * HELLOs.
 */

void
bind_count(struct bind_sum *sum, const struct binding *b, int own)
{
	if (b->unconf || b->mine > b->end)
		sum->unconf[own ? 0 : 1]++;
	if (b->unsent)
		sum->unsent++;
}

/*
 * Make a HELLO, for the peer, or an answer to another server.  bind_tick()
 * has been called, and what it changed is in the lease file.
 * [SendHello, Greet, SendStmt]
 */
void
bind_hello_make(struct bindsrv *s, const struct bind_sum *sum, int other,
    int64_t now, struct bind_hello *h)
{
	const struct bind_echo *e;

	e = other || s->peer == 0 ? &s->other : &s->echo;
	memset(h, 0, sizeof(*h));
	h->from = s->id;
	h->run = s->run;
	h->serial = bind_age(s);
	h->x = now;
	h->to = e->id;
	h->to_run = e->run;
	h->echo = e->x;
	h->peer = s->peer;
	h->seen = s->seen;
	h->half = s->half;
	if (s->replaced)
		h->flags |= BIND_F_REPLACED;
	if (s->replaced & BIND_R_PEER)
		h->flags |= BIND_F_HISTORY;
	if (s->imported && s->peer == 0)
		h->flags |= BIND_F_IMPORTED;
	if (s->holding)
		h->flags |= BIND_F_HOLDING;
	if (s->moved)
		h->flags |= BIND_F_MOVED;
	if (s->check != 0 || s->moved) {
		h->flags |= BIND_F_CHECKING;
		return;
	}

	/* It is only possible to vouch for something to the peer. */
	if (e->id == 0 || e->id != s->peer || e->checking || s->conflict ||
	    s->half == BIND_NOHALF || bind_twin(s, now) || s->skewed)
		return;
	if (sum->unconf[0] == 0 && sum->unsent == 0)
		h->flags |= BIND_F_OWN;
	if (sum->unconf[1] == 0 && e->x <= s->limit) {
		h->flags |= BIND_F_PEER;
		if (!s->replaced)
			s->vouched = MAXIMUM(s->vouched, e->x);
	}
}

/*
 * Another server runs with a copy of my lease file, or I with one of its.
 * Do I have to start afresh?  Only one of us does, and only one that has not
 * served anybody.
 */
static int
bind_yield(const struct bindsrv *s, const struct bind_hello *h)
{
	int moved = (h->flags & BIND_F_MOVED) != 0;

	if (!s->holding)
		return (0);
	if (s->moved != moved)
		return (s->moved);
	if (!(h->flags & BIND_F_HOLDING))
		return (1);
	if (bind_age(s) != h->serial)
		return (bind_age(s) < h->serial);
	return (s->run < h->run);
}

/* Got a HELLO.  [Adopt, RecvStmt] */
int
bind_hello_recv(struct bindsrv *s, int64_t now, const struct bind_hello *h)
{
	struct bind_echo e;
	int answer, r = 0, recent;

	if (h->from == 0)
		return (0);

	e.id = h->from;
	e.run = h->run;
	e.x = h->x;
	e.checking = (h->flags & BIND_F_CHECKING) != 0;

	/* Does it return a reading of my clock from this run? */
	answer = h->to == s->id && h->to_run == s->run &&
	    h->echo <= now + 2 * BIND_E;

	/*
	 * Everything else may be an old message, that somebody has sent again.
	 * So nobody but the peer is believed to be there without an answer.
	 */
	recent = answer && now - h->echo <= BIND_CONTACT;

	if (h->from == s->id) {
		if (h->run == s->run || h->run == s->lastrun)
			return (0);
		s->other = e;
		if (!recent)
			return (answer ? 0 : BIND_REPLY);
		/* One of us can take another id if it has got no peer. */
		if (s->peer == 0 && (h->peer != 0 || s->run < h->run))
			return (bind_rename(s, now));
		if (h->peer == 0)
			return (s->peer != 0 ? BIND_REPLY : 0);
		if (bind_yield(s, h))
			return (BIND_LOST);
		if (h->flags & BIND_F_HOLDING)
			return (0);
		s->twin = now;
		return (BIND_SAMEID);
	}

	/* Has it heard of writes that I do not know of? */
	if (h->peer == s->id && h->seen > bind_age(s))
		return (BIND_LOST);
	/*
	 * It shares its leases with somebody else.  If I am to replace that
	 * one then nobody may have heard of me before, but my lease file may
	 * be so old that I do not know about that.  I do not answer it before
	 * I have another id, but let it answer me, in case that this is an old
	 * message.
	 */
	if (s->peer == 0 && !s->newid && h->peer != 0 && h->peer != s->id) {
		if (recent)
			return (bind_rename(s, now));
		memset(&s->other, 0, sizeof(s->other));
		return (answer ? 0 : BIND_REPLY);
	}

	if (h->from != s->peer) {
		int imported = s->peer != 0 && (h->flags & BIND_F_IMPORTED);

		s->other = e;
		if (recent && ((h->peer != 0 && h->peer != s->id) ||
		    imported)) {
			s->strange = now;
			if (s->holding && s->check != 0 && !s->doubt) {
				s->doubt = 1;
				r |= BIND_COMMIT;
			}
		}
		if (!answer)
			r |= BIND_REPLY;
		if (s->peer != 0 && s->heard != 0 &&
		    now - s->heard < BIND_GONE)
			return (r | BIND_THIRD);
		/* It is my peer once it has answered me, if it is free. */
		if (!recent || (h->peer != 0 && h->peer != s->id))
			return (r);
		if (s->peer != 0 && (now - s->boot < BIND_GONE ||
		    h->echo <= s->adopted + BIND_GM))
			return (r);
		/*
		 * My lease file may be too old, and there is somebody who may
		 * know that.  If this one has leases that it has never shared
		 * then one of us has been away while the other one has served
		 * alone, and only the administrator knows who it was.
		 */
		if (s->doubt && bind_strange(s, now))
			return (r);
		/* The peer has a history, so mine is worth nothing. */
		if (s->peer == 0 && s->imported &&
		    (h->flags & BIND_F_HISTORY))
			return (r | BIND_LOST);
		if (s->peer != 0)
			s->replaced |= BIND_R_PEER;
		s->peer = h->from;
		s->peer_run = h->run;
		s->answered = 0;
		s->adopted = now;
		s->seen = 0;
		s->check = 0;
		s->counted = 0;
		s->holding = s->moved = s->conflict = 0;
		s->doubt = 0;
		s->addr = s->myaddr;
		r |= BIND_COMMIT | BIND_ADOPTED | BIND_RESEND;
	}

	/* Has it taken another one since I heard it last? */
	if (h->peer != 0 && h->peer != s->id && h->serial >= s->seen)
		return (r | BIND_LOST);
	s->seen = MAXIMUM(s->seen, h->serial);

	s->echo = e;
	s->heard = now;
	s->skew = h->x - now;
	s->serving = !(h->flags & BIND_F_HOLDING);
	if (answer)
		s->answered = MAXIMUM(s->answered, h->echo);
	/* Its clock was read after I had sent h->echo, and before now. */
	if (answer)
		s->skewed = h->x - now < -2 * BIND_E ||
		    h->x - h->echo > 2 * BIND_E;
	else if (h->x - now > 2 * BIND_E)
		s->skewed = 1;
	if (h->run != s->peer_run) {
		s->peer_run = h->run;
		r |= BIND_RESEND;
	}

	/* If it is not my peer then its lease file is an old one. */
	if (!answer || (h->peer != 0 && h->peer != s->id))
		return (r);
	if (s->check != 0) {
		s->check = s->doubt = 0;
		r |= BIND_COMMIT | BIND_CHECKED;
	}
	if (s->moved) {
		s->moved = 0;
		s->addr = s->myaddr;
		r |= BIND_COMMIT;
	}

	if (s->half == BIND_NOHALF) {
		if (h->half == BIND_NOHALF)
			s->half = s->id < h->from ? 0 : 1;
		else
			s->half = !h->half;
		r |= BIND_COMMIT;
	}
	s->conflict = h->half == s->half;
	if (s->conflict)
		r |= BIND_HALVES;
	if (s->skewed)
		r |= BIND_SKEWED;
	if (s->conflict || s->skewed)
		return (r);

	/* Now I know at least as much as the peer about my addresses. */
	if (h->flags & BIND_F_PEER)
		s->holding = 0;

	/*
	 * If one of us has a new lease file, then nobody knows what was in
	 * the old one, until all of that is over.
	 */
	if (s->replaced) {
		if (h->peer != s->id || h->echo < s->adopted + BIND_WAIT)
			return (r);
		s->replaced = 0;
		r |= BIND_COMMIT;
	}
	if (h->flags & BIND_F_REPLACED)
		return (r);

	if (h->flags & BIND_F_PEER) {
		if (!s->base1) {
			s->base1 = 1;
			r |= BIND_COMMIT;
		}
		if (s->z < h->echo) {
			s->z = h->echo;
			s->counted = now;
		}
	}
	if (h->flags & BIND_F_OWN) {
		if (!s->base2) {
			s->base2 = 1;
			r |= BIND_COMMIT;
		}
		/*
		 * With a fast clock I may have spoken of the future.  What
		 * the peer has made of that I know now, and it can not make
		 * more of it, as z is never later than its clock.
		 */
		if (s->vouched > now + BIND_AHEAD) {
			s->vouched = now + BIND_AHEAD;
			r |= BIND_COMMIT;
		}
		s->before = MINIMUM(s->before, now + BIND_AHEAD);
	}
	if (s->base1 && s->base2)
		s->imported = 0;	/* now all of that is known */
	return (r);
}
