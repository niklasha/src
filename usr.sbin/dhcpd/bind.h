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

#ifndef _DHCPD_BIND
#define _DHCPD_BIND

/*
 * Which of two synchronised servers may give an address to whom.
 *
 * Every address has an owner, one of the two servers.
 *
 *  - The client that has the address may be served by either server, at any
 *    time.
 *  - Only the owner gives the address to a different client, and only after
 *    the other server has said, after the old lease had ended, "you know
 *    everything that I know" about the owner's addresses.
 *
 * That is all that is needed to never have two clients with a lease for the
 * same address.  It does not matter which messages are lost, late, repeated
 * or reordered, nor who is alive or thinks that the other one is.
 *
 * The rules here are the actions of a model that has been proved with the
 * help of a model checker; each function names the actions it implements.
 * Nothing in this file does any I/O or looks at a clock.  The functions fill
 * in a new structure.  The caller writes it to the lease file, and only then
 * copies it over the old one and acts on it.
 */

#define BIND_E		15	/* a clock may be this wrong */
#define BIND_DL		30	/* a client may start counting this late */
#define BIND_GM		60	/* guard, at least 2 * BIND_E + BIND_DL */

#ifndef BIND_LEASE
#define BIND_LEASE	86400	/* no lease is longer than this */
#endif
/* After this time all that a lost lease file has given is over. */
#define BIND_WAIT	(BIND_LEASE + 2 * BIND_GM)

#define BIND_HELLO	5	/* time between two HELLOs */
#define BIND_CONTACT	20	/* heard within this time: in contact */
#define BIND_GONE	60	/* silent for this long: may be replaced */
#define BIND_CHECK	60	/* time to wait for the peer at the start */
#define BIND_SETTLE	600	/* ... and for a clock to be set right */
#define BIND_AHEAD	600	/* how far ahead the stored limit is set */

#define BIND_IDMAX	255

/* The versions of a binding.  From BIND_MADE on it is the time of creation. */
#define BIND_NEVER	0	/* never used */
#define BIND_OVER	1	/* imported, the lease was over */
#define BIND_RUNNING	2	/* imported, the lease was running */
#define BIND_CLASH	3	/* imported, running, for different clients */
#define BIND_MADE	4

struct bind_client {
	u_int8_t	htype;
	u_int8_t	hlen;
	u_int8_t	haddr[16];
	u_int8_t	idlen;
	u_int8_t	id[BIND_IDMAX];
};

/* One address.  All zeroes: never used. */
struct binding {
	int64_t		ver;
	int64_t		end;		/* of the longest lease given */
	int64_t		starts;		/* for information only */
	int64_t		avoid;		/* somebody else used it, until then */
	int64_t		mine;		/* the end as measured by my clock */
	struct bind_client cli;
	u_int8_t	unsent;		/* this version has never been sent */
	/* not in the lease file: */
	u_int8_t	unconf;		/* the peer may not have it */
	int64_t		sent;		/* when it was sent last */
};

/* A HELLO that is to be answered. */
struct bind_echo {
	u_int64_t	id;
	u_int64_t	run;
	int64_t		x;
	u_int8_t	checking;
};

/* One server. */
struct bindsrv {
	u_int64_t	id;		/* 0: no state */
	u_int64_t	peer;		/* 0: none yet */
	int64_t		serial;		/* number of writes to the file */
	int64_t		check;		/* the peer has to compare this one */
	int64_t		seen;		/* newest serial heard from the peer */
	int64_t		adopted;	/* when the peer was taken */
	int64_t		z;		/* own half: newest x returned */
	int64_t		vouched;	/* other half: newest x vouched for */
	int64_t		limit;		/* I never vouch above this */
	u_int32_t	addr;		/* of the sync interface */
	u_int8_t	half;
	u_int8_t	replaced;	/* its last leases may be unknown */
#define BIND_R_FILE	0x01		/* ... those in my own lost file */
#define BIND_R_PEER	0x02		/* ... those of the peer before */
	u_int8_t	imported;	/* from an older version, not compared */
	u_int8_t	doubt;		/* another server has a later one */
	u_int8_t	base1;		/* own half: has had a statement */
	u_int8_t	base2;		/* other half: has had a statement */

	/* not in the lease file: */
	u_int64_t	run;		/* a random number for each start */
	u_int64_t	lastrun;	/* the one before the clock was set */
	u_int64_t	peer_run;
	int64_t		boot;		/* since when I have been listening */
	int64_t		ticked;		/* the last bind_tick() */
	int64_t		before;		/* the limit of the older runs */
	int64_t		heard;		/* when I heard the peer last */
	int64_t		answered;	/* newest x returned by it */
	int64_t		counted;	/* when z was raised last */
	int64_t		twin;		/* when I heard my own id last */
	int64_t		strange;	/* ... and the peer of another one */
	int64_t		skew;		/* its clock minus mine, or less */
	u_int8_t	serving;	/* the peer is not holding */
	struct bind_echo echo;		/* the last HELLO of the peer */
	struct bind_echo other;		/* ... of anybody else */
	u_int32_t	myaddr;		/* of the sync interface, now */
	u_int8_t	newid;		/* the id has been made in this run */
	u_int8_t	holding;	/* no service yet */
	u_int8_t	moved;		/* the file has another address */
	u_int8_t	conflict;	/* both have the same half */
	u_int8_t	skewed;		/* the clocks differ too much */
};

#define BIND_NOHALF	2

/* What the records of one server look like; see bind_count(). */
struct bind_sum {
	u_int		unconf[2];	/* own half, other half */
	u_int		unsent;
};

struct bind_hello {
	u_int64_t	from;
	u_int64_t	run;
	int64_t		serial;		/* the lease file is this new */
	int64_t		x;
	u_int64_t	to;		/* whose x is returned */
	u_int64_t	to_run;
	int64_t		echo;		/* the x that is returned */
	u_int64_t	peer;		/* the peer of the sender */
	int64_t		seen;		/* newest serial heard from it */
	u_int8_t	half;
	u_int8_t	flags;
#define BIND_F_OWN	0x01	/* you know all about the sender's half */
#define BIND_F_PEER	0x02	/* you know all about the receiver's half */
#define BIND_F_REPLACED	0x04	/* ... but not what a lost lease file knew */
#define BIND_F_CHECKING	0x08	/* my lease file has not been checked yet */
#define BIND_F_HOLDING	0x10	/* I have not served anybody yet */
#define BIND_F_MOVED	0x20	/* my lease file has another address */
#define BIND_F_HISTORY	0x40	/* I have had another peer before */
#define BIND_F_IMPORTED	0x80	/* I have leases, but never had a peer */
};

/* Results of bind_tick(), bind_hello_recv() and bind_recv(). */
#define BIND_COMMIT	0x0001	/* write the new state before anything else */
#define BIND_LOST	0x0002	/* my lease file is no good: start afresh */
#define BIND_REPLY	0x0004	/* answer the other server */
#define BIND_RESEND	0x0008	/* no record is confirmed any more */
#define BIND_RENAME	0x0800	/* take another id, keep everything else */
/* ... and for the log only: */
#define BIND_ADOPTED	0x0010	/* a new peer */
#define BIND_THIRD	0x0020	/* there is a third server */
#define BIND_SAMEID	0x0040	/* somebody else has my id */
#define BIND_SKEWED	0x0080	/* the clocks differ too much */
#define BIND_HALVES	0x0100	/* both servers have the same half */
#define BIND_CHECKED	0x0200	/* the lease file is fine */
#define BIND_ALONE	0x0400	/* I go on without having heard the peer */

/* Results of bind_grant(). */
#define BIND_NO		0	/* not now */
#define BIND_OTHER	1	/* no: a lease for another client is running */
#define BIND_YES	2

void	 bind_name(struct bind_client *);
int	 bind_own(const struct bindsrv *, u_int32_t);
int	 bind_client_same(const struct bind_client *,
	    const struct bind_client *);
int	 bind_same(const struct binding *, const struct bind_client *);
int	 bind_contact(const struct bindsrv *, int64_t);
int	 bind_deaf(const struct bindsrv *, int64_t);
int64_t	 bind_late(const struct bindsrv *, int64_t);
int	 bind_twin(const struct bindsrv *, int64_t);
int	 bind_strange(const struct bindsrv *, int64_t);
int	 bind_waiting(const struct bindsrv *, int64_t);
int	 bind_taken(const struct bindsrv *, const struct binding *,
	    const struct bind_client *, int64_t);

void	 bind_new(struct bindsrv *, u_int64_t, u_int64_t, u_int32_t,
	    int64_t, int);
void	 bind_start(struct bindsrv *, u_int64_t, u_int32_t, int64_t);
void	 bind_start_lease(struct binding *, int64_t);
void	 bind_unconfirm(struct binding *);
int	 bind_tick(struct bindsrv *, int64_t);
void	 bind_step(struct bindsrv *, int64_t, int64_t, u_int64_t);
void	 bind_step_lease(struct binding *, int64_t, int64_t);
int	 bind_raise(const struct bindsrv *, const struct binding *, int,
	    int64_t, struct binding *);
void	 bind_import(struct binding *, int64_t);

int	 bind_may_extend(const struct bindsrv *, const struct binding *, int,
	    const struct bind_client *, int64_t, int);
int	 bind_may_create(const struct bindsrv *, const struct binding *, int,
	    int64_t);
int	 bind_grant(const struct bindsrv *, const struct binding *, int,
	    const struct bind_client *, int64_t, int64_t, int,
	    struct binding *);
int	 bind_avoid(const struct binding *, int64_t, struct binding *);

int	 bind_equal(const struct binding *, const struct binding *);
int	 bind_join(const struct binding *, const struct binding *,
	    struct binding *);
int	 bind_may_send(const struct bindsrv *, const struct binding *, int,
	    int64_t);
int	 bind_from(struct bindsrv *, u_int64_t, u_int64_t, int64_t);
int	 bind_recv(const struct bindsrv *, const struct binding *,
	    const struct binding *, int, struct binding *);

void	 bind_count(struct bind_sum *, const struct binding *, int);
void	 bind_hello_make(struct bindsrv *, const struct bind_sum *, int,
	    int64_t, struct bind_hello *);
int	 bind_hello_recv(struct bindsrv *, int64_t,
	    const struct bind_hello *);

#endif /* _DHCPD_BIND */
