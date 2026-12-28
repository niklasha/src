/*	$OpenBSD: task.c,v 1.10 2014/05/10 11:28:02 claudio Exp $ */

/*
 * Copyright (c) 2009 Claudio Jeker <claudio@openbsd.org>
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
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <scsi/iscsi.h>

#include <errno.h>
#include <event.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <unistd.h>

#include "iscsid.h"
#include "log.h"

/*
 * Task handling, PDU are attached to tasks and task are scheduled across
 * all connections of a session.
 */

u_int32_t
task_new_itt(struct session *s)
{
	/* skip reserved and maybe bad ITT values */
	if (s->itt == 0xffffffff || s->itt == 0)
		s->itt = 1;
	return s->itt++; /* XXX we could do better here */
}

void
task_init(struct task *t, struct session *s, int immediate, void *carg,
    void (*c)(struct connection *, void *, struct pdu *),
    void (*f)(void *))
{
	TAILQ_INIT(&t->sendq);
	TAILQ_INIT(&t->recvq);
	t->callback = c;
	t->failback = f;
	t->callarg = carg;
	t->itt = task_new_itt(s);
	t->immediate = immediate;
}

void
taskq_cleanup(struct taskq *tq)
{
	struct task *t;

	while ((t = TAILQ_FIRST(tq))) {
		TAILQ_REMOVE(tq, t, entry);
		if (t->failback)
			t->failback(t->callarg);
		conn_task_cleanup(NULL, t);
		free(t);
	}
}

void
task_pdu_add(struct task *t, struct pdu *p)
{
	struct iscsi_pdu *ipdu;

	/* fixup the pdu by setting the itt, the CmdSN is set on transmit */
	ipdu = pdu_getbuf(p, NULL, PDU_HEADER);
	ipdu->itt = ntohl(t->itt);

	TAILQ_INSERT_TAIL(&t->sendq, p, entry);
}

/*
 * Set the CmdSN of a pdu which is about to be sent on a connection.
 * This can not be done any earlier.  The first non-immediate command after
 * the leading login has to use the CmdSN of that login (RFC 7143, 11.12.8).
 * If a task got its number while it was waiting for a connection, then the
 * login uses a higher one and the target does not accept the task.
 */
void
task_pdu_cmdsn(struct task *t, struct session *s, struct pdu *p)
{
	struct iscsi_pdu *ipdu;

	ipdu = pdu_getbuf(p, NULL, PDU_HEADER);
	switch (ISCSI_PDU_OPCODE(ipdu->opcode)) {
	case ISCSI_OP_I_NOP:
	case ISCSI_OP_SCSI_REQUEST:
	case ISCSI_OP_TASK_REQUEST:
	case ISCSI_OP_LOGIN_REQUEST:
	case ISCSI_OP_TEXT_REQUEST:
	case ISCSI_OP_LOGOUT_REQUEST:
		ipdu->cmdsn = htonl(s->cmdseqnum);
		if (!t->immediate)
			s->cmdseqnum++;
		break;
	}
}

/*
 * Can the connection go on after this Reject?  That is so if nothing waits for
 * an answer to the rejected PDU.  A running command may never get one.
 */
static int
task_reject_harmless(struct connection *c, struct pdu *p)
{
	struct iscsi_pdu *rejected;
	struct task *t;
	size_t n;

	/* the data is the header of the rejected PDU */
	rejected = pdu_getbuf(p, &n, PDU_DATA);
	if (rejected == NULL || n < sizeof(*rejected))
		return 0;

	switch (ISCSI_PDU_OPCODE(rejected->opcode)) {
	case ISCSI_OP_I_NOP:
		return 1;
	case ISCSI_OP_SCSI_REQUEST:
	case ISCSI_OP_DATA_OUT:
		TAILQ_FOREACH(t, &c->tasks, entry)
			if (t->itt == ntohl(rejected->itt))
				return 0;
		return 1;
	default:
		return 0;
	}
}

void
task_pdu_cb(struct connection *c, struct pdu *p)
{
	struct task *t;
	struct iscsi_pdu *ipdu;
	u_int32_t itt;

	ipdu = pdu_getbuf(p, NULL, PDU_HEADER);
	switch (ISCSI_PDU_OPCODE(ipdu->opcode)) {
	case ISCSI_OP_T_NOP:
		if (ipdu->itt == 0xffffffff) {
			/* target issued a ping, must answer back immediately */
			initiator_nop_in_imm(c, p);
			break;
		}
		/* answer to our ping, conn_dispatch() did all that is needed */
		c->expstatsn = ntohl(ipdu->cmdsn) + 1;
		pdu_free(p);
		break;
	case ISCSI_OP_LOGIN_RESPONSE:
	case ISCSI_OP_TEXT_RESPONSE:
	case ISCSI_OP_LOGOUT_RESPONSE:
	case ISCSI_OP_SCSI_RESPONSE:
	case ISCSI_OP_R2T:
	case ISCSI_OP_DATA_IN:
		itt = ntohl(ipdu->itt);
		/*
		 * Only a PDU with a status has a StatSN of its own.  R2T has
		 * none, and Data-In only if the S flag is set.
		 */
		if (ISCSI_PDU_OPCODE(ipdu->opcode) != ISCSI_OP_R2T &&
		    (ISCSI_PDU_OPCODE(ipdu->opcode) != ISCSI_OP_DATA_IN ||
		    ipdu->flags & 1))
			c->expstatsn = ntohl(ipdu->cmdsn) + 1;

		/* XXX for now search the task on the connection queue
		   later on this should be moved to a per session RB tree but
		   now I do the quick ugly thing. */
		TAILQ_FOREACH(t, &c->tasks, entry) {
			if (itt == t->itt)
				break;
		}
		if (t)
			t->callback(c, t->callarg, p);
		else {
			log_debug("no task for PDU found");
			log_pdu(p, 1);
			pdu_free(p);
		}
		break;
	case ISCSI_OP_REJECT:
		c->expstatsn = ntohl(ipdu->cmdsn) + 1;
		log_warnx("target %s rejected a request, reason 0x%02x",
		    log_sockaddr(&c->config.TargetAddr),
		    ((struct iscsi_pdu_reject *)ipdu)->reason);
		if (!task_reject_harmless(c, p))
			conn_fail(c);
		pdu_free(p);
		break;
	default:
		log_warnx("not handled yet. fix me");
		log_pdu(p, 1);
		pdu_free(p);
	}
}
