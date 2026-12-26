/*	$OpenBSD: table_proc.c,v 1.24 2026/03/26 18:43:53 op Exp $	*/

/*
 * Copyright (c) 2024 Omar Polo <op@openbsd.org>
 * Copyright (c) 2013 Eric Faurot <eric@openbsd.org>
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

#include <errno.h>
#include <event.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "smtpd.h"
#include "log.h"

#define PROTOCOL_VERSION	"0.1"

/*
 * How long to wait for a table process.  All lookups go through here one at
 * a time, so one that never answers must not hold up the others for ever.
 */
#define TABLE_PROC_TIMEOUT	30

/* The same for a new process to tell which services it has. */
#define TABLE_PROC_HANDSHAKE	10

/* Longest wait before a table process that keeps failing is restarted. */
#define TABLE_PROC_MAXDELAY	30

/* Longest line to accept from a table process. */
#define TABLE_PROC_MAXLINE	(1024 * 1024)

struct table_proc_priv {
	int		 fd;		/* -1 if there is no process */
	char		*buf;		/* line being read, and what follows */
	size_t		 bufsize;
	size_t		 buflen;
	size_t		 linelen;	/* line returned last, with newline */

	struct event	 ev;		/* it exited, or talks unasked */
	struct event	 timer;		/* time to start a new one */
	int		 forking;	/* asked the parent for a new one */
	time_t		 started;
	int		 delay;

	/*
	 * The last ID used in a request.  At the moment the protocol
	 * is synchronous from our point of view, so it's used to
	 * assert that the table replied with the correct ID.
	 */
	char		 lastid[16];
};

static time_t
table_proc_now(void)
{
	struct timespec	 ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1)
		fatal("table-proc: clock_gettime");
	return (ts.tv_sec);
}

static char *
table_proc_nextid(struct table *table)
{
	struct table_proc_priv	*priv = table->t_handle;
	int			 r;

	r = snprintf(priv->lastid, sizeof(priv->lastid), "%08x", arc4random());
	if (r < 0 || (size_t)r >= sizeof(priv->lastid))
		fatal("table-proc: snprintf");

	return (priv->lastid);
}

/*
 * Ask the parent for a new process; it answers with table_proc_forked().
 */
static void
table_proc_restart(int fd, short event, void *arg)
{
	struct table		*table = arg;
	struct table_proc_priv	*priv = table->t_handle;

	if (priv->fd != -1 || priv->forking)
		return;

	priv->forking = 1;
	table_proc_fork(table);
}

/*
 * The process is of no use any more: it is gone, it hangs, or it does not
 * follow the protocol.  Losing it must not take smtpd down.  Close the
 * socket, which makes it exit if it is still there, and get a new one, at
 * once unless the last ones did not live long.  Until then all lookups in
 * this table are temporary failures.
 */
static void
table_proc_fail(struct table *table, const char *reason)
{
	struct table_proc_priv	*priv = table->t_handle;
	struct timeval		 tv;

	if (priv->fd != -1) {
		if (event_initialized(&priv->ev))
			event_del(&priv->ev);
		close(priv->fd);
		priv->fd = -1;
	}
	priv->buflen = priv->linelen = 0;

	if (table_proc_now() - priv->started > 2 * TABLE_PROC_MAXDELAY)
		priv->delay = 0;
	else if (priv->delay == 0)
		priv->delay = 1;
	else if ((priv->delay *= 2) > TABLE_PROC_MAXDELAY)
		priv->delay = TABLE_PROC_MAXDELAY;

	log_warnx("warn: table-proc: lost process for table %s: %s; "
	    "lookups fail temporarily, restarting it in %d seconds",
	    table->t_name, reason, priv->delay);

	tv.tv_sec = priv->delay;
	tv.tv_usec = 0;
	evtimer_set(&priv->timer, table_proc_restart, table);
	evtimer_add(&priv->timer, &tv);
}

/*
 * Replies are read when we wait for them, so if there is something to read
 * at any other time the process has exited or is out of step.
 */
static void
table_proc_event(int fd, short event, void *arg)
{
	struct table	*table = arg;
	char		 c;
	ssize_t		 n;

	if ((n = read(fd, &c, 1)) == -1 && (errno == EINTR || errno == EAGAIN))
		return;
	table_proc_fail(table, n == 0 ? "it exited" :
	    n == -1 ? strerror(errno) : "unexpected output");
}

static int
table_proc_write(struct table_proc_priv *priv, const char *s, size_t len)
{
	ssize_t	 n;

	while (len > 0) {
		if ((n = write(priv->fd, s, len)) == -1) {
			if (errno == EINTR)
				continue;
			return (-1);
		}
		s += n;
		len -= n;
	}
	return (0);
}

/*
 * Read one line, without the newline.  It is valid until the next call.
 * Returns NULL, and the reason, if there is none before the deadline; 0 is
 * no deadline.
 */
static char *
table_proc_readline(struct table_proc_priv *priv, time_t deadline,
    const char **reason)
{
	struct pollfd	 pfd;
	time_t		 now;
	int		 timeout = INFTIM;
	ssize_t		 n;
	size_t		 newsize;
	char		*nl, *p;

	/* drop the previous line */
	if (priv->linelen > 0) {
		priv->buflen -= priv->linelen;
		memmove(priv->buf, priv->buf + priv->linelen, priv->buflen);
		priv->linelen = 0;
	}

	for (;;) {
		if (priv->buflen > 0 &&
		    (nl = memchr(priv->buf, '\n', priv->buflen)) != NULL) {
			*nl = '\0';
			priv->linelen = nl - priv->buf + 1;
			return (priv->buf);
		}

		if (priv->buflen == priv->bufsize) {
			if (priv->bufsize >= TABLE_PROC_MAXLINE) {
				*reason = "line too long";
				return (NULL);
			}
			newsize = priv->bufsize ? priv->bufsize * 2 : LINE_MAX;
			if ((p = realloc(priv->buf, newsize)) == NULL) {
				*reason = "out of memory";
				return (NULL);
			}
			priv->buf = p;
			priv->bufsize = newsize;
		}

		if (deadline != 0) {
			if ((now = table_proc_now()) >= deadline) {
				*reason = "no answer";
				return (NULL);
			}
			timeout = (deadline - now) * 1000;
		}
		pfd.fd = priv->fd;
		pfd.events = POLLIN;
		if ((n = poll(&pfd, 1, timeout)) == -1) {
			if (errno == EINTR)
				continue;
			*reason = strerror(errno);
			return (NULL);
		}
		if (n == 0)
			continue;

		n = read(priv->fd, priv->buf + priv->buflen,
		    priv->bufsize - priv->buflen);
		if (n == -1) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			*reason = strerror(errno);
			return (NULL);
		}
		if (n == 0) {
			*reason = "it exited";
			return (NULL);
		}
		priv->buflen += n;
	}
}

static int
table_proc_send(struct table *table, const char *type, int service,
    const char *param)
{
	struct table_proc_priv	*priv = table->t_handle;
	struct timeval		 tv;
	char			*req = NULL;
	int			 len, r;

	if (priv->fd == -1)
		return (-1);

	gettimeofday(&tv, NULL);
	if (service != -1)
		len = asprintf(&req, "table|%s|%lld.%06ld|%s|%s|%s|%s%s%s\n",
		    PROTOCOL_VERSION, (long long)tv.tv_sec, (long)tv.tv_usec,
		    table->t_name, type, table_service_name(service),
		    table_proc_nextid(table), param ? "|" : "",
		    param ? param : "");
	else
		len = asprintf(&req, "table|%s|%lld.%06ld|%s|%s|%s\n",
		    PROTOCOL_VERSION, (long long)tv.tv_sec, (long)tv.tv_usec,
		    table->t_name, type, table_proc_nextid(table));
	if (len == -1) {
		log_warn("warn: table-proc: asprintf");
		return (-1);
	}

	if ((r = table_proc_write(priv, req, len)) == -1)
		table_proc_fail(table, strerror(errno));
	freezero(req, len);
	return (r);
}

/* Returns NULL if there is no usable reply; the process is given up then. */
static const char *
table_proc_recv(struct table *table, const char *type)
{
	struct table_proc_priv	*priv = table->t_handle;
	const char		*l, *reason;
	size_t			 len;

	if ((l = table_proc_readline(priv,
	    table_proc_now() + TABLE_PROC_TIMEOUT, &reason)) == NULL) {
		table_proc_fail(table, reason);
		return (NULL);
	}

	len = strlen(type);
	if (strncmp(l, type, len) != 0)
		goto err;
	l += len;

	if (*l != '|')
		goto err;
	l++;

	len = strlen(priv->lastid);
	if (strncmp(l, priv->lastid, len) != 0)
		goto err;
	l += len;

	if (*l != '|')
		goto err;
	return (++l);

 err:
	table_proc_fail(table, "failed to parse reply");
	return (NULL);
}

/*
 * Greet a new process and learn which services it has, before the deadline.
 * Returns NULL if all is well, or else the reason.
 */
static const char *
table_proc_handshake(struct table *table, time_t deadline)
{
	struct table_proc_priv	*priv = table->t_handle;
	const char		*reason;
	char			*s, *conf = NULL;
	int			 len, r, service, services = 0;

	len = asprintf(&conf, "config|smtpd-version|"SMTPD_VERSION"\n"
	    "config|protocol|"PROTOCOL_VERSION"\n"
	    "config|tablename|%s\n"
	    "config|ready\n", table->t_name);
	if (len == -1)
		return ("out of memory");
	r = table_proc_write(priv, conf, len);
	free(conf);
	if (r == -1)
		return (strerror(errno));

	for (;;) {
		if ((s = table_proc_readline(priv, deadline, &reason)) == NULL)
			return (reason);
		if (strncmp(s, "register|", 9) != 0)
			return ("invalid handshake reply");
		s += 9;
		if (!strcmp(s, "ready"))
			break;
		service = table_service_from_name(s);
		if (service == -1 || service == K_NONE)
			return ("unknown service");

		services |= service;
	}
	if (services == 0)
		return ("no services registered");

	table->t_services = services;
	event_set(&priv->ev, priv->fd, EV_READ | EV_PERSIST, table_proc_event,
	    table);
	event_add(&priv->ev, NULL);
	return (NULL);
}

/*
 * The parent has started a new process, or could not if fd is -1.
 */
void
table_proc_forked(struct table *table, int fd)
{
	struct table_proc_priv	*priv = table->t_handle;
	const char		*reason;

	if (priv == NULL || !priv->forking) {
		if (fd != -1)
			close(fd);
		return;
	}

	priv->forking = 0;
	priv->fd = fd;
	priv->started = table_proc_now();
	if (fd == -1)
		reason = "could not start it";
	else
		reason = table_proc_handshake(table,
		    priv->started + TABLE_PROC_HANDSHAKE);
	if (reason != NULL)
		table_proc_fail(table, reason);
	else
		log_info("info: table-proc: restarted process for table %s",
		    table->t_name);
}

/*
 * API
 */

static int
table_proc_open(struct table *table)
{
	struct table_proc_priv	*priv;
	const char		*reason;

	priv = xcalloc(1, sizeof(*priv));
	priv->started = table_proc_now();
	table->t_handle = priv;

	/* a table that does not work from the start is a mistake in the setup */
	priv->fd = fork_proc_backend("table", table->t_config, table->t_name, 1);
	if (priv->fd == -1)
		fatalx("table-proc: exiting");
	if ((reason = table_proc_handshake(table, 0)) != NULL)
		fatalx("table-proc: table %s: %s", table->t_name, reason);

	return (1);
}

static int
table_proc_update(struct table *table)
{
	const char		*r;

	if (table_proc_send(table, "update", -1, NULL) == -1 ||
	    (r = table_proc_recv(table, "update-result")) == NULL)
		return (0);
	if (!strcmp(r, "ok"))
		return (1);

	if (!strncmp(r, "error", 5)) {
		if (r[5] == '|') {
			r += 6;
			log_warnx("warn: table-proc: %s update failed: %s",
			    table->t_name, r);
		}
		return (0);
	}

	table_proc_fail(table, "failed to parse reply");
	return (0);
}

static void
table_proc_close(struct table *table)
{
	struct table_proc_priv	*priv = table->t_handle;

	if (priv->fd != -1) {
		event_del(&priv->ev);
		close(priv->fd);
	} else if (evtimer_initialized(&priv->timer))
		evtimer_del(&priv->timer);
	free(priv->buf);
	free(priv);

	table->t_handle = NULL;
}

/*
 * The part that lookup and fetch have in common: 1 if there is a value,
 * 0 if there is none, -1 if we do not know, which is a temporary failure.
 */
static int
table_proc_result(struct table *table, const char *req, const char *r,
    char **dst)
{
	if (!strcmp(r, "not-found"))
		return (0);

	if (!strncmp(r, "error", 5)) {
		if (r[5] == '|') {
			r += 6;
			log_warnx("warn: table-proc: %s %s failed: %s",
			    table->t_name, req, r);
		}
		errno = EAGAIN;
		return (-1);
	}

	/* check op */
	if (dst == NULL && !strncmp(r, "found", 5))
		return (1);

	if (dst == NULL || strncmp(r, "found|", 6) != 0) {
		table_proc_fail(table, "failed to parse reply");
		errno = EAGAIN;
		return (-1);
	}

	r += 6;
	if (*r == '\0') {
		log_warnx("warn: table-proc: %s %s failed: empty response",
		    table->t_name, req);
		errno = EINVAL;
		return (-1);
	}
	if ((*dst = strdup(r)) == NULL)
		return (-1);
	return (1);
}

static int
table_proc_lookup(struct table *table, enum table_service s, const char *k, char **dst)
{
	const char		*req = "lookup", *res = "lookup-result";
	const char		*r;

	if (dst == NULL) {
		req = "check";
		res = "check-result";
	}

	/* k cannot contain newlines */
	if (k[strcspn(k, "\r\n")] != '\0') {
		errno = EINVAL;
		return (-1);
	}

	if (table_proc_send(table, req, s, k) == -1 ||
	    (r = table_proc_recv(table, res)) == NULL) {
		errno = EAGAIN;
		return (-1);
	}
	return (table_proc_result(table, req, r, dst));
}

static int
table_proc_fetch(struct table *table, enum table_service s, char **dst)
{
	const char		*r;

	if (table_proc_send(table, "fetch", s, NULL) == -1 ||
	    (r = table_proc_recv(table, "fetch-result")) == NULL) {
		errno = EAGAIN;
		return (-1);
	}
	return (table_proc_result(table, "fetch", r, dst));
}

struct table_backend table_backend_proc = {
	.name = "proc",
	.services = K_ANY,
	.config = NULL,
	.add = NULL,
	.dump = NULL,
	.open = table_proc_open,
	.update = table_proc_update,
	.close = table_proc_close,
	.lookup = table_proc_lookup,
	.fetch = table_proc_fetch,
};
