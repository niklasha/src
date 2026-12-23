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
 * The lease file of a server that shares its leases.  See bindfile.h.
 *
 *	# sync begin 2 generation id
 *	lease 192.0.2.1 {
 *		starts 3 2026/12/23 12:00:00 UTC;
 *		...
 *		# sync lease 192.0.2.1 ...
 *	}
 *	# sync state ...
 *	# sync commit generation serial length sum
 *
 * Only the lines with "# sync" are read.  The other ones are there for
 * people, and for versions of dhcpd(8) that do not know this format, for
 * which the lines with "# sync" are comments.
 *
 * If the first byte is a zero then only the copy counts, see replace().
 *
 * The generation is another one for each new picture.  When the power fails
 * while the file gets longer, the new end of it can be anything that has been
 * on the disk before, for example a part of an older picture.  If that is a
 * part of the copy of this picture, then it has the same generation, but its
 * serial number is not a new one.
 */

#include <sys/types.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dhcp.h"
#include "tree.h"
#include "dhcpd.h"
#include "log.h"
#include "bind.h"
#include "bindfile.h"

#define BF_VERSION	2
#define BF_MAXLINE	2048
#define BF_GENERATIONS	(1 << 30)	/* the next one is one of so many */

#define MAXIMUM(a, b)	((a) > (b) ? (a) : (b))
#define MINIMUM(a, b)	((a) < (b) ? (a) : (b))

/* The steps of writing a new picture. */
#define BF_IDLE		0	/* the file is good */
#define BF_COPY		1	/* write the copy */
#define BF_FILE		2	/* write the file, while the copy is good */
#define BF_BROKEN	3	/* no: the caller has to make a new picture */

static int		 fd = -1;	/* the lease file */
static int		 copyfd = -1;
static off_t		 fileend;	/* end of the last good group */
static u_int64_t	 gen;
static u_int64_t	 newgen;	/* of the picture */
static u_int64_t	 sum;
static int		 step = BF_IDLE;
static int		 picture;	/* the text is a new picture */
static int		 broken;	/* ... and it is wrong already */
static int		 trouble;	/* why it is not finished */
static u_int		 items;		/* added since the last picture */
static u_int		 newitems;

/* The text of the group that is being made. */
static char		*text;
static size_t		 textlen, textsize;

static void		 out(const char *, ...)
			    __attribute__((__format__ (printf, 1, 2)));
static void		 out_hex(const u_int8_t *, size_t);
static void		 out_date(const char *, int64_t);
static u_int64_t	 fnv(const char *, size_t);
static int		 put(int, off_t, const char *, size_t);
static int		 first_byte(char);
static int		 make_room(void);
static int		 replace(void);
static int		 write_picture(void);

/* The last line of a group. */
struct commit {
	const char	*line;
	const char	*next;		/* what comes after it */
	int64_t		 serial;
	int64_t		 size;
	u_int64_t	 sum;
};

static char		*get_all(int, size_t *);
static int		 get_begin(const char *, size_t, u_int64_t *,
			    u_int64_t *);
static int		 get_num(char **, int64_t, int64_t, int64_t *);
static int		 get_hexnum(char **, u_int64_t *);
static int		 get_hex(char **, u_int8_t *, size_t, size_t *);
static int		 get_addr(char **, u_int32_t *);
static int		 get_lease(char *, bf_lease_fn);
static int		 get_state(char *, struct bindsrv *);
static int		 get_group(const char *, size_t, struct bindsrv *,
			    bf_lease_fn, int *);
static int		 get_picture(const char *, size_t, struct bindsrv *,
			    bf_lease_fn, u_int64_t, u_int64_t);

/*
 * Writing.
 */

static void
out(const char *fmt, ...)
{
	va_list ap;
	char *p;
	int n;

	for (;;) {
		va_start(ap, fmt);
		n = vsnprintf(text + textlen, textsize - textlen, fmt, ap);
		va_end(ap);
		if (n < 0)
			fatalx("lease file: cannot format");
		if ((size_t)n < textsize - textlen)
			break;
		if ((p = realloc(text, textsize * 2 + 4096)) == NULL)
			fatal("lease file");
		text = p;
		textsize = textsize * 2 + 4096;
	}
	textlen += n;
}

static void
out_hex(const u_int8_t *p, size_t len)
{
	if (len == 0)
		out(" -");
	else
		out(" ");
	while (len-- > 0)
		out("%02x", *p++);
}

static void
out_date(const char *what, int64_t when)
{
	char buf[64];
	time_t t = when;
	struct tm *tm;

	if ((tm = gmtime(&t)) == NULL ||
	    strftime(buf, sizeof(buf), DB_TIMEFMT, tm) == 0)
		strlcpy(buf, "0 1970/01/01 00:00:00 UTC", sizeof(buf));
	out("\t%s %s;\n", what, buf);
}

/* FNV-1a, to see whether all of the text is there. */
static u_int64_t
fnv(const char *p, size_t len)
{
	u_int64_t h = 0xcbf29ce484222325ULL;

	while (len-- > 0)
		h = (h ^ (u_int8_t)*p++) * 0x100000001b3ULL;
	return (h);
}

/* Is there still something to be done for the last picture? */
static int
unfinished(void)
{
	return (step != BF_IDLE && step != BF_BROKEN);
}

/*
 * When does it end for somebody who only knows my clock?  That is important if
 * the clock has been set, and the other server was not there to agree.
 */
static int64_t
last_end(const struct binding *b)
{
	return (b->mine > b->end ? b->mine : b->end);
}

/*
 * For an older version this address is abandoned, until b->avoid.  It ignores
 * a lease for it that has been added to the file later.
 */
int
bf_away(const struct binding *b)
{
	return (b->ver == BIND_NEVER || b->ver == BIND_CLASH ||
	    b->avoid > last_end(b));
}

/* Add a lease to the group.  The name is that of the client, or NULL. */
void
bf_lease(u_int32_t addr, const struct binding *b, const char *name)
{
	struct in_addr ina;
	struct bind_client c = b->cli;
	const char *p;
	int64_t end = last_end(b);
	int away = bf_away(b), i;

	if (unfinished())
		return;
	if (name == NULL)
		name = "";
	ina.s_addr = htonl(addr);

	if (b->avoid > end)
		end = b->avoid;
	out("lease %s {\n", inet_ntoa(ina));
	out_date("starts", b->starts);
	out_date("ends", end);
	if (away)
		out("\tabandoned;\n");
	else {
		if (c.hlen != 0 && (c.htype == HTYPE_ETHER ||
		    c.htype == HTYPE_IPSEC_TUNNEL))
			out("\thardware %s %s;\n", hardware_types[c.htype],
			    print_hw_addr(c.htype, c.hlen, c.haddr));
		if (c.idlen != 0) {
			out("\tuid %02x", c.id[0]);
			for (i = 1; i < c.idlen; i++)
				out(":%02x", c.id[i]);
			out(";\n");
		}
		/* A quote in a name would hide the leases that follow. */
		for (p = name; *p > 32 && *p < 127 && *p != '"' && *p != '\\';
		    p++)
			;
		if (p != name && *p == '\0')
			out("\tclient-hostname \"%s\";\n", name);
	}

	out("\t# sync lease %s %" PRId64 " %" PRId64 " %" PRId64 " %" PRId64
	    " %" PRId64 " %u %u", inet_ntoa(ina), b->ver, b->end, b->starts,
	    b->avoid, b->mine, b->unsent, c.htype);
	out_hex(c.haddr, c.hlen);
	out_hex(c.id, c.idlen);
	out_hex((const u_int8_t *)name, strnlen(name, 255));
	out("\n}\n");
	newitems++;
}

/* Forget the leases of this group. */
void
bf_forget(void)
{
	if (unfinished())
		return;
	textlen = 0;
	newitems = 0;
	picture = 0;
}

/* A new picture is to be written.  The caller adds all leases to it. */
void
bf_begin(const struct bindsrv *s)
{
	if (unfinished())
		return;
	bf_forget();
	picture = 1;
	newgen = gen + 1 + arc4random_uniform(BF_GENERATIONS);
	out("# sync begin %d %" PRIu64 " %" PRIx64 "\n", BF_VERSION, newgen,
	    s->id);
	out("# dhcpd(8) shares these leases with another server.  It only "
	    "reads the lines with\n# \"sync\" in them, see dhcpd.leases(5) "
	    "before you change anything here.\n");
}

static int
put(int where, off_t off, const char *p, size_t len)
{
	ssize_t n;

	while (len > 0) {
		n = pwrite(where, p, len, off);
		if (n == -1 && errno == EINTR)
			continue;
		if (n == -1)
			return (0);
		if (n == 0) {
			errno = ENOSPC;
			return (0);
		}
		p += n;
		off += n;
		len -= n;
	}
	return (1);
}

/*
 * No lease file begins with a zero.  So while there is one the copy counts, and
 * only then, whatever else is found in the file when the machine has stopped.
 */
static int
first_byte(char c)
{
	return (put(fd, 0, &c, 1) && fsync(fd) != -1);
}

/*
 * Is there room for the new text?  Make the file that long, with blank lines.
 *
 * An older version of dhcpd(8) does not know that there is a copy.  So if there
 * is no room then the file becomes again what it was, and 0 is returned, or -1
 * if that is not possible either.
 */
static int
make_room(void)
{
	char blank[512], first;
	struct stat st;
	off_t end, size = textlen;
	size_t n;
	int error, undone;

	if (fstat(fd, &st) == -1)
		return (0);
	if (st.st_size >= size)
		return (1);
	if (st.st_size != 0 && pread(fd, &first, 1, 0) != 1)
		return (0);
	if (first_byte('\0')) {
		memset(blank, '\n', sizeof(blank));
		for (end = MAXIMUM(st.st_size, 1); end < size; end += n) {
			n = MINIMUM(size - end, (off_t)sizeof(blank));
			if (!put(fd, end, blank, n))
				break;
		}
		if (end >= size && fsync(fd) != -1)
			return (1);
	}
	error = errno;
	undone = ftruncate(fd, st.st_size) != -1 && fsync(fd) != -1 &&
	    (st.st_size == 0 || first_byte(first));
	errno = error;
	return (undone ? 0 : -1);
}

/* Replace the text in the file. */
static int
replace(void)
{
	return (first_byte('\0') && put(fd, 1, text + 1, textlen - 1) &&
	    ftruncate(fd, textlen) != -1 && fsync(fd) != -1 &&
	    first_byte(text[0]));
}

/* Do what is left to do for a new picture. */
static int
write_picture(void)
{
	sigset_t all, old;
	int room;

	/* If I am to stop, then not in the middle of this. */
	sigfillset(&all);
	sigprocmask(SIG_BLOCK, &all, &old);
	trouble = 0;
	switch (step) {
	case BF_COPY:
		if (!put(copyfd, 0, text, textlen) ||
		    ftruncate(copyfd, textlen) == -1 || fsync(copyfd) == -1 ||
		    (room = make_room()) == 0)
			break;
		step = BF_FILE;
		if (room == -1)
			break;
		/* FALLTHROUGH */
	case BF_FILE:
		if (!replace())
			break;
		(void)ftruncate(copyfd, 0);
		gen = newgen;
		fileend = textlen;
		step = BF_IDLE;
		items = 0;
		bf_forget();
	}
	if (step != BF_IDLE)
		trouble = errno;
	sigprocmask(SIG_SETMASK, &old, NULL);
	errno = trouble;
	return (step == BF_IDLE);
}

/*
 * Write the group.  Returns 0 if that has failed: then nothing of it counts,
 * unless it is a new picture, and bf_failed() may say that the file can not
 * be used until bf_retry() has succeeded.
 */
int
bf_commit(const struct bindsrv *s)
{
	size_t size;
	int error, was = step;

	if (unfinished() || (step == BF_BROKEN && !picture)) {
		bf_forget();
		errno = trouble != 0 ? trouble : EIO;
		return (0);
	}
	out("# sync state %" PRIx64 " %" PRId64 " %" PRId64 " %" PRId64
	    " %" PRId64 " %" PRId64 " %" PRId64 " %u.%u.%u.%u"
	    " %u %u %u %u %u %u\n", s->peer, s->check, s->seen,
	    s->adopted, s->z, s->vouched, s->limit, s->addr >> 24,
	    (s->addr >> 16) & 255, (s->addr >> 8) & 255, s->addr & 255,
	    s->half, s->replaced, s->imported, s->doubt, s->base1, s->base2);
	size = textlen;
	out("# sync commit %" PRIu64 " %" PRId64 " %zu ",
	    picture ? newgen : gen, s->serial, size);
	sum = fnv(text, textlen);
	out("%016" PRIx64 "\n", sum);

	if (picture) {
		step = BF_COPY;
		if (write_picture())
			return (1);
		error = errno;
		if (step == BF_COPY) {
			/* The file is as good or bad as it was. */
			step = was;
			(void)ftruncate(copyfd, 0);
			bf_forget();
		}
		errno = error;
		return (0);
	}
	if (!put(fd, fileend, text, textlen) || fsync(fd) == -1) {
		trouble = errno;
		(void)ftruncate(fd, fileend);
		step = BF_BROKEN;
		bf_forget();
		errno = trouble;
		return (0);
	}
	fileend += textlen;
	items += newitems;
	bf_forget();
	return (1);
}

/* Is there something wrong with the file?  Then nothing can be committed. */
int
bf_failed(void)
{
	return (step != BF_IDLE);
}

/*
 * The file is not right any more: nothing counts before a new picture does.
 * If the last picture is not finished then the copy may be the only good file.
 * So it is not touched until the file is good again.
 */
void
bf_break(void)
{
	if (unfinished())
		broken = 1;
	else {
		step = BF_BROKEN;
		bf_forget();
	}
}

/*
 * Try again.  Returns 1 if the file is good now, and -1 if the caller has to
 * make a new picture.
 */
int
bf_retry(void)
{
	if (unfinished() && !write_picture())
		return (0);
	if (broken) {
		broken = 0;
		step = BF_BROKEN;
	}
	return (step == BF_BROKEN ? -1 : 1);
}

/* The number of leases that have been added since the last picture. */
u_int
bf_items(void)
{
	return (items);
}

/*
 * Reading.
 */

/* Open the files.  They stay open, because there is no way back later. */
int
bf_open(const char *path)
{
	char *copy;
	int i;

	if (asprintf(&copy, "%s~", path) == -1)
		fatal("lease file");
	if ((fd = open(path, O_RDWR|O_CREAT|O_CLOEXEC, 0640)) == -1) {
		log_warn("%s", path);
		return (0);
	}
	if ((copyfd = open(copy, O_RDWR|O_CREAT|O_CLOEXEC, 0640)) == -1) {
		log_warn("%s", copy);
		return (0);
	}
	free(copy);

	/* Another one may be about to leave. */
	for (i = 0; flock(fd, LOCK_EX|LOCK_NB) == -1; i++) {
		if (errno != EWOULDBLOCK || i == 50) {
			log_warn("%s: is another dhcpd running", path);
			return (0);
		}
		usleep(100000);
	}
	return (1);
}

/* For a child that has no use for them. */
void
bf_close(void)
{
	close(fd);
	close(copyfd);
	fd = copyfd = -1;
}

/* All of a file, with a NUL at the end. */
static char *
get_all(int where, size_t *len)
{
	struct stat st;
	char *p;
	ssize_t n;
	size_t off = 0;

	if (fstat(where, &st) == -1)
		return (NULL);
	if ((p = malloc(st.st_size + 1)) == NULL)
		return (NULL);
	while (off < (size_t)st.st_size) {
		n = pread(where, p + off, st.st_size - off, off);
		if (n == -1 && errno == EINTR)
			continue;
		if (n == -1) {
			free(p);
			return (NULL);
		}
		if (n == 0)
			break;
		off += n;
	}
	p[off] = '\0';
	*len = off;
	return (p);
}

static int
get_num(char **s, int64_t min, int64_t max, int64_t *v)
{
	char *p, *ep;
	long long n;

	if ((p = strsep(s, " ")) == NULL || *p == '\0' ||
	    strspn(p, "-0123456789") != strlen(p))
		return (0);
	errno = 0;
	n = strtoll(p, &ep, 10);
	if (*ep != '\0' || errno != 0 || n < min || n > max)
		return (0);
	*v = n;
	return (1);
}

static int
get_hexnum(char **s, u_int64_t *v)
{
	char *p;

	if ((p = strsep(s, " ")) == NULL || *p == '\0' || strlen(p) > 16 ||
	    strspn(p, "0123456789abcdef") != strlen(p))
		return (0);
	*v = strtoull(p, NULL, 16);
	return (1);
}

static int
get_hex(char **s, u_int8_t *buf, size_t size, size_t *len)
{
	static const char digits[] = "0123456789abcdef";
	char *p;
	size_t i, n;

	if ((p = strsep(s, " ")) == NULL)
		return (0);
	*len = 0;
	if (strcmp(p, "-") == 0)
		return (1);
	n = strlen(p);
	if (n == 0 || n % 2 != 0 || n / 2 > size || strspn(p, digits) != n)
		return (0);
	for (i = 0; i < n / 2; i++)
		buf[i] = (strchr(digits, p[2 * i]) - digits) << 4 |
		    (strchr(digits, p[2 * i + 1]) - digits);
	*len = n / 2;
	return (1);
}

static int
get_addr(char **s, u_int32_t *addr)
{
	struct in_addr ina;
	char *p;

	if ((p = strsep(s, " ")) == NULL || inet_pton(AF_INET, p, &ina) != 1)
		return (0);
	*addr = ntohl(ina.s_addr);
	return (1);
}

static int
get_lease(char *s, bf_lease_fn fn)
{
	struct binding b;
	u_int8_t name[256];
	u_int32_t addr;
	size_t hlen, idlen, namelen;
	int64_t unsent, htype;

	memset(&b, 0, sizeof(b));
	if (!get_addr(&s, &addr) ||
	    !get_num(&s, 0, INT64_MAX / 4, &b.ver) ||
	    !get_num(&s, 0, INT64_MAX / 4, &b.end) ||
	    !get_num(&s, 0, INT64_MAX / 4, &b.starts) ||
	    !get_num(&s, 0, INT64_MAX / 4, &b.avoid) ||
	    !get_num(&s, 0, INT64_MAX / 4, &b.mine) ||
	    !get_num(&s, 0, 1, &unsent) ||
	    !get_num(&s, 0, 255, &htype) ||
	    !get_hex(&s, b.cli.haddr, sizeof(b.cli.haddr), &hlen) ||
	    !get_hex(&s, b.cli.id, sizeof(b.cli.id), &idlen) ||
	    !get_hex(&s, name, sizeof(name) - 1, &namelen) || s != NULL)
		return (0);
	name[namelen] = '\0';
	b.unsent = unsent;
	b.cli.htype = htype;
	b.cli.hlen = hlen;
	b.cli.idlen = idlen;
	if (fn != NULL)
		fn(addr, &b, namelen != 0 ? (char *)name : NULL);
	return (1);
}

static int
get_state(char *s, struct bindsrv *srv)
{
	int64_t half, replaced, imported, doubt, base1, base2;

	if (!get_hexnum(&s, &srv->peer) ||
	    !get_num(&s, 0, INT64_MAX / 4, &srv->check) ||
	    !get_num(&s, 0, INT64_MAX / 4, &srv->seen) ||
	    !get_num(&s, 0, INT64_MAX / 4, &srv->adopted) ||
	    !get_num(&s, 0, INT64_MAX / 4, &srv->z) ||
	    !get_num(&s, 0, INT64_MAX / 4, &srv->vouched) ||
	    !get_num(&s, 0, INT64_MAX / 4, &srv->limit) ||
	    !get_addr(&s, &srv->addr) ||
	    !get_num(&s, 0, BIND_NOHALF, &half) ||
	    !get_num(&s, 0, BIND_R_FILE | BIND_R_PEER, &replaced) ||
	    !get_num(&s, 0, 1, &imported) ||
	    !get_num(&s, 0, 1, &doubt) ||
	    !get_num(&s, 0, 1, &base1) ||
	    !get_num(&s, 0, 1, &base2) || s != NULL)
		return (0);
	srv->half = half;
	srv->replaced = replaced;
	srv->imported = imported;
	srv->doubt = doubt;
	srv->base1 = base1;
	srv->base2 = base2;
	return (1);
}

/* Returns 0 if this can not be a group, whoever has changed it. */
static int
get_group(const char *p, size_t len, struct bindsrv *s, bf_lease_fn fn,
    int *state)
{
	char line[BF_MAXLINE];
	const char *nl;
	size_t n;

	*state = 0;
	for (; len > 0; p += n + 1, len -= n + 1) {
		if ((nl = memchr(p, '\n', len)) == NULL)
			return (0);
		n = nl - p;
		if (memchr(p, '\0', n) != NULL)
			return (0);
		if (*p == '\t' && n > 1 && p[1] == '#') {
			p++;
			n--;
			len--;
		}
		if (n < 7 || strncmp(p, "# sync ", 7) != 0)
			continue;
		if (n >= sizeof(line))
			return (0);
		memcpy(line, p, n);
		line[n] = '\0';
		if (strncmp(line, "# sync lease ", 13) == 0) {
			if (!get_lease(line + 13, fn))
				return (0);
		} else if (strncmp(line, "# sync state ", 13) == 0) {
			if (!get_state(line + 13, s))
				return (0);
			*state = 1;
		} else if (strncmp(line, "# sync begin ", 13) != 0 &&
		    strncmp(line, "# sync commit ", 14) != 0)
			return (0);
	}
	return (1);
}

/* The first line of a file: is it one of this version? */
static int
get_begin(const char *p, size_t len, u_int64_t *g, u_int64_t *id)
{
	char line[128], *s = line;
	const char *nl;
	int64_t version, n;

	if (len < 13 || strncmp(p, "# sync begin ", 13) != 0)
		return (0);
	if ((nl = memchr(p, '\n', len)) == NULL || nl - p >= sizeof(line))
		return (0);
	memcpy(line, p, nl - p);
	line[nl - p] = '\0';
	s += 13;
	if (!get_num(&s, BF_VERSION, BF_VERSION, &version) ||
	    !get_num(&s, 1, INT64_MAX / 4, &n) || !get_hexnum(&s, id) ||
	    s != NULL || *id == 0)
		return (0);
	*g = n;
	return (1);
}

/* Is it a lease file of an older version, or has one of mine been damaged? */
static int
is_old(const char *p, size_t len)
{
	const char *end = p + len;

	if (memmem(p, len, "# sync ", 7) != NULL)
		return (0);
	while (p < end && strchr(" \t\n#", *p) != NULL && *p != '\0')
		if (*p != '#')
			p++;
		else if ((p = memchr(p, '\n', end - p)) == NULL)
			return (1);
	return (p == end || (end - p > 6 && strncmp(p, "lease ", 6) == 0));
}

/*
 * Find the end of the next group, if there is one.  Other lines that look like
 * it are from an older picture, or from the copy of this one.
 */
static int
get_commit(const char *p, const char *end, u_int64_t g, int64_t serial,
    struct commit *c)
{
	char line[128], *l;
	const char *nl;
	int64_t num;

	for (; p < end && (nl = memchr(p, '\n', end - p)) != NULL; p = nl + 1) {
		if (nl - p < 14 || nl - p >= sizeof(line) ||
		    strncmp(p, "# sync commit ", 14) != 0)
			continue;
		memcpy(line, p, nl - p);
		line[nl - p] = '\0';
		l = line + 14;
		if (get_num(&l, 1, INT64_MAX / 4, &num) && num == g &&
		    get_num(&l, serial + 1, INT64_MAX / 4, &c->serial) &&
		    get_num(&l, 1, INT64_MAX / 4, &c->size) &&
		    get_hexnum(&l, &c->sum) && l == NULL) {
			c->line = p;
			c->next = nl + 1;
			return (1);
		}
	}
	return (0);
}

/*
 * Read all the groups.  Of the one that has been added last some parts may be
 * missing, or have something old in them, if the machine stopped meanwhile.
 * Then nobody has been told about it, and it does not count.  Everything else
 * that is wrong has been made by somebody with an editor, and then the lines
 * have moved.
 */
static int
get_picture(const char *p, size_t len, struct bindsrv *s, bf_lease_fn fn,
    u_int64_t g, u_int64_t id)
{
	struct bindsrv n;
	struct commit c, later;
	const char *end = p + len;
	int first, last, result = BF_GOOD, state, sum_ok;

	memset(s, 0, sizeof(*s));
	s->id = id;
	for (first = 1; get_commit(p, end, g, s->serial, &c); first = 0) {
		last = !get_commit(c.next, end, g, c.serial, &later);
		sum_ok = fnv(p, c.next - 17 - p) == c.sum;
		if (!first && last && !sum_ok && c.line - p == c.size)
			break;
		n = *s;
		if (!get_group(p, c.next - p, &n, NULL, &state) || !state)
			return (BF_BAD);
		if (fn != NULL)
			(void)get_group(p, c.next - p, &n, fn, &state);
		if (!sum_ok || (!first && c.serial != s->serial + 1))
			result = BF_EDITED;
		*s = n;
		s->serial = c.serial;
		p = c.next;
	}
	return (first ? BF_BAD : result);
}

/*
 * Read the lease file.  The function is called for every lease, in the order
 * in which they are in the file, so a later one replaces an earlier one.
 * bf_begin() and bf_commit() have to follow.
 */
int
bf_load(struct bindsrv *s, bf_lease_fn fn)
{
	char *file;
	u_int64_t id;
	size_t len;
	int r, restore = 0;

	memset(s, 0, sizeof(*s));
	step = BF_BROKEN;	/* there has to be a new picture */
	broken = 0;
	gen = id = 0;
	/*
	 * If the last process was killed then what I read may not be on the
	 * disk yet, and the copy may be the only good one.
	 */
	if (fsync(fd) == -1)
		fatal("lease file");
	if ((file = get_all(fd, &len)) == NULL)
		fatal("lease file");
	if (len != 0 && *file == '\0') {
		/* The machine has stopped while I was writing it. */
		free(file);
		if ((file = get_all(copyfd, &len)) == NULL)
			fatal("copy of the lease file");
		restore = 1;
	} else if (len < 2 || strspn(file, " \t\n") == len) {
		/* A single byte can be anything, if the machine has stopped. */
		free(file);
		return (BF_NEW);
	}
	if (get_begin(file, len, &gen, &id))
		r = get_picture(file, len, s, NULL, gen, id);
	else if (!restore && is_old(file, len)) {
		free(file);
		return (BF_OLD);
	} else
		r = BF_BAD;
	if (r == BF_BAD || (restore && r != BF_GOOD)) {
		memset(s, 0, sizeof(*s));
		gen = 0;
		r = BF_BAD;
		restore = 0;
	} else
		(void)get_picture(file, len, s, fn, gen, id);
	if (restore) {
		/*
		 * The copy is the only good one, so go on where I stopped.  If
		 * there is no room for that, then it is tried again later.
		 */
		free(text);
		text = file;
		textlen = len;
		textsize = len + 1;
		newgen = gen;
		picture = broken = 1;
		step = BF_FILE;
		(void)bf_retry();
	} else
		free(file);
	return (r);
}
