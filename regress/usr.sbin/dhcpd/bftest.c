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
 * The lease file on a disk that forgets everything that has not been synced,
 * sector by sector, whenever it likes, and that fails now and then.  Or only
 * the process is killed: then the next one reads what may never get there.
 *
 * What the system could not write it may try again, or it forgets that, and
 * then fsync(2) fails until the process has gone.
 *
 * usage: bftest [-r runs] [-s seed] [-t seconds]
 */

#include <sys/types.h>
#include <sys/stat.h>

#include <err.h>
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static ssize_t	 sim_pwrite(int, const void *, size_t, off_t);
static ssize_t	 sim_pread(int, void *, size_t, off_t);
static int	 sim_ftruncate(int, off_t);
static int	 sim_fsync(int);
static int	 sim_fstat(int, struct stat *);
static u_int64_t rnd(u_int64_t);

#define pwrite		sim_pwrite
#define pread		sim_pread
#define ftruncate	sim_ftruncate
#define fsync		sim_fsync
#define fstat(a, b)	sim_fstat(a, b)
#define arc4random_uniform(n)	rnd(n)
#define sigprocmask(h, s, o)	((void)(s), (void)(o))
#include "bindfile.c"
#undef pwrite
#undef pread
#undef ftruncate
#undef fsync
#undef fstat
#undef arc4random_uniform
#undef sigprocmask

/* If it fails it has to say why. */
static int	 why(int);
#define bf_commit(s)		why(bf_commit(s))
#define bf_retry()		why(bf_retry())

#define SECT	512
#define MAXSECT	4096
#define NADDR	12

struct file {
	u_int8_t	disk[MAXSECT][SECT];	/* what is there for sure */
	u_int8_t	mem[MAXSECT][SECT];	/* what the system sees */
	u_int8_t	dirty[MAXSECT];
	off_t		disksize, memsize;
	int		bad;		/* fsync fails until it is closed */
};

static struct file	 files[2];

/* Blocks that were part of a file before.  Any file can get them again. */
#define NFREED	400
static u_int8_t		 freed[NFREED][SECT];
static u_int		 nfreed;
static jmp_buf		 power;
static int		 crash_in, error_in;	/* calls from now, or 0 */
static u_int64_t	 rnd_state, seed;
static u_int64_t	 ncrash, nerror, nload, nold, nnew, nedit, nbad, ntried;
static u_int64_t	 nstep, nunfinished, nfirst, nuntouched, nkill;
static u_int64_t	 nstuck, nlate;
static int		 killed, forgets, loading;
static int		 gave;		/* errors since the file was good */

struct world {
	struct bindsrv	s;
	struct binding	b[NADDR];
	char		name[NADDR][300];
};
static struct world	 mem, was, got, tried;

/* What may be on the disk instead, after the process has been killed. */
#define NPRIOR	100
static struct world	 prior[NPRIOR];
static int		 nprior;

static u_int64_t
rnd(u_int64_t n)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return ((rnd_state >> 11) % n);
}

static void
fail(const char *why)
{
	if (getenv("BF_DUMP") != NULL) {
		int i;
		char name[40];
		FILE *fp;

		for (i = 0; i < 2; i++) {
			snprintf(name, sizeof(name), "dump.%d", i);
			if ((fp = fopen(name, "w")) == NULL)
				err(1, "%s", name);
			fwrite(files[i].mem, 1, files[i].memsize, fp);
			fclose(fp);
		}
	}
	printf("FAIL seed %llu: %s\n", (unsigned long long)seed, why);
	exit(1);
}

static int
why(int r)
{
	if (r == 1)
		gave = 0;
	else if (r == 0 && (errno == EIO ? !(gave & 1) :
	    errno == ENOSPC ? !(gave & 2) : 1))
		fail("this is not why it has failed");
	return (r);
}

/* What is on the disk where a file gets longer? */
static void
new_block(u_int8_t *disk)
{
	static u_int last;

	if (nfreed > 0 && rnd(4)) {
		/* often the next one of the same file */
		last = (rnd(3) ? last + 1 : rnd(NFREED)) %
		    MINIMUM(nfreed, NFREED);
		memcpy(disk, freed[last], SECT);
	} else
		memset(disk, rnd(2) ? 0 : rnd(256), SECT);
}

/* Only the process is gone. */
static void
kill_it(void)
{
	struct file *f;
	int i, k;

	nkill++;
	killed = 1;
	files[0].bad = files[1].bad = 0;
	/* What it has left behind may be lost, too.  The next one is told. */
	if (forgets && rnd(3) == 0)
		for (i = 0; i < 2; i++) {
			f = &files[i];
			for (k = 0; k < MAXSECT; k++)
				if (f->dirty[k] && rnd(2)) {
					memcpy(f->mem[k], f->disk[k], SECT);
					f->dirty[k] = 0;
					f->bad = 1;
					nlate++;
				}
		}
	longjmp(power, 1);
}

/* The power fails.  Each sector that was not synced is written, or not. */
static void
lose_power(void)
{
	struct file *f;
	off_t end;
	int i, k;

	ncrash++;
	for (i = 0; i < 2; i++) {
		f = &files[i];
		f->bad = 0;
		if (rnd(2))
			f->disksize = f->memsize;
		else if (f->memsize > f->disksize && rnd(2))
			f->disksize += rnd(f->memsize - f->disksize);
		for (k = 0; k < MAXSECT; k++)
			if (f->dirty[k] && rnd(2))
				memcpy(f->disk[k], f->mem[k], SECT);
		memset(f->dirty, 0, sizeof(f->dirty));
		memcpy(f->mem, f->disk, sizeof(f->mem));
		f->memsize = f->disksize;
		/* nothing is behind the end */
		end = f->memsize;
		for (k = end / SECT; k < MAXSECT; k++)
			memset(f->mem[k] + (k == end / SECT ? end % SECT : 0),
			    0, SECT - (k == end / SECT ? end % SECT : 0));
	}
}

static int
mishap(void)
{
	if (crash_in != 0 && --crash_in == 0) {
		if (rnd(4) == 0)
			kill_it();
		killed = 0;
		lose_power();
		longjmp(power, 1);
	}
	if (error_in != 0 && --error_in == 0) {
		nerror++;
		if (rnd(2))
			error_in = 1 + rnd(4);
		return (1);
	}
	return (0);
}

static ssize_t
sim_pwrite(int n, const void *buf, size_t len, off_t off)
{
	struct file *f = &files[n];
	size_t i;
	int k;

	if (len > 1 && rnd(3) == 0)
		len = 1 + rnd(len);
	for (i = 0; i < len; i++) {
		if ((i == 0 || (off + i) % SECT == 0) && mishap()) {
			if (!forgets || rnd(3)) {
				if (i > 0 && rnd(2))
					return (i);
				errno = rnd(2) ? ENOSPC : EIO;
				gave |= errno == EIO ? 1 : 2;
				return (-1);
			}
			/* It is an older one, and only fsync will tell. */
			if ((k = (off + i) / SECT) > 3)
				k -= rnd(4);
			if (f->dirty[k]) {
				memcpy(f->mem[k], f->disk[k], SECT);
				f->dirty[k] = 0;
			}
			f->bad = 1;
			gave |= 1;
			nlate++;
		}
		if ((off + i) / SECT >= MAXSECT)
			errx(1, "file too long");
		if ((off_t)(off + i) >= f->memsize && (off + i) % SECT == 0)
			new_block(f->disk[(off + i) / SECT]);
		f->mem[(off + i) / SECT][(off + i) % SECT] =
		    ((const u_int8_t *)buf)[i];
		f->dirty[(off + i) / SECT] = 1;
		if ((off_t)(off + i) >= f->memsize)
			f->memsize = off + i + 1;
	}
	return (len);
}

static ssize_t
sim_pread(int n, void *buf, size_t len, off_t off)
{
	struct file *f = &files[n];

	if (off >= f->memsize)
		return (0);
	if ((off_t)(off + len) > f->memsize)
		len = f->memsize - off;
	memcpy(buf, (u_int8_t *)f->mem + off, len);
	return (len);
}

static int
sim_ftruncate(int n, off_t size)
{
	struct file *f = &files[n];
	int k;

	if (mishap()) {
		errno = EIO;
		gave |= 1;
		return (-1);
	}
	if (size < f->memsize) {
		for (k = (size + SECT - 1) / SECT; (off_t)k * SECT < f->memsize;
		    k++)
			memcpy(freed[nfreed++ % NFREED],
			    rnd(2) ? f->disk[k] : f->mem[k], SECT);
		memset((u_int8_t *)f->mem + size, 0, f->memsize - size);
		for (k = size / SECT; k <= f->memsize / SECT; k++)
			f->dirty[k] = 1;
	}
	f->memsize = size;
	return (0);
}

static int
sim_fsync(int n)
{
	struct file *f = &files[n];
	int k;

	/* the worst moment for a kill: only the first byte is missing */
	if (n == 0 && crash_in != 0 && f->disk[0][0] == '\0' &&
	    f->mem[0][0] != '\0' && rnd(4) == 0)
		kill_it();
	if (mishap()) {
		/* some of it may have been written */
		for (k = 0; k < MAXSECT; k++)
			if (f->dirty[k] && rnd(2)) {
				memcpy(f->disk[k], f->mem[k], SECT);
				f->dirty[k] = 0;
			} else if (f->dirty[k] && forgets) {
				memcpy(f->mem[k], f->disk[k], SECT);
				f->dirty[k] = 0;
			}
		f->bad = forgets;
		errno = EIO;
		gave |= 1;
		return (-1);
	}
	for (k = 0; k < MAXSECT; k++)
		if (f->dirty[k])
			memcpy(f->disk[k], f->mem[k], SECT);
	memset(f->dirty, 0, sizeof(f->dirty));
	f->disksize = f->memsize;
	if (f->bad) {
		errno = EIO;
		gave |= 1;
		return (-1);
	}
	return (0);
}

static int
sim_fstat(int n, struct stat *st)
{
	memset(st, 0, sizeof(*st));
	st->st_size = files[n].memsize;
	return (0);
}

/* A lease with everything that can be in one. */
static void
some_lease(int a)
{
	struct binding *b = &mem.b[a];
	int i, n;

	memset(b, 0, sizeof(*b));
	if (rnd(10) == 0) {
		b->avoid = 1 + rnd(2000000000);
		mem.name[a][0] = '\0';
		return;
	}
	b->ver = rnd(4) ? rnd(2000000000) + 4 : 1 + rnd(3);
	b->end = rnd(2000000000);
	b->starts = rnd(2000000000);
	b->avoid = rnd(3) ? 0 : rnd(2000000000);
	b->mine = rnd(2) ? b->end : rnd(2000000000);
	b->unsent = rnd(2);
	b->cli.htype = rnd(3) ? 1 : rnd(256);
	b->cli.hlen = rnd(3) ? 6 : rnd(17);
	b->cli.idlen = rnd(2) ? 0 : rnd(256);
	for (i = 0; i < b->cli.hlen; i++)
		b->cli.haddr[i] = rnd(256);
	for (i = 0; i < b->cli.idlen; i++)
		b->cli.id[i] = rnd(256);
	n = rnd(3) ? rnd(12) : rnd(256);
	for (i = 0; i < n; i++)
		mem.name[a][i] = rnd(10) ? 'a' + rnd(26) : 1 + rnd(255);
	mem.name[a][i] = '\0';
}

static void
some_state(void)
{
	mem.s.peer = rnd(3) ? rnd(1ULL << 62) : 0;
	mem.s.check = rnd(1000);
	mem.s.seen = rnd(1000);
	mem.s.adopted = rnd(2000000000);
	mem.s.z = rnd(2000000000);
	mem.s.vouched = rnd(2000000000);
	mem.s.limit = rnd(2000000000);
	mem.s.addr = rnd(1ULL << 32);
	mem.s.half = rnd(3);
	mem.s.replaced = rnd(4);
	mem.s.imported = rnd(2);
	mem.s.doubt = rnd(2);
	mem.s.base1 = rnd(2);
	mem.s.base2 = rnd(2);
}

static void
loaded(u_int32_t addr, const struct binding *b, const char *name)
{
	if (addr < 1000 || addr >= 1000 + NADDR)
		return;
	got.b[addr - 1000] = *b;
	memset(got.name[addr - 1000], 0, sizeof(got.name[0]));
	if (name != NULL)
		strlcpy(got.name[addr - 1000], name, sizeof(got.name[0]));
}

static int
load(void)
{
	int r;

	nload++;
	memset(&got, 0, sizeof(got));
	loading = 1;		/* it may give up, and is started again */
	r = bf_load(&got.s, loaded);
	loading = 0;
	return (r);
}

/* Where do they differ? */
static void
differ(const struct world *a, const struct world *b)
{
	int i, k;

	for (k = 0; k < (int)sizeof(a->s); k++)
		if (((u_int8_t *)&a->s)[k] != ((u_int8_t *)&b->s)[k])
			printf("state: byte %d\n", k);
	for (i = 0; i < NADDR; i++) {
		for (k = 0; k < (int)sizeof(a->b[i]); k++)
			if (((u_int8_t *)&a->b[i])[k] !=
			    ((u_int8_t *)&b->b[i])[k])
				printf("lease %d: byte %d\n", i, k);
		if (strcmp(a->name[i], b->name[i]) != 0)
			printf("name %d: \"%s\" \"%s\"\n", i, a->name[i],
			    b->name[i]);
	}
}

static int
same(const struct world *a, const struct world *b)
{
	int i;

	if (memcmp(&a->s, &b->s, sizeof(a->s)) != 0)
		return (0);
	for (i = 0; i < NADDR; i++)
		if (memcmp(&a->b[i], &b->b[i], sizeof(a->b[i])) != 0 ||
		    strcmp(a->name[i], b->name[i]) != 0)
			return (0);
	return (1);
}

static int
is_prior(void)
{
	int i;

	for (i = 0; i < nprior; i++)
		if (same(&got, &prior[i]))
			return (1);
	return (0);
}

static void
add_prior(const struct world *w)
{
	if (nprior == NPRIOR)
		errx(1, "too many");
	memcpy(&prior[nprior++], w, sizeof(*w));
}

static void
new_picture(void)
{
	int a;

	bf_begin(&mem.s);
	for (a = 0; a < NADDR; a++)
		if (mem.b[a].ver != 0 || mem.b[a].avoid != 0)
			bf_lease(1000 + a, &mem.b[a], mem.name[a]);
}

/* Until the file is good again. */
static void
repair(void)
{
	int r, i;

	for (i = 0; bf_failed(); i++) {
		if (files[0].bad || files[1].bad) {
			/* there is no other way */
			nstuck++;
			kill_it();
		}
		if (i > 1000)
			fail("the file is not good again");
		if ((r = bf_retry()) == -1) {
			new_picture();
			(void)bf_commit(&mem.s);
		}
	}
}

/* What an older version has written. */
static size_t
old_file(char *buf, size_t size)
{
	size_t len = 0;
	int n = rnd(5) ? 1 + rnd(30) : 1 + rnd(3);

	while (n-- > 0 && len + 200 < size)
		len += snprintf(buf + len, size - len, "lease 10.0.0.%d {\n"
		    "\tstarts 3 2026/12/%02d 10:00:00 UTC;\n"
		    "\tends 3 2026/12/%02d 22:00:00 UTC;\n"
		    "\thardware ethernet 02:00:00:00:00:%02x;\n%s}\n",
		    (int)rnd(20), (int)rnd(20) + 1, (int)rnd(20) + 1,
		    (int)rnd(256), rnd(3) ? "" : "\tabandoned;\n");
	return (len);
}

/*
 * The first start with such a file, or an empty one.  It is as it was, or the
 * new picture counts, whatever has been on the disk before.
 */
static void
first_start(void)
{
	static char old[8192], junk[8192], before[8192];
	static size_t len, size;
	struct file *f = &files[0];
	size_t n, k;
	int i, r;

	for (i = 0; i < NADDR; i++)
		if (rnd(3))
			some_lease(i);
	len = rnd(4) ? old_file(old, sizeof(old)) : 0;
	memcpy(f->mem, old, len);
	memcpy(f->disk, old, len);
	f->memsize = f->disksize = len;
	for (i = 0; i < 20; i++) {
		memset(junk, 0, sizeof(junk));
		n = old_file(junk, sizeof(junk));
		for (k = rnd(2) ? 0 : rnd(SECT); k < n; k += SECT)
			memcpy(freed[nfreed++ % NFREED], junk + k,
			    MINIMUM(SECT, sizeof(junk) - k));
	}

	for (;;) {
		(void)setjmp(power);
		trouble = gave = 0;
		crash_in = error_in = 0;
		nfirst++;
		r = load();
		if (r == BF_GOOD) {
			if (!same(&got, &mem))
				fail("the first picture is not right");
			if (bf_retry() == 1)
				return;
			repair();
			return;
		}
		n = f->memsize;
		while (n > len && strchr(" \t\n", ((char *)f->mem)[n - 1]))
			n--;		/* this includes zeroes */
		if (n != len && !(len == 0 && n == 1))
			fail("there is something behind the old file");
		if (memcmp(f->mem, old, len) != 0)
			fail("the old file has been changed");
		if (r != (len == 0 ? BF_NEW : BF_OLD))
			fail("the old file is lost");
		if (rnd(8))
			crash_in = 1 + rnd(40);
		if (rnd(3) == 0)
			error_in = 1 + rnd(20);
		new_picture();
		size = f->memsize;
		memcpy(before, f->mem, size);
		if (bf_commit(&mem.s)) {
			crash_in = error_in = 0;
			return;
		}
		if (step == BF_BROKEN) {
			nuntouched++;
			if (f->memsize != (off_t)size ||
			    memcmp(f->mem, before, size) != 0)
				fail("the old file is not as it was");
		}
	}
}

static void
run(void)
{
	static volatile int inside, repairing;
	int a, i, k, n, r;

	memset(files, 0, sizeof(files));
	nfreed = 0;
	memset(&mem, 0, sizeof(mem));
	fd = 0;
	copyfd = 1;
	step = BF_IDLE;
	textlen = 0;
	picture = 0;
	items = newitems = 0;
	broken = 0;
	gen = 0;
	crash_in = error_in = 0;
	inside = nprior = killed = 0;
	trouble = gave = 0;
	forgets = rnd(2);

	if (load() != BF_NEW)
		fail("not new");
	mem.s.id = 1 + rnd(1ULL << 62);
	mem.s.serial = 1;
	some_state();
	memcpy(&was, &mem, sizeof(was));
	if (rnd(2))
		first_start();
	else {
		new_picture();
		if (!bf_commit(&mem.s))
			fail("first commit");
	}
	memcpy(&was, &mem, sizeof(was));

	for (i = 0; i < 60; i++) {
		if (setjmp(power)) {
			/* Now there is all of it, or all but the last. */
			crash_in = rnd(4) ? 0 : 1 + rnd(8);
			error_in = rnd(3) ? 0 : 1 + rnd(8);
			step = BF_IDLE;
			textlen = 0;
			picture = 0;
			trouble = gave = 0;
			r = load();
			if (r != BF_GOOD && r != BF_EDITED)
				fail("the file is lost");
			if (same(&got, &mem))
				nnew++;
			else if (inside && same(&got, &was))
				nold++;
			else if (repairing && same(&got, &tried))
				ntried++;
			else if (!is_prior()) {
				differ(&got, &was);
				printf("inside %d repairing %d serial %lld, "
				    "was %lld, last %lld\n", inside, repairing,
				    (long long)got.s.serial,
				    (long long)was.s.serial,
				    (long long)mem.s.serial);
				fail("the file is not what was written");
			}
			if (killed) {
				add_prior(&mem);
				if (inside)
					add_prior(&was);
				if (repairing)
					add_prior(&tried);
			} else
				nprior = 0;
			memcpy(&mem, &got, sizeof(mem));
			memcpy(&was, &mem, sizeof(was));
			inside = repairing = 0;
			if (bf_retry() == 0)
				nunfinished++;
			if (rnd(2))
				crash_in = 1 + rnd(40);
			if (rnd(8) == 0) {
				/* what is there can not be written, and then */
				error_in = 1;
				crash_in = 2 + rnd(8);
			}
			/* as at every start */
			new_picture();
			if (!bf_commit(&mem.s))
				repair();
			nprior = 0;
			crash_in = error_in = 0;
			continue;
		}
		if (rnd(6) == 0)
			crash_in = 1 + rnd(30);
		if (rnd(6) == 0)
			error_in = 1 + rnd(30);
		if (rnd(8) == 0) {
			/* an error, and then the power fails soon */
			error_in = 1 + rnd(5);
			crash_in = error_in + 1 + rnd(25);
		}
		if (rnd(8) == 0) {
			/* a new picture of the same */
			new_picture();
			if (!bf_commit(&mem.s) && bf_failed()) {
				n = rnd(3);
				while (n-- > 0)
					(void)bf_retry();
				repair();
			}
		} else if (rnd(8) == 0) {
			/*
			 * The clock is set, or so: everything changes, and
			 * that may happen before the last picture is finished.
			 */
			memcpy(&was, &mem, sizeof(was));
			if (rnd(2) == 0) {
				error_in = 1 + rnd(30);
				new_picture();
				if (!bf_commit(&mem.s) && bf_failed())
					nstep++;
			}
			inside = 1;
			some_state();
			mem.s.serial++;
			for (a = 0; a < NADDR; a++)
				some_lease(a);
			bf_break();
			new_picture();
			if (!bf_commit(&mem.s))
				repair();
			inside = 0;
		} else {
			memcpy(&was, &mem, sizeof(was));
			inside = 1;
			some_state();
			mem.s.serial++;
			n = rnd(4);
			for (k = 0; k < n; k++) {
				a = rnd(NADDR);
				some_lease(a);
				bf_lease(1000 + a, &mem.b[a], mem.name[a]);
			}
			if (!bf_commit(&mem.s)) {
				/* nothing of it has happened */
				if (!bf_failed())
					fail("failed, and the file is good?");
				/*
				 * Nobody has been told, so it does not matter
				 * if it is there after all when the power
				 * fails before the file is good again.
				 */
				memcpy(&tried, &mem, sizeof(tried));
				memcpy(&mem, &was, sizeof(mem));
				repairing = 1;
				if (rnd(2) && bf_commit(&mem.s))
					fail("a change of a file that is bad");
				repair();
				repairing = 0;
			}
			inside = 0;
		}
		crash_in = error_in = 0;
		if (rnd(4) == 0) {
			/* the file always has it all */
			k = step;
			r = load();
			if (r != BF_GOOD || !same(&got, &mem)) {
				printf("load %d\n", r);
				differ(&got, &mem);
				fail("the file has something else");
			}
			step = k;
		}
	}

	/* Somebody edits it. */
	r = 1 + rnd(6);
	while (r-- > 0 && files[0].memsize > 0) {
		char *p = (char *)files[0].mem, *q;
		off_t size = files[0].memsize;

		n = rnd(size);
		switch (rnd(5)) {
		case 0:		/* a byte */
			p[n] = rnd(256);
			break;
		case 1:		/* a line */
			q = memchr(p + n, '\n', size - n);
			if (q != NULL) {
				memmove(p + n, q, size - (q - p));
				files[0].memsize -= q - (p + n);
			}
			break;
		case 2:		/* the end */
			files[0].memsize = n;
			break;
		case 3:		/* a lease */
			q = memmem(p + n, size - n, "lease ", 6);
			if (q != NULL && (p = memmem(q, size -
			    (q - (char *)files[0].mem), "\n}\n", 3)) != NULL) {
				p += 3;
				memmove(q, p, size -
				    (p - (char *)files[0].mem));
				files[0].memsize -= p - q;
			}
			break;
		case 4:		/* a sector */
			memset(files[0].mem[n / SECT], rnd(256), SECT);
			break;
		}
	}
	r = load();
	if (r == BF_EDITED || r == BF_GOOD)
		nedit++;
	else
		nbad++;
}

int
main(int argc, char *argv[])
{
	u_int64_t runs = 0, r;
	time_t limit = 0, t0 = time(NULL);
	int ch, i;

	seed = 1;
	while ((ch = getopt(argc, argv, "r:s:t:")) != -1)
		switch (ch) {
		case 'r':
			runs = strtoull(optarg, NULL, 10);
			break;
		case 's':
			seed = strtoull(optarg, NULL, 10);
			break;
		case 't':
			limit = strtoull(optarg, NULL, 10);
			break;
		default:
			errx(2, "usage: bftest [-r runs] [-s seed] "
			    "[-t seconds]");
		}
	if (runs == 0 && limit == 0)
		runs = 200;
	for (r = 0; (runs == 0 || r < runs) &&
	    (limit == 0 || time(NULL) - t0 < limit); r++) {
		rnd_state = seed * 0x9e3779b97f4a7c15ULL + 1;
		for (i = 0; i < 10; i++)
			rnd(2);
		run();
		seed++;
	}
	printf("OK %llu runs: crashes %llu (all there %llu, all but the last "
	    "%llu, one more %llu) errors %llu loads %llu clock-steps %llu "
	    "edited-usable %llu edited-bad %llu unfinished-at-start %llu "
	    "first-starts %llu old-file-restored %llu killed %llu "
	    "stuck %llu\n",
	    (unsigned long long)r,
	    (unsigned long long)ncrash, (unsigned long long)nnew,
	    (unsigned long long)nold, (unsigned long long)ntried,
	    (unsigned long long)nerror, (unsigned long long)nload,
	    (unsigned long long)nstep, (unsigned long long)nedit,
	    (unsigned long long)nbad, (unsigned long long)nunfinished,
	    (unsigned long long)nfirst, (unsigned long long)nuntouched,
	    (unsigned long long)nkill, (unsigned long long)nstuck);
	return (0);
}

/* What bindfile.c needs from the rest of dhcpd. */
char *hardware_types[256];

char *
print_hw_addr(int htype, int hlen, unsigned char *data)
{
	static char buf[64];
	int i;

	for (i = 0; i < hlen; i++)
		snprintf(buf + 3 * i, sizeof(buf) - 3 * i, "%02x:", data[i]);
	buf[3 * hlen - 1] = '\0';
	return (buf);
}

void
fatal(const char *fmt, ...)
{
	if (loading)
		kill_it();
	fail(fmt);
	exit(1);
}

void
fatalx(const char *fmt, ...)
{
	fail(fmt);
	exit(1);
}

void
log_warn(const char *fmt, ...)
{
}
