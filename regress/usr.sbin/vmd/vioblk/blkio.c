/*	$OpenBSD$	*/

/*
 * Drive the virtio block device of vmd(8) through vioblk_notifyq() with
 * a hand-built virtqueue, backed by the real raw or qcow2 code on a
 * small temporary image.  Each case queues one or two requests, most of
 * them at the end of the disk, and checks the status the guest gets, the
 * used ring, and the size and contents of the image afterwards.
 *
 * Not every case depends on the capacity check in vioblk_io().  The qcow2
 * code refuses a request that ends past the disk by itself, so qcow2 span,
 * beyond, past and readend get their error with or without that check.
 * A raw file has no such limit: a write past its end makes it grow, and a
 * read there comes back short, after the guest has got part of the data.
 */

#include <sys/types.h>
#include <sys/stat.h>

#include <assert.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vioblk.c"

#define SECTOR		VIRTIO_BLK_SECTOR_SIZE
#define NSECTORS	8			/* capacity of the disk */
#define LAST		(NSECTORS - 1)		/* its last sector */
#define DISKSZ		(NSECTORS * SECTOR)
#define QSIZE		8			/* descriptors in the table */
#define CHAINLEN	4			/* header, two data, status */
#define GUESTBASE	0x10000			/* guest-physical address */
#define FILL		0xaa			/* memory nobody wrote to */

/* Guest memory: request headers, status bytes and data buffers. */
static struct {
	struct virtio_blk_req_hdr hdr[2];
	uint8_t		status[2];
	uint8_t		out[2 * SECTOR];	/* to the disk */
	uint8_t		in[2 * SECTOR];		/* from the disk */
} guest;

#define GPA(p)	(GUESTBASE + (paddr_t)((uint8_t *)(p) - (uint8_t *)&guest))

struct request {
	uint32_t	type;
	uint64_t	sector;
	int		ndata;		/* number of data descriptors */
	uint32_t	len[2];		/* and their lengths */
	uint8_t		status;		/* expected status */
};

static const struct test {
	const char	*name;
	int		 nreq;
	struct request	 req[2];
	int		 written;	/* the last sector gets guest.out */
} tests[] = {
	/* Write the last sector, then read it back. */
	{ "lastsector", 2, {
	    { VIRTIO_BLK_T_OUT, LAST, 1, { SECTOR }, VIRTIO_BLK_S_OK },
	    { VIRTIO_BLK_T_IN, LAST, 1, { SECTOR }, VIRTIO_BLK_S_OK } }, 1 },
	/* Write two sectors from the last one, in one descriptor or two. */
	{ "span", 1, {
	    { VIRTIO_BLK_T_OUT, LAST, 1, { 2 * SECTOR },
	    VIRTIO_BLK_S_IOERR } }, 0 },
	{ "span-split", 1, {
	    { VIRTIO_BLK_T_OUT, LAST, 2, { SECTOR, SECTOR },
	    VIRTIO_BLK_S_IOERR } }, 0 },
	/* Write the first sector past the end, or the one after it. */
	{ "beyond", 1, {
	    { VIRTIO_BLK_T_OUT, NSECTORS, 1, { SECTOR },
	    VIRTIO_BLK_S_IOERR } }, 0 },
	{ "past", 1, {
	    { VIRTIO_BLK_T_OUT, NSECTORS + 1, 1, { SECTOR },
	    VIRTIO_BLK_S_IOERR } }, 0 },
	/* Write a sector whose byte offset wraps around to 0. */
	{ "overflow", 1, {
	    { VIRTIO_BLK_T_OUT, 1ULL << 55, 1, { SECTOR },
	    VIRTIO_BLK_S_IOERR } }, 0 },
	/* Read two sectors from the last one. */
	{ "readend", 1, {
	    { VIRTIO_BLK_T_IN, LAST, 1, { 2 * SECTOR },
	    VIRTIO_BLK_S_IOERR } }, 0 },
	/* Write a sector and a bit, well inside the disk. */
	{ "unaligned", 1, {
	    { VIRTIO_BLK_T_OUT, 0, 1, { SECTOR + 100 },
	    VIRTIO_BLK_S_IOERR } }, 0 },
};

static struct {
	int			 fd;
	struct virtio_backing	 file;
	off_t			 size;		/* file size before the case */
	uint8_t			*bytes;		/* and its contents */
} img;

static char	 tmpdir[PATH_MAX], path[PATH_MAX];
static int	 havedir, havefile, failures;
static const char *disk_name, *case_name;

static void	 check(int, const char *, ...)
		    __attribute__((__format__ (printf, 2, 3)));

void *
hvaddr_mem(paddr_t gpa, size_t len)
{
	if (gpa < GUESTBASE || gpa - GUESTBASE > sizeof(guest) ||
	    len > sizeof(guest) - (gpa - GUESTBASE))
		return (NULL);
	return ((uint8_t *)&guest + (gpa - GUESTBASE));
}

int
write_mem(paddr_t gpa, const void *buf, size_t len)
{
	void *p;

	if ((p = hvaddr_mem(gpa, len)) == NULL)
		return (EFAULT);
	memcpy(p, buf, len);
	return (0);
}

void
log_warn(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vwarn(fmt, ap);
	va_end(ap);
}

void
log_warnx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vwarnx(fmt, ap);
	va_end(ap);
}

void
log_debug(const char *fmt, ...)
{
}

void
fatal(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	verr(2, fmt, ap);
	va_end(ap);
}

void
fatalx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	verrx(2, fmt, ap);
	va_end(ap);
}

static void
check(int ok, const char *fmt, ...)
{
	va_list ap;

	if (ok)
		return;
	fprintf(stderr, "%s %s: ", disk_name, case_name);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
	failures++;
}

static void
cleanup(void)
{
	if (havefile)
		unlink(path);
	if (havedir)
		rmdir(tmpdir);
}

/* What the disk holds before every case. */
static uint8_t
disk_byte(size_t off)
{
	return ((off * 7 + off / SECTOR + 1) & 0xff);
}

/* What the guest writes. */
static uint8_t
guest_byte(size_t off)
{
	return ((off * 13 + 0x5a) & 0xff);
}

/* Returns the first offset at which a and b differ, or -1. */
static long long
first_diff(const uint8_t *a, const uint8_t *b, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (a[i] != b[i])
			return (i);
	return (-1);
}

/* Reads the whole image file. */
static uint8_t *
slurp(off_t *sizep)
{
	struct stat st;
	uint8_t *buf;

	if (fstat(img.fd, &st) == -1)
		err(1, "fstat");
	if ((buf = malloc(st.st_size + 1)) == NULL)
		err(1, NULL);
	if (pread(img.fd, buf, st.st_size, 0) != st.st_size)
		err(1, "pread");
	*sizep = st.st_size;
	return (buf);
}

/*
 * Creates a private directory, and in it a raw or qcow2 image of
 * NSECTORS sectors that hold disk_byte().
 */
static void
image_open(int qcow2)
{
	uint8_t buf[DISKSZ];
	const char *tmp;
	off_t sz;
	size_t i;
	int ret;

	if ((tmp = getenv("TMPDIR")) == NULL || *tmp == '\0')
		tmp = "/tmp";
	if (snprintf(tmpdir, sizeof(tmpdir), "%s/vioblk.XXXXXXXXXX", tmp) >=
	    (int)sizeof(tmpdir))
		errx(1, "TMPDIR too long");
	if (mkdtemp(tmpdir) == NULL)
		err(1, "mkdtemp");
	havedir = 1;

	for (i = 0; i < sizeof(buf); i++)
		buf[i] = disk_byte(i);

	if (!qcow2) {
		(void)snprintf(path, sizeof(path), "%s/raw.XXXXXXXXXX",
		    tmpdir);
		if ((img.fd = mkstemp(path)) == -1)
			err(1, "mkstemp");
		havefile = 1;
		if (write(img.fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf))
			err(1, "write");
		if (virtio_raw_init(&img.file, &sz, &img.fd, 1) == -1)
			errx(1, "virtio_raw_init");
	} else {
		(void)snprintf(path, sizeof(path), "%s/disk.qcow2", tmpdir);
		if ((ret = virtio_qcow2_create(path, NULL, DISKSZ)) != 0) {
			errno = ret;
			err(1, "virtio_qcow2_create");
		}
		havefile = 1;
		if ((img.fd = open(path, O_RDWR)) == -1)
			err(1, "open");
		if (virtio_qcow2_init(&img.file, &sz, &img.fd, 1) == -1)
			errx(1, "virtio_qcow2_init");
		if (img.file.pwrite(img.file.p, (char *)buf, sizeof(buf), 0) !=
		    (ssize_t)sizeof(buf))
			errx(1, "cannot fill the qcow2 image");
	}
	if (sz != DISKSZ)
		errx(1, "disk size %lld", (long long)sz);
	img.bytes = slurp(&img.size);
}

static void
run(const struct test *t)
{
	struct virtio_dev dev;
	struct virtio_vq_info *vq;
	struct vring_desc desc[QSIZE];
	struct vring_avail *avail;
	struct vring_used *used;
	const struct request *rq;
	uint8_t expect[DISKSZ], now[DISKSZ], *data, *bytes;
	long long diff;
	off_t size;
	size_t i, changed;
	int d, head, r, ret;

	memset(&guest, FILL, sizeof(guest));
	for (i = 0; i < sizeof(guest.out); i++)
		guest.out[i] = guest_byte(i);

	memset(&dev, 0, sizeof(dev));
	dev.num_queues = 1;
	dev.vioblk.file = img.file;
	dev.vioblk.disk_fd[0] = img.fd;
	dev.vioblk.ndisk_fd = 1;
	dev.vioblk.capacity = DISKSZ / SECTOR;

	vq = &dev.vq[0];
	vq->vq_enabled = 1;
	vq->qs = QSIZE;
	vq->mask = QSIZE - 1;
	avail = calloc(1, sizeof(*avail) + QSIZE * sizeof(avail->ring[0]));
	used = calloc(1, sizeof(*used) + QSIZE * sizeof(used->ring[0]));
	assert(avail != NULL && used != NULL);
	vq->q_hva = desc;
	vq->q_avail_hva = avail;
	vq->q_used_hva = used;

	/* Each request is a chain of header, data and status. */
	memset(desc, 0, sizeof(desc));
	for (r = 0; r < t->nreq; r++) {
		rq = &t->req[r];
		head = r * CHAINLEN;
		guest.hdr[r].type = rq->type;
		guest.hdr[r].ioprio = 0;
		guest.hdr[r].sector = rq->sector;
		desc[head].addr = GPA(&guest.hdr[r]);
		desc[head].len = sizeof(guest.hdr[r]);
		desc[head].flags = VRING_DESC_F_NEXT;
		desc[head].next = head + 1;
		data = rq->type == VIRTIO_BLK_T_OUT ? guest.out : guest.in;
		for (d = 1; d <= rq->ndata; d++) {
			desc[head + d].addr = GPA(data);
			desc[head + d].len = rq->len[d - 1];
			desc[head + d].flags = VRING_DESC_F_NEXT;
			if (rq->type == VIRTIO_BLK_T_IN)
				desc[head + d].flags |= VRING_DESC_F_WRITE;
			desc[head + d].next = head + d + 1;
			data += rq->len[d - 1];
		}
		desc[head + d].addr = GPA(&guest.status[r]);
		desc[head + d].len = sizeof(guest.status[r]);
		desc[head + d].flags = VRING_DESC_F_WRITE;
		avail->ring[r] = head;
	}
	avail->idx = t->nreq;

	ret = vioblk_notifyq(&dev, 0);

	/* Every request completes, and the guest gets its status. */
	check(ret == 1, "vioblk_notifyq returned %d, not 1", ret);
	check((dev.status & DEVICE_NEEDS_RESET) == 0, "device needs reset");
	check(dev.isr == 1, "isr is 0x%x, not 1", dev.isr);
	check(vq->last_avail == t->nreq, "last_avail is %d, not %d",
	    vq->last_avail, t->nreq);
	check(used->idx == t->nreq, "used idx is %d, not %d", used->idx,
	    t->nreq);
	for (r = 0; r < t->nreq; r++) {
		rq = &t->req[r];
		check(guest.status[r] == rq->status,
		    "request %d: status is 0x%02x, not 0x%02x", r,
		    guest.status[r], rq->status);
		check(used->ring[r].id == (uint32_t)(r * CHAINLEN),
		    "used ring %d: id is %u, not %d", r, used->ring[r].id,
		    r * CHAINLEN);
		/*
		 * vmd puts the length of the request header here.  That is
		 * what it does today, not what virtio asks for, which is the
		 * number of bytes the device wrote to the guest.
		 */
		check(used->ring[r].len == sizeof(guest.hdr[r]),
		    "used ring %d: len is %u, not %zu", r, used->ring[r].len,
		    sizeof(guest.hdr[r]));
	}

	/* The disk as the guest sees it. */
	for (i = 0; i < sizeof(expect); i++)
		expect[i] = disk_byte(i);
	if (t->written)
		memcpy(expect + LAST * SECTOR, guest.out, SECTOR);
	memset(now, 0, sizeof(now));
	check(img.file.pread(img.file.p, (char *)now, sizeof(now), 0) ==
	    (ssize_t)sizeof(now), "cannot read the disk back");
	diff = first_diff(expect, now, sizeof(now));
	check(diff == -1, "disk contents differ from byte %lld (sector %lld)",
	    diff, diff / SECTOR);

	/* The image file underneath. */
	bytes = slurp(&size);
	check(size == img.size, "image file is %lld bytes, was %lld",
	    (long long)size, (long long)img.size);
	if (!t->written) {
		diff = first_diff(img.bytes, bytes,
		    size < img.size ? size : img.size);
		check(diff == -1, "image file differs from byte %lld", diff);
	}

	/* What reads brought into the guest. */
	for (r = 0; r < t->nreq; r++) {
		rq = &t->req[r];
		if (rq->type != VIRTIO_BLK_T_IN)
			continue;
		if (rq->status == VIRTIO_BLK_S_OK) {
			check(memcmp(guest.in, expect + rq->sector * SECTOR,
			    rq->len[0]) == 0, "request %d: read other data", r);
			continue;
		}
		/* A read that is refused brings nothing into the guest. */
		for (i = changed = 0; i < sizeof(guest.in); i++)
			if (guest.in[i] != FILL)
				changed++;
		check(changed == 0, "request %d: %zu bytes of the read "
		    "buffer changed", r, changed);
	}

	free(bytes);
	free(avail);
	free(used);
}

int
main(int argc, char *argv[])
{
	size_t i;
	int qcow2;

	if (argc != 3)
		errx(1, "usage: blkio raw|qcow2 case");
	if (strcmp(argv[1], "raw") == 0)
		qcow2 = 0;
	else if (strcmp(argv[1], "qcow2") == 0)
		qcow2 = 1;
	else
		errx(1, "unknown disk type %s", argv[1]);
	for (i = 0; i < nitems(tests); i++)
		if (strcmp(argv[2], tests[i].name) == 0)
			break;
	if (i == nitems(tests))
		errx(1, "unknown case %s", argv[2]);
	disk_name = argv[1];
	case_name = argv[2];

	if (atexit(cleanup) == -1)
		err(1, "atexit");
	image_open(qcow2);
	run(&tests[i]);
	img.file.close(img.file.p, 0);
	free(img.bytes);

	return (failures ? 1 : 0);
}
