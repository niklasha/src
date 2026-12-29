/*	$OpenBSD$	*/

/*
 * Drive the READ(10) and READ(6) handlers of vmd's emulated CD-ROM with a
 * small disc held in memory and a hand-built descriptor chain, and check what
 * lands in guest memory, what is left alone, and whether the request
 * completes.
 */

#include <sys/types.h>
#include <sys/resource.h>

#include <assert.h>
#include <err.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "vioscsi.c"

#define NBLOCKS		260		/* blocks on the disc */
#define QSIZE		8		/* descriptors in the table */
#define REQ		5		/* descriptor holding the request */
#define UNUSED		0xa5		/* used ring nobody wrote to */
#define GUESTBASE	0x10000		/* guest-physical address of guest[] */
#define STATUSLEN	256		/* room for the status response */
#define GAP		512		/* between two data descriptors */
#define DATALEN		(258 * VIOSCSI_BLOCK_SIZE_CDROM)
#define DATA		(GUESTBASE + STATUSLEN)
#define FILL		0xaa		/* guest memory nobody wrote to */
#define LBA		1		/* first block read by every case */

#ifndef MINIMUM
#define MINIMUM(a, b)	(((a) < (b)) ? (a) : (b))
#endif

static uint8_t	disc[NBLOCKS * VIOSCSI_BLOCK_SIZE_CDROM];
static uint8_t	guest[STATUSLEN + DATALEN];
static uint8_t	expected[DATALEN];

int
write_mem(paddr_t dst, const void *buf, size_t len)
{
	if (dst < GUESTBASE || dst - GUESTBASE > sizeof(guest) ||
	    len > sizeof(guest) - (dst - GUESTBASE))
		return (EINVAL);
	memcpy(guest + (dst - GUESTBASE), buf, len);
	return (0);
}

static ssize_t
disc_pread(void *p, char *buf, size_t len, off_t off)
{
	if (off < 0 || (size_t)off > sizeof(disc) ||
	    len > sizeof(disc) - (size_t)off)
		return (-1);
	memcpy(buf, disc + off, len);
	return (len);
}

void
log_warn(const char *fmt, ...)
{
}

void
log_warnx(const char *fmt, ...)
{
}

void
log_debug(const char *fmt, ...)
{
}

void
fatalx(const char *fmt, ...)
{
	abort();
}

static const struct test {
	const char	*name;
	uint16_t	 blocks;	/* blocks requested */
	uint32_t	 len[3];	/* data descriptor lengths, in order */
	int		 ndesc;		/* how many of them are chained */
	int		 ret;		/* expected return value */
	size_t		 copied;	/* expected bytes of disc data */
	int		 six;		/* READ(6) instead of READ(10) */
} tests[] = {
	/* One descriptor of exactly the size of the data. */
	{ "single",	2, { 4096 },		1, 1, 4096 },
	/* The data is spread over descriptors of uneven size. */
	{ "chunks",	2, { 1000, 3000, 96 },	3, 1, 4096 },
	/* A descriptor longer than the data gets the data only. */
	{ "long",	1, { 4096 },		1, 1, 2048 },
	/* So does a later one that is longer than what is left. */
	{ "later-long",	1, { 1000, 2048 },	2, 1, 2048 },
	/*
	 * A descriptor without room ends the request.  What is expected
	 * here is what the handler does today, not what it should do: the
	 * status response has already said OK, and the request is dropped
	 * without being handed back to the guest.
	 */
	{ "zero",	1, { 0 },		1, 0, 0 },
	{ "zero-later",	1, { 1000, 0 },		2, 0, 1000 },
	/* So does a chain that ends before the data does. */
	{ "short",	2, { 1000, 2048 },	2, 0, 3048 },

	/* The same for READ(6), where a length of 0 means 256 blocks. */
	{ "six-single",	2, { 4096 },		1, 1, 4096, 1 },
	{ "six-chunks",	2, { 1000, 3000, 96 },	3, 1, 4096, 1 },
	{ "six-later-long", 1, { 1000, 2048 },	2, 1, 2048, 1 },
	{ "six-short",	2, { 1000, 2048 },	2, 0, 3048, 1 },
	{ "six-256",	0, { 4096, 520192 },	2, 1, 524288, 1 },
};

static void
run(const struct test *t)
{
	struct virtio_dev dev;
	struct virtio_vq_info vq;
	struct virtio_vq_acct acct;
	struct virtio_scsi_req_hdr req;
	struct virtio_scsi_res_hdr resp;
	struct vring_desc desc[QSIZE];
	struct vring_avail *avail;
	struct vring_used *used;
	struct scsi_rw_10 *cdb;
	struct scsi_rw *cdb6;
	uint64_t gpa = DATA;
	size_t done, i, n, usedsz;
	int d, ret;

	for (i = 0; i < sizeof(disc); i++)
		disc[i] = (uint8_t)(i * 7 + (i >> 8));
	memset(guest, FILL, sizeof(guest));

	memset(&dev, 0, sizeof(dev));
	dev.device_id = PCI_PRODUCT_VIRTIO_SCSI;
	dev.vioscsi.n_blocks = NBLOCKS;
	dev.vioscsi.file.pread = disc_pread;

	memset(&vq, 0, sizeof(vq));
	vq.qs = QSIZE;
	vq.mask = QSIZE - 1;
	usedsz = sizeof(*used) + QSIZE * sizeof(used->ring[0]);
	avail = calloc(1, sizeof(*avail) + QSIZE * sizeof(avail->ring[0]));
	used = malloc(usedsz);
	assert(avail != NULL && used != NULL);
	memset(used, UNUSED, usedsz);
	used->idx = 0;

	/* REQ: the request, 1: the status response, 2 and up: the data. */
	memset(desc, 0, sizeof(desc));
	desc[REQ].len = sizeof(req);
	desc[REQ].flags = VRING_DESC_F_NEXT;
	desc[REQ].next = 1;
	desc[1].addr = GUESTBASE;
	desc[1].len = sizeof(resp);
	desc[1].flags = VRING_DESC_F_WRITE | VRING_DESC_F_NEXT;
	desc[1].next = 2;
	for (d = 0; d < t->ndesc; d++) {
		desc[2 + d].addr = gpa;
		desc[2 + d].len = t->len[d];
		desc[2 + d].flags = VRING_DESC_F_WRITE;
		if (d + 1 < t->ndesc) {
			desc[2 + d].flags |= VRING_DESC_F_NEXT;
			desc[2 + d].next = 2 + d + 1;
		}
		gpa += t->len[d] + GAP;
	}

	memset(&req, 0, sizeof(req));
	if (t->six) {
		cdb6 = (struct scsi_rw *)req.cdb;
		cdb6->opcode = READ_COMMAND;
		_lto3b(LBA, cdb6->addr);
		cdb6->length = t->blocks;
	} else {
		cdb = (struct scsi_rw_10 *)req.cdb;
		cdb->opcode = READ_10;
		_lto4b(LBA, cdb->addr);
		_lto2b(t->blocks, cdb->length);
	}

	memset(&acct, 0, sizeof(acct));
	acct.desc = desc;
	acct.avail = avail;
	acct.used = used;
	acct.req_idx = REQ;
	acct.req_desc = &desc[REQ];

	if (t->six)
		ret = vioscsi_handle_read_6(&dev, &vq, &req, &acct);
	else
		ret = vioscsi_handle_read_10(&dev, &vq, &req, &acct);
	assert(ret == t->ret);

	/* The data where the descriptors are, and nothing anywhere else. */
	memset(expected, FILL, sizeof(expected));
	for (d = 0, done = 0; d < t->ndesc; d++, done += n) {
		n = MINIMUM(t->len[d], t->copied - done);
		memcpy(expected + (desc[2 + d].addr - DATA),
		    disc + LBA * VIOSCSI_BLOCK_SIZE_CDROM + done, n);
	}
	assert(done == t->copied);
	assert(memcmp(guest + STATUSLEN, expected, sizeof(expected)) == 0);

	/* The status response says the command worked. */
	memcpy(&resp, guest, sizeof(resp));
	assert(resp.response == VIRTIO_SCSI_S_OK);
	assert(resp.status == SCSI_OK);
	for (i = sizeof(resp); i < STATUSLEN; i++)
		assert(guest[i] == FILL);

	/* Only a completed request is handed back to the guest. */
	assert(used->idx == (t->ret ? 1 : 0));
	assert(dev.isr == (t->ret ? 1 : 0));
	if (t->ret) {
		assert(used->ring[0].id == REQ);
		/*
		 * vmd puts the length of the request header here.  That
		 * is what it does today, not what virtio asks for, which
		 * is the number of bytes the device wrote to the guest.
		 */
		assert(used->ring[0].len == sizeof(req));
	} else {
		for (i = 0; i < sizeof(used->ring[0]); i++)
			assert(((uint8_t *)&used->ring[0])[i] == UNUSED);
	}

	free(avail);
	free(used);
}

int
main(int argc, char *argv[])
{
	struct rlimit nocore = { 0, 0 };
	size_t i;

	if (argc != 2)
		errx(1, "usage: read10 case");
	/* A failed assertion leaves no core file. */
	if (setrlimit(RLIMIT_CORE, &nocore) == -1)
		err(1, "setrlimit");
	assert(sizeof(struct virtio_scsi_res_hdr) <= STATUSLEN);
	for (i = 0; i < nitems(tests); i++) {
		if (strcmp(argv[1], tests[i].name) == 0) {
			run(&tests[i]);
			return (0);
		}
	}
	errx(1, "unknown case %s", argv[1]);
}
