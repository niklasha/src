/*
 * Exercise the entropy device with a descriptor chain that changes after
 * it has been validated.  The guest memory writer stands in for a guest
 * vCPU on another CPU: once the first buffer of a chain has been filled,
 * it rewrites the descriptor table.  The device must then stay inside the
 * queue's table and inside its own random data, and must stop walking.
 * It must also return when the guest keeps announcing buffers while it
 * works.  Nothing depends on thread scheduling.
 */

#include <sys/types.h>

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "virtio.c"

#define QSIZE	4
#define BUFLEN	8
#define FILL	0xa5
#define GPA(i)	(0x1000ULL * ((i) + 1))
#define OUTSIDE	0xdead0000ULL

/* The queue owns the first half; the device must never look at the rest. */
static struct vring_desc table[2 * QSIZE];
static struct vring_avail *avail;
static uint8_t guest[QSIZE][2 * BUFLEN];
static void (*rewrite)(void);
static const uint8_t *rnd;
static size_t rndlen;
static unsigned int nchains, nfrees, nwrites;

void __real_free(void *);

/* The first descriptor now points outside the queue. */
static void
rewrite_next(void)
{
	table[0].next = QSIZE;
}

/* The chain now loops, with empty buffers so that no length ends it. */
static void
rewrite_loop(void)
{
	table[0].len = table[1].len = 0;
	table[1].flags |= VRING_DESC_F_NEXT;
	table[1].next = 0;
}

/* The second buffer is now larger than what was counted for the chain. */
static void
rewrite_len(void)
{
	table[1].len = 2 * BUFLEN;
}

/* One more buffer is announced; the ring names the same chain each time. */
static void
announce_more(void)
{
	avail->idx++;
}

/* The device fills one buffer per chain before it writes to the guest. */
void
__wrap_arc4random_buf(void *buf, size_t len)
{
	/* A notification is handled in a bounded number of chains. */
	assert(nchains < 2 * QSIZE);
	memset(buf, FILL, len);
	rnd = buf;
	rndlen = len;
	nchains++;
	nwrites = 0;
}

void
__wrap_free(void *buf)
{
	if (buf != NULL && buf == rnd) {
		rnd = NULL;
		nfrees++;
	}
	__real_free(buf);
}

int
write_mem(paddr_t dst, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	unsigned int i;

	/* Only descriptors inside the queue lead to guest buffers. */
	for (i = 0; i < QSIZE; i++)
		if (dst == GPA(i))
			break;
	assert(i < QSIZE);

	/* A walk visits no more descriptors than the queue has. */
	assert(++nwrites <= QSIZE);

	/* The data comes from the buffer filled for this chain. */
	assert(rnd != NULL && p >= rnd && (size_t)(p - rnd) <= rndlen);
	assert(len <= rndlen - (size_t)(p - rnd));

	assert(len <= sizeof(guest[i]));
	memcpy(guest[i], p, len);

	if (nwrites == 1 && rewrite != NULL)
		rewrite();
	return (0);
}

void
log_warnx(const char *fmt, ...)
{
}

void
fatal(const char *fmt, ...)
{
	abort();
}

void
fatalx(const char *fmt, ...)
{
	abort();
}

int
main(int argc, char **argv)
{
	struct virtio_vq_info *vq_info = &viornd.vq[0];
	struct vring_used *used;
	unsigned int i, j;
	int busy = 0;

	assert(argc == 2);
	avail = calloc(1, sizeof(*avail) + QSIZE * sizeof(avail->ring[0]));
	used = calloc(1, sizeof(*used) + QSIZE * sizeof(used->ring[0]));
	assert(avail != NULL && used != NULL);
	viornd.device_id = PCI_PRODUCT_VIRTIO_ENTROPY;
	viornd.num_queues = 1;
	vq_info->vq_enabled = 1;
	vq_info->qs = QSIZE;
	vq_info->mask = QSIZE - 1;
	vq_info->q_hva = table;
	vq_info->q_avail_hva = avail;
	vq_info->q_used_hva = used;
	for (i = 0; i < nitems(table); i++) {
		table[i].addr = i < QSIZE ? GPA(i) : OUTSIDE;
		table[i].len = BUFLEN;
		table[i].flags = VRING_DESC_F_WRITE;
	}

	/* The first chain has two buffers. */
	table[0].flags |= VRING_DESC_F_NEXT;
	table[0].next = 1;
	avail->ring[0] = 0;
	avail->idx = 1;

	if (strcmp(argv[1], "ok") == 0) {
		/* A second chain, of one buffer, is pending as well. */
		avail->ring[1] = 2;
		avail->idx = 2;
	} else if (strcmp(argv[1], "next") == 0)
		rewrite = rewrite_next;
	else if (strcmp(argv[1], "loop") == 0)
		rewrite = rewrite_loop;
	else if (strcmp(argv[1], "len") == 0)
		rewrite = rewrite_len;
	else if (strcmp(argv[1], "busy") == 0) {
		/* One chain of one buffer, announced again and again. */
		for (i = 0; i < QSIZE; i++)
			avail->ring[i] = 2;
		rewrite = announce_more;
		busy = 1;
	} else
		abort();

	assert(viornd_notifyq(&viornd, 0) == 1);
	assert(nfrees == nchains);
	if (busy) {
		/* What was pending at the notification, and no more. */
		assert(nchains == 1);
		assert((viornd.status & DEVICE_NEEDS_RESET) == 0);
		assert(used->idx == 1 && vq_info->last_avail == 1);
		assert(avail->idx == 2);
	} else if (rewrite == NULL) {
		assert(nchains == 2);
		assert(viornd.isr == 1);
		assert((viornd.status & DEVICE_NEEDS_RESET) == 0);
		assert(used->idx == 2 && vq_info->last_avail == 2);
		assert(used->ring[0].id == 0);
		assert(used->ring[0].len == 2 * BUFLEN);
		assert(used->ring[1].id == 2);
		assert(used->ring[1].len == BUFLEN);
		for (i = 0; i < QSIZE; i++)
			for (j = 0; j < sizeof(guest[i]); j++)
				assert(guest[i][j] ==
				    (i < 3 && j < BUFLEN ? FILL : 0));
	} else {
		/* A chain that changed is not completed; the queue resets. */
		assert(nchains == 1);
		assert(viornd.status & DEVICE_NEEDS_RESET);
		assert(viornd.isr & VIRTIO_CONFIG_ISR_CONFIG_CHANGE);
		assert(used->idx == 0 && vq_info->last_avail == 0);
	}
	__real_free(avail);
	__real_free(used);
	return (0);
}
