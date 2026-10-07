/*
 * Exercise transmit reply ownership with bounded in-memory queues.  The
 * reply builder and I/O stubs account for each allocation, transfer and
 * release without starting device threads or opening a tap device.
 *
 * A malformed descriptor chain at the head of the queue must reset the
 * queue before anything is forwarded, answered or marked used, and before
 * any of its descriptors is followed into guest memory.
 */

#include <sys/types.h>

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>

#include "vionet.c"

#define NPACKETS	3
#define QSIZE		4
#define REPLYLEN	64
#define TAPFD	100
#define INJECTFD	101

static struct {
	struct virtio_net_hdr hdr;
	uint8_t data[ETHER_HDR_LEN];
} packets[NPACKETS];

static struct {
	void *buf;
	unsigned int sent;
	unsigned int freed;
} replies[NPACKETS];

static unsigned int nreplies, injections, forwarded, translations;
static int injection_error, short_write;

void __real_free(void *);

void *
hvaddr_mem(paddr_t addr, size_t len)
{
	uintptr_t start = (uintptr_t)packets;

	translations++;
	if (addr < start || addr - start > sizeof(packets) ||
	    len > sizeof(packets) - (addr - start))
		return (NULL);
	return ((void *)(uintptr_t)addr);
}

ssize_t
dhcp_request(struct virtio_dev *dev, char *buf, size_t len, char **reply)
{
	assert(dev->vionet.local);
	assert(len == ETHER_HDR_LEN);
	if (buf[0] == 0)
		return (-1);

	assert(*reply == NULL);
	assert(nreplies < nitems(replies));
	*reply = malloc(REPLYLEN);
	assert(*reply != NULL);
	replies[nreplies++].buf = *reply;
	return (REPLYLEN);
}

ssize_t
__wrap_write(int fd, const void *buf, size_t len)
{
	const struct packet *pkt = buf;
	unsigned int i;

	assert(fd == INJECTFD);
	assert(len == sizeof(*pkt));
	assert(pkt->len == REPLYLEN);
	for (i = 0; i < nreplies; i++)
		if (pkt->buf == replies[i].buf)
			break;
	assert(i < nreplies);
	assert(replies[i].sent == 0 && replies[i].freed == 0);
	injections++;
	if (injection_error) {
		errno = injection_error;
		return (-1);
	}
	if (short_write)
		return (sizeof(*pkt) - 1);
	replies[i].sent++;
	return (sizeof(*pkt));
}

ssize_t
__wrap_writev(int fd, const struct iovec *iov, int count)
{
	assert(fd == TAPFD);
	assert(count == 2);
	assert(iov[0].iov_len == sizeof(struct tun_hdr));
	assert(iov[1].iov_len == ETHER_HDR_LEN);
	assert(*(uint8_t *)iov[1].iov_base == 0);
	forwarded++;
	return (iov[0].iov_len + iov[1].iov_len);
}

void
__wrap_free(void *buf)
{
	unsigned int i;

	for (i = 0; i < nreplies; i++) {
		if (buf != replies[i].buf)
			continue;
		assert(replies[i].sent == 0 && replies[i].freed == 0);
		replies[i].freed++;
		/* Keep addresses distinct until the final ownership check. */
		return;
	}
	__real_free(buf);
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

int
main(int argc, char **argv)
{
	struct virtio_dev dev;
	struct vring_desc desc[2 * QSIZE];
	struct vring_avail *avail;
	struct vring_used *used;
	unsigned int i, expected_replies = 2, expected_used = NPACKETS;
	unsigned int expected_forwarded = 0;
	int expected_ret = 1, malformed = 0;

	assert(argc == 2);
	memset(&dev, 0, sizeof(dev));
	memset(desc, 0, sizeof(desc));
	avail = calloc(1, sizeof(*avail) + QSIZE * sizeof(avail->ring[0]));
	used = calloc(1, sizeof(*used) + QSIZE * sizeof(used->ring[0]));
	assert(avail != NULL && used != NULL);
	dev.status = VIRTIO_CONFIG_DEVICE_STATUS_DRIVER_OK;
	dev.vionet.local = 1;
	dev.vionet.data_fd = TAPFD;
	dev.vq[TXQ].vq_enabled = 1;
	dev.vq[TXQ].mask = QSIZE - 1;
	dev.vq[TXQ].qs = QSIZE;
	dev.vq[TXQ].q_hva = desc;
	dev.vq[TXQ].q_avail_hva = avail;
	dev.vq[TXQ].q_used_hva = used;
	pipe_inject[WRITE] = INJECTFD;
	for (i = 0; i < NPACKETS; i++) {
		desc[i].addr = (uintptr_t)&packets[i];
		desc[i].len = sizeof(packets[i].hdr) + ETHER_HDR_LEN;
		avail->ring[i] = i;
	}
	avail->idx = NPACKETS;
	/*
	 * The table is larger than the queue.  What lies behind the queue
	 * looks like a packet, so a walk that strays there is noticed.
	 */
	for (i = QSIZE; i < nitems(desc); i++)
		desc[i] = desc[0];
	packets[0].data[0] = packets[1].data[0] = 1;
	/* The final packet takes the ordinary short-packet drop path. */
	desc[2].len--;

	if (strcmp(argv[1], "consecutive") == 0) {
		desc[2].len++;
		expected_forwarded = 1;
	} else if (strcmp(argv[1], "small") == 0) {
		desc[1].len--;
		expected_replies = 1;
	} else if (strcmp(argv[1], "lockedmac") == 0) {
		dev.vionet.lockedmac = 1;
		packets[1].data[ETHER_ADDR_LEN] = 1;
		expected_replies = 1;
	} else if (strcmp(argv[1], "eagain") == 0) {
		injection_error = EAGAIN;
	} else if (strcmp(argv[1], "error") == 0) {
		injection_error = EIO;
	} else if (strcmp(argv[1], "short") == 0) {
		short_write = 1;
	} else if (strcmp(argv[1], "reset") == 0) {
		desc[1].flags = VRING_DESC_F_WRITE;
		expected_replies = expected_used = 1;
		expected_ret = -1;
	} else if (strcmp(argv[1], "badhead") == 0) {
		/* The head index is not below the queue size. */
		avail->ring[0] = dev.vq[TXQ].qs;
		malformed = 1;
	} else if (strcmp(argv[1], "badnext") == 0) {
		/* A next index is not below the queue size. */
		avail->ring[0] = 1;
		desc[1].flags = VRING_DESC_F_NEXT;
		desc[1].next = dev.vq[TXQ].qs;
		malformed = 1;
	} else if (strcmp(argv[1], "loop") == 0) {
		/* The chain never ends. */
		desc[0].flags = desc[1].flags = VRING_DESC_F_NEXT;
		desc[0].next = 1;
		desc[1].next = 0;
		malformed = 1;
	} else if (strcmp(argv[1], "indirect") == 0) {
		/* Indirect descriptors are not offered by the device. */
		desc[0].flags = VRING_DESC_F_INDIRECT;
		malformed = 1;
	} else
		abort();
	if (malformed) {
		expected_replies = expected_used = 0;
		expected_ret = -1;
	}

	assert(vionet_tx(&dev) == expected_ret);
	if (malformed)
		assert(translations == 0);
	assert(nreplies == expected_replies);
	assert(injections == expected_replies);
	assert(forwarded == expected_forwarded);
	assert(used->idx == expected_used);
	assert(dev.vq[TXQ].last_avail == expected_used);
	for (i = 0; i < expected_used; i++)
		assert(used->ring[i].id == i);
	for (i = 0; i < nreplies; i++) {
		assert(replies[i].sent == !(injection_error || short_write));
		assert(replies[i].freed == !!(injection_error || short_write));
		__real_free(replies[i].buf);
	}
	__real_free(avail);
	__real_free(used);
	return (0);
}
