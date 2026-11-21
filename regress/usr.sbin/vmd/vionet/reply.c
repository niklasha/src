/*
 * Exercise transmit reply ownership with bounded in-memory queues.  The
 * reply builder and I/O stubs account for each allocation, transfer and
 * release without starting device threads or opening a tap device.
 *
 * A malformed descriptor chain at the head of the queue must reset the
 * queue before anything is forwarded, answered or marked used, and before
 * any of its descriptors is followed into guest memory.
 *
 * The writev(2) stub gathers what the device hands to the tap the way the
 * kernel copies it in: the tun header, then the frame.  In the rewrite
 * cases the source address in the guest's buffer is overwritten twice, as
 * a guest can do at any time after the device's locked-address check: by
 * the DHCP stub, which the device calls between its check and building
 * what it sends, and by the writev stub before it gathers the bytes.  The
 * frame must still carry the locked address and the guest's other bytes in
 * order.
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
#define PAYLOADLEN	32
#define SPLIT		10	/* payload bytes in the first descriptor */

static struct {
	struct virtio_net_hdr hdr;
	uint8_t data[ETHER_HDR_LEN + PAYLOADLEN];
} packets[NPACKETS];
static struct vring_desc desc[2 * QSIZE];

static struct {
	void *buf;
	unsigned int sent;
	unsigned int freed;
} replies[NPACKETS];

static unsigned int nreplies, injections, forwarded, translations;
static int injection_error, short_write;

static const uint8_t dst_mac[ETHER_ADDR_LEN] = {
	0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 };
static const uint8_t locked_mac[ETHER_ADDR_LEN] = {
	0xfe, 0xe1, 0xba, 0xd0, 0x00, 0x01 };
static const uint8_t forged_mac[ETHER_ADDR_LEN] = {
	0xfe, 0xe1, 0xba, 0xd0, 0x00, 0x02 };

static uint8_t *rewrite;	/* source address in the guest's buffer */
static uint8_t sent[sizeof(struct tun_hdr) + sizeof(packets)];
static size_t sentlen;
static struct tun_hdr expect_th;
static uint8_t expect[sizeof(packets)];
static size_t expectlen;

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
	unsigned int i;

	assert(dev->vionet.local);
	/*
	 * The first buffer of the chain that holds data, in guest memory
	 * and in full: what follows the virtio header in a head descriptor,
	 * or all of a later descriptor.
	 */
	for (i = 0; i < NPACKETS; i++)
		if (buf == (char *)packets[i].data)
			break;
	assert(i < NPACKETS);
	if (desc[i].addr == (uintptr_t)&packets[i])
		assert(len == desc[i].len - sizeof(packets[i].hdr));
	else
		assert(len == desc[i].len);
	/* The guest changes its buffer after the check. */
	if (rewrite != NULL)
		memcpy(rewrite, forged_mac, ETHER_ADDR_LEN);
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
	int i;

	assert(fd == TAPFD);
	assert(count > 0);
	/* The guest changes its buffer again before the kernel copies it. */
	if (rewrite != NULL)
		memcpy(rewrite, forged_mac, ETHER_ADDR_LEN);
	/* Copy in the tun header and the frame behind it, in order. */
	sentlen = 0;
	for (i = 0; i < count; i++) {
		assert(iov[i].iov_len <= sizeof(sent) - sentlen);
		memcpy(sent + sentlen, iov[i].iov_base, iov[i].iov_len);
		sentlen += iov[i].iov_len;
	}
	assert(sentlen >= sizeof(struct tun_hdr));
	forwarded++;
	return (sentlen);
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

static void
expect_bytes(const uint8_t *buf, size_t len)
{
	assert(len <= sizeof(expect) - expectlen);
	memcpy(expect + expectlen, buf, len);
	expectlen += len;
}

/*
 * One chain with a frame from the locked address: the header and first
 * payload bytes in the head descriptor, the rest of the payload, if any,
 * in a second one.  The writev stub rewrites the source address.
 */
static void
locked_frame(struct virtio_dev *dev, struct vring_avail *avail, size_t first,
    size_t second)
{
	unsigned int i;

	assert(first + second == PAYLOADLEN);
	dev->vionet.lockedmac = 1;
	memcpy(dev->vionet.mac, locked_mac, sizeof(dev->vionet.mac));
	for (i = 0; i < sizeof(packets[0].data); i++) {
		packets[0].data[i] = 0x80 + i;
		packets[1].data[i] = 0xc0 + i;
	}
	/* Not a DHCP request: the first byte is zero. */
	memcpy(packets[0].data, dst_mac, ETHER_ADDR_LEN);
	memcpy(packets[0].data + ETHER_ADDR_LEN, locked_mac, ETHER_ADDR_LEN);
	packets[0].hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
	packets[0].hdr.csum_offset = offsetof(struct tcphdr, th_sum);
	expect_th.th_flags = TUN_H_TCP_CSUM;

	desc[0].len = sizeof(packets[0].hdr) + ETHER_HDR_LEN + first;
	expect_bytes(packets[0].data, ETHER_HDR_LEN + first);
	if (second > 0) {
		desc[0].flags = VRING_DESC_F_NEXT;
		desc[0].next = 1;
		desc[1].addr = (uintptr_t)packets[1].data;
		desc[1].len = second;
		expect_bytes(packets[1].data, second);
	}
	avail->idx = 1;
	rewrite = packets[0].data + ETHER_ADDR_LEN;
}

/*
 * The same frame, all of it in a second descriptor: the head descriptor
 * holds the virtio header and nothing else.
 */
static void
locked_frame_behind(struct virtio_dev *dev, struct vring_avail *avail)
{
	unsigned int i;

	dev->vionet.lockedmac = 1;
	memcpy(dev->vionet.mac, locked_mac, sizeof(dev->vionet.mac));
	for (i = 0; i < sizeof(packets[1].data); i++)
		packets[1].data[i] = 0xc0 + i;
	memcpy(packets[1].data, dst_mac, ETHER_ADDR_LEN);
	memcpy(packets[1].data + ETHER_ADDR_LEN, locked_mac, ETHER_ADDR_LEN);
	packets[0].hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
	packets[0].hdr.csum_offset = offsetof(struct tcphdr, th_sum);
	expect_th.th_flags = TUN_H_TCP_CSUM;

	desc[0].len = sizeof(packets[0].hdr);
	desc[0].flags = VRING_DESC_F_NEXT;
	desc[0].next = 1;
	desc[1].addr = (uintptr_t)packets[1].data;
	desc[1].len = ETHER_HDR_LEN + PAYLOADLEN;
	expect_bytes(packets[1].data, ETHER_HDR_LEN + PAYLOADLEN);
	avail->idx = 1;
	rewrite = packets[1].data + ETHER_ADDR_LEN;
}

int
main(int argc, char **argv)
{
	struct virtio_dev dev;
	struct vring_avail *avail;
	struct vring_used *used;
	uint8_t *frame;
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
		expect_bytes(packets[2].data, ETHER_HDR_LEN);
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
	} else if (strcmp(argv[1], "rewrite") == 0) {
		/* Header and payload in one descriptor. */
		locked_frame(&dev, avail, PAYLOADLEN, 0);
	} else if (strcmp(argv[1], "rewrite-split") == 0) {
		/* The payload is split over two descriptors. */
		locked_frame(&dev, avail, SPLIT, PAYLOADLEN - SPLIT);
	} else if (strcmp(argv[1], "rewrite-exact") == 0) {
		/* The head descriptor holds exactly the Ethernet header. */
		locked_frame(&dev, avail, 0, PAYLOADLEN);
	} else if (strcmp(argv[1], "rewrite-behind") == 0) {
		/* The head descriptor holds the virtio header only. */
		locked_frame_behind(&dev, avail);
	} else if (strcmp(argv[1], "lockedmac-short") == 0) {
		/*
		 * With a locked address, a first buffer shorter than an
		 * Ethernet header is dropped although the chain is long
		 * enough for a frame.
		 */
		dev.vionet.lockedmac = 1;
		desc[0].len = sizeof(packets[0].hdr) + ETHER_HDR_LEN - 4;
		desc[0].flags = VRING_DESC_F_NEXT;
		desc[0].next = 1;
		desc[1].addr = (uintptr_t)packets[1].data;
		desc[1].len = PAYLOADLEN;
		avail->idx = 1;
		expected_replies = 0;
		expected_used = 1;
	} else
		abort();
	if (malformed) {
		expected_replies = expected_used = 0;
		expected_ret = -1;
	}
	if (rewrite != NULL) {
		expected_replies = 0;
		expected_used = expected_forwarded = 1;
	}

	assert(vionet_tx(&dev) == expected_ret);
	if (malformed)
		assert(translations == 0);
	assert(nreplies == expected_replies);
	assert(injections == expected_replies);
	assert(forwarded == expected_forwarded);
	if (forwarded) {
		frame = sent + sizeof(expect_th);
		assert(sentlen == sizeof(expect_th) + expectlen);
		assert(memcmp(sent, &expect_th, sizeof(expect_th)) == 0);
		if (rewrite != NULL)
			assert(memcmp(frame + ETHER_ADDR_LEN, locked_mac,
			    ETHER_ADDR_LEN) == 0);
		assert(memcmp(frame, expect, expectlen) == 0);
	}
	assert(used->idx == expected_used);
	assert(dev.vq[TXQ].last_avail == expected_used);
	for (i = 0; i < expected_used; i++)
		assert(used->ring[i].id == i);
	/* A frame sent is reported used with its whole chain length. */
	if (rewrite != NULL)
		assert(used->ring[0].len == sizeof(packets[0].hdr) +
		    ETHER_HDR_LEN + PAYLOADLEN);
	for (i = 0; i < nreplies; i++) {
		assert(replies[i].sent == !(injection_error || short_write));
		assert(replies[i].freed == !!(injection_error || short_write));
		__real_free(replies[i].buf);
	}
	__real_free(avail);
	__real_free(used);
	return (0);
}
