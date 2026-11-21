/*
 * Receive a frame while the driver is not ready.  The rx thread runs
 * vionet_rx_event() whenever the tap or the inject pipe is readable.
 * While DRIVER_OK is not set the device takes nothing from either, so it
 * must stop watching both, or it is called again at once and for as long
 * as the frame waits.  It must warn once, not on every call, and deliver
 * the frame, whole, once the driver is ready and has kicked the receive
 * queue.  A driver that sets DRIVER_OK before its first kick must get the
 * frame and no warning.  A driver that clears DRIVER_OK while the queue
 * runs is treated the same way each time it does so.
 *
 * The tap is a datagram socket pair, which keeps each frame whole as
 * tap(4) does.  The rx thread's events are wired as rx_run_loop() does it,
 * and its event loop runs here, one pass at a time and without waiting,
 * so a handler that stays armed is seen without spinning.  Status writes
 * and kicks go through vionet_write(), as from the sync channel, and
 * reach the event loop through pipe_rx, as in the device process.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <assert.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vionet.c"

#define QSIZE		8
#define GPA_BASE	0x10000ULL
#define DESC_OFF	0x0000
#define AVAIL_OFF	0x1000
#define USED_OFF	0x2000
#define BUF_OFF		0x3000
#define BUFLEN		2048
#define MEMLEN		(BUF_OFF + BUFLEN)
#define FRAMELEN	60
#define IDLE_PASSES	4

/* Everything a driver sets before DRIVER_OK. */
#define S_SETUP		(VIRTIO_CONFIG_DEVICE_STATUS_ACK |		\
			    VIRTIO_CONFIG_DEVICE_STATUS_DRIVER |	\
			    VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK)
#define S_READY		(S_SETUP | VIRTIO_CONFIG_DEVICE_STATUS_DRIVER_OK)

/* Guest memory: the receive queue's three areas and one buffer. */
static uint8_t mem[MEMLEN] __attribute__((__aligned__(4096)));
#define DESC	((struct vring_desc *)(mem + DESC_OFF))
#define AVAIL	((struct vring_avail *)(mem + AVAIL_OFF))
#define USED	((struct vring_used *)(mem + USED_OFF))
#define HDR	((struct virtio_net_hdr *)(mem + BUF_OFF))

static uint8_t frame[FRAMELEN];
static int tapfd = -1;		/* the device's end of the tap */
static int peer = -1;		/* the network's end */
static unsigned int notready, otherwarn, deasserts;

void *
hvaddr_mem(paddr_t gpa, size_t len)
{
	if (gpa < GPA_BASE || gpa - GPA_BASE > MEMLEN ||
	    len > MEMLEN - (gpa - GPA_BASE))
		return (NULL);
	return (mem + (gpa - GPA_BASE));
}

/* The device only lowers its interrupt line, on a reset. */
int
imsg_compose_event2(struct imsgev *iev, uint32_t type, uint32_t peerid,
    pid_t pid, int fd, void *data, uint16_t datalen, struct event_base *base)
{
	struct viodev_msg *msg = data;

	assert(datalen == sizeof(*msg));
	assert(msg->type == VIODEV_MSG_KICK);
	assert(msg->state == INTR_STATE_DEASSERT);
	deasserts++;
	return (0);
}

/* As in vm.c. */
void
vm_pipe_send(struct vm_dev_pipe *p, enum pipe_msg_type msg)
{
	ssize_t n;

	n = write(p->write, &msg, sizeof(msg));
	assert(n == sizeof(msg));
}

enum pipe_msg_type
vm_pipe_recv(struct vm_dev_pipe *p)
{
	enum pipe_msg_type msg;
	ssize_t n;

	n = read(p->read, &msg, sizeof(msg));
	assert(n == sizeof(msg));
	return (msg);
}

static void
count_warning(const char *fmt, va_list ap)
{
	fprintf(stderr, "device log: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	if (strstr(fmt, "driver not ready") != NULL)
		notready++;
	else
		otherwarn++;
}

void
log_warn(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	count_warning(fmt, ap);
	va_end(ap);
}

void
log_warnx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	count_warning(fmt, ap);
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
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	abort();
}

void
fatalx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	abort();
}

static void
pipe_init(struct vm_dev_pipe *p)
{
	int fds[2];

	if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) == -1)
		err(1, "pipe2");
	p->read = fds[0];
	p->write = fds[1];
}

/* Bytes waiting on a pipe. */
static int
queued(int fd)
{
	int n;

	if (ioctl(fd, FIONREAD, &n) == -1)
		err(1, "FIONREAD");
	return (n);
}

/* Whether the frame waits in the tap, whole. */
static int
tap_waiting(void)
{
	uint8_t buf[sizeof(struct tun_hdr) + FRAMELEN + 1];
	ssize_t n;

	n = recv(tapfd, buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT);
	if (n == -1 && errno == EAGAIN)
		return (0);
	assert(n == sizeof(struct tun_hdr) + FRAMELEN);
	assert(memcmp(buf + sizeof(struct tun_hdr), frame, FRAMELEN) == 0);
	return (1);
}

/* A frame arrives on the tap, or a reply is injected. */
static void
send_frame(int inject)
{
	struct tun_hdr th;
	struct iovec iov[2];
	struct packet pkt;
	ssize_t n;

	if (inject) {
		pkt.buf = malloc(FRAMELEN);
		assert(pkt.buf != NULL);
		memcpy(pkt.buf, frame, FRAMELEN);
		pkt.len = FRAMELEN;
		n = write(pipe_inject[WRITE], &pkt, sizeof(pkt));
		assert(n == sizeof(pkt));
		return;
	}
	memset(&th, 0, sizeof(th));
	iov[0].iov_base = &th;
	iov[0].iov_len = sizeof(th);
	iov[1].iov_base = frame;
	iov[1].iov_len = FRAMELEN;
	n = writev(peer, iov, 2);
	assert(n == sizeof(th) + FRAMELEN);
}

/* One pass of the rx thread's event loop, which never waits. */
static void
pass(void)
{
	if (event_base_loop(ev_base_rx, EVLOOP_ONCE | EVLOOP_NONBLOCK) == -1)
		err(1, "event_base_loop");
}

static int
watching(void)
{
	int tap, inject;

	tap = event_pending(&ev_tap, EV_READ, NULL) != 0;
	inject = event_pending(&ev_inject, EV_READ, NULL) != 0;
	assert(tap == inject);
	return (tap);
}

static void
io_write(struct virtio_dev *dev, uint16_t reg, uint8_t sz, uint32_t data)
{
	struct viodev_msg msg;

	memset(&msg, 0, sizeof(msg));
	msg.type = VIODEV_MSG_IO_WRITE;
	msg.reg = reg;
	msg.io_sz = sz;
	msg.data = data;
	vionet_write(dev, &msg);
}

static void
cfg_write(struct virtio_dev *dev, uint16_t reg, uint8_t sz, uint32_t data)
{
	io_write(dev, VIO1_CFG_BAR_OFFSET + reg, sz, data);
}

static void
set_status(struct virtio_dev *dev, uint8_t status)
{
	cfg_write(dev, VIO1_PCI_DEVICE_STATUS, 1, status);
}

static void
kick(struct virtio_dev *dev)
{
	io_write(dev, VIO1_NOTIFY_BAR_OFFSET, 2, RXQ);
}

/*
 * What a driver does before DRIVER_OK: reset the device, acknowledge it,
 * accept its features and set up the receive queue with one buffer.
 */
static void
driver_setup(struct virtio_dev *dev)
{
	set_status(dev, 0);
	set_status(dev, VIRTIO_CONFIG_DEVICE_STATUS_ACK);
	set_status(dev, VIRTIO_CONFIG_DEVICE_STATUS_ACK |
	    VIRTIO_CONFIG_DEVICE_STATUS_DRIVER);
	set_status(dev, S_SETUP);

	memset(mem, 0, sizeof(mem));
	DESC[0].addr = GPA_BASE + BUF_OFF;
	DESC[0].len = BUFLEN;
	DESC[0].flags = VRING_DESC_F_WRITE;
	AVAIL->ring[0] = 0;
	AVAIL->idx = 1;

	cfg_write(dev, VIO1_PCI_QUEUE_SELECT, 2, RXQ);
	cfg_write(dev, VIO1_PCI_QUEUE_SIZE, 2, QSIZE);
	cfg_write(dev, VIO1_PCI_QUEUE_DESC, 4, GPA_BASE + DESC_OFF);
	cfg_write(dev, VIO1_PCI_QUEUE_DESC + 4, 4, 0);
	cfg_write(dev, VIO1_PCI_QUEUE_AVAIL, 4, GPA_BASE + AVAIL_OFF);
	cfg_write(dev, VIO1_PCI_QUEUE_AVAIL + 4, 4, 0);
	cfg_write(dev, VIO1_PCI_QUEUE_USED, 4, GPA_BASE + USED_OFF);
	cfg_write(dev, VIO1_PCI_QUEUE_USED + 4, 4, 0);
	cfg_write(dev, VIO1_PCI_QUEUE_ENABLE, 2, 1);
	assert(dev->vq[RXQ].vq_enabled);
}

/* The frame still waits, and nothing was put in the guest's buffer. */
static void
assert_waiting(struct virtio_dev *dev, int inject)
{
	if (inject)
		assert(queued(pipe_inject[READ]) == sizeof(struct packet));
	else
		assert(tap_waiting());
	assert(USED->idx == 0);
	assert(dev->vq[RXQ].last_avail == 0);
	assert(queued(pipe_main.read) == 0);
}

/*
 * The frame is in the guest's buffer as the count'th one received, and
 * the device still watches.
 */
static void
assert_delivered_nth(struct virtio_dev *dev, unsigned int count)
{
	enum pipe_msg_type msg;
	ssize_t n;

	assert(queued(pipe_rx.read) == 0);
	assert(USED->idx == count);
	assert(USED->ring[count - 1].id == 0);
	assert(USED->ring[count - 1].len ==
	    sizeof(struct virtio_net_hdr) + FRAMELEN);
	assert(HDR->num_buffers == 1);
	assert(memcmp(mem + BUF_OFF + sizeof(struct virtio_net_hdr), frame,
	    FRAMELEN) == 0);
	assert(dev->vq[RXQ].last_avail == count);
	assert(dev->isr == 1);
	n = read(pipe_main.read, &msg, sizeof(msg));
	assert(n == sizeof(msg));
	assert(msg == VIRTIO_RAISE_IRQ_RX);
	assert(queued(pipe_main.read) == 0);
	assert(!tap_waiting());
	assert(queued(pipe_inject[READ]) == 0);
	assert(watching());
}

static void
assert_delivered(struct virtio_dev *dev)
{
	assert_delivered_nth(dev, 1);
}

/*
 * The driver kicks the receive queue before it sets DRIVER_OK, and a
 * frame waits.  The device looks once, takes nothing, warns once and
 * stops watching the tap and the inject pipe.
 */
static void
not_ready(struct virtio_dev *dev, int inject)
{
	send_frame(inject);
	driver_setup(dev);
	pass();			/* the reset's pause */
	assert(queued(pipe_rx.read) == 0);
	assert(!watching());
	kick(dev);
	pass();			/* the kick */
	assert(watching());
	pass();			/* the frame */
	assert(notready == 1);
	assert(!watching());
	assert_waiting(dev, inject);
}

/* A driver that sets DRIVER_OK before its first kick. */
static void
normal(struct virtio_dev *dev)
{
	send_frame(0);
	driver_setup(dev);
	set_status(dev, S_READY);
	pass();			/* the reset's pause, and nothing else */
	assert(queued(pipe_rx.read) == 0);
	assert(!watching());
	kick(dev);
	pass();			/* the kick */
	assert(watching());
	pass();			/* the frame */
	assert_delivered(dev);
	assert(notready == 0);
}

/*
 * The driver kicks before DRIVER_OK, then does nothing for a while, then
 * kicks again, then sets DRIVER_OK and kicks.
 */
static void
kick_early(struct virtio_dev *dev, int inject)
{
	int i;

	not_ready(dev, inject);

	/* While the driver does nothing, neither does the device. */
	for (i = 0; i < IDLE_PASSES; i++)
		pass();
	assert(notready == 1);
	assert(!watching());
	assert_waiting(dev, inject);

	/* Another kick: one more look, and no second warning. */
	kick(dev);
	pass();			/* the kick */
	assert(watching());
	pass();			/* the frame */
	assert(notready == 1);
	assert(!watching());
	assert_waiting(dev, inject);

	set_status(dev, S_READY);
	kick(dev);
	pass();			/* the status write's start, if any */
	pass();			/* the kick, the frame */
	pass();
	assert_delivered(dev);
	assert(notready == 1);
}

/* DRIVER_OK alone brings the device back after a kick. */
static void
ready_late(struct virtio_dev *dev)
{
	not_ready(dev, 0);
	set_status(dev, S_READY);
	/* The rx thread is told; its events are not touched from here. */
	assert(!watching());
	assert(queued(pipe_rx.read) == sizeof(enum pipe_msg_type));
	pass();			/* the status write's start */
	assert(watching());
	pass();			/* the frame */
	assert_delivered(dev);
	assert(notready == 1);
}

/*
 * The queue runs, and the driver clears DRIVER_OK without a reset.  A
 * frame comes: the device looks once, takes nothing, warns and stops
 * watching.  DRIVER_OK alone brings it back, and the frame arrives.  The
 * second time is like the first, with a warning of its own.
 */
static void
cleared(struct virtio_dev *dev)
{
	unsigned int i;

	normal(dev);
	for (i = 1; i <= 2; i++) {
		/* The driver hands its buffer to the device again. */
		memset(mem + BUF_OFF, 0, BUFLEN);
		AVAIL->ring[i] = 0;
		AVAIL->idx = i + 1;

		set_status(dev, S_SETUP);
		assert(queued(pipe_rx.read) == 0);
		send_frame(0);
		pass();			/* the frame */
		assert(notready == (int)i);
		assert(!watching());
		assert(tap_waiting());
		assert(USED->idx == i);
		pass();			/* nothing */
		assert(notready == (int)i);
		assert(!watching());

		set_status(dev, S_READY);
		assert(!watching());
		assert(queued(pipe_rx.read) == sizeof(enum pipe_msg_type));
		pass();			/* the status write's start */
		assert(watching());
		pass();			/* the frame */
		assert_delivered_nth(dev, i + 1);
	}
}

/*
 * The driver resets the device and starts again: as at a first start,
 * DRIVER_OK alone does not bring the device back, the first kick does.
 */
static void
reset(struct virtio_dev *dev)
{
	not_ready(dev, 0);
	driver_setup(dev);
	set_status(dev, S_READY);
	pass();			/* the reset's pause, and nothing else */
	assert(queued(pipe_rx.read) == 0);
	assert(!watching());
	assert_waiting(dev, 0);
	kick(dev);
	pass();			/* the kick */
	assert(watching());
	pass();			/* the frame */
	assert_delivered(dev);
	assert(notready == 1);
	assert(deasserts == 2);
}

int
main(int argc, char **argv)
{
	struct virtio_dev dev;
	int sv[2];
	size_t i;

	if (argc != 2)
		errx(1, "usage: rxready case");

	/* A broadcast frame. */
	for (i = 0; i < sizeof(frame); i++)
		frame[i] = 0x40 + i;
	memset(frame, 0xff, ETHER_ADDR_LEN);

	memset(&dev, 0, sizeof(dev));
	dev.dev_type = VMD_DEVTYPE_NET;
	dev.device_feature = VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC;
	dev.num_queues = VIRTIO_NET_QUEUES;
	dev.queue_size = QSIZE;
	dev.pci_cfg.config_msix_vector = VIRTIO_MSI_NO_VECTOR;

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == -1)
		err(1, "socketpair");
	if (fcntl(sv[0], F_SETFL, O_NONBLOCK) == -1)
		err(1, "fcntl");
	tapfd = dev.vionet.data_fd = sv[0];
	peer = sv[1];
	/* As vionet_main() does. */
	if (pipe2(pipe_inject, O_NONBLOCK) == -1)
		err(1, "pipe2");
	pipe_init(&pipe_main);
	pipe_init(&pipe_rx);
	pipe_init(&pipe_tx);
	event_set(&pipe_rx.read_ev, pipe_rx.read, EV_READ | EV_PERSIST,
	    read_pipe_rx, &dev);

	/* As rx_run_loop() does. */
	ev_base_rx = event_base_new();
	assert(ev_base_rx != NULL);
	event_set(&ev_tap, dev.vionet.data_fd, EV_READ | EV_PERSIST,
	    vionet_rx_event, &dev);
	event_base_set(ev_base_rx, &ev_tap);
	event_set(&ev_inject, pipe_inject[READ], EV_READ | EV_PERSIST,
	    vionet_rx_event, &dev);
	event_base_set(ev_base_rx, &ev_inject);
	event_base_set(ev_base_rx, &pipe_rx.read_ev);
	event_add(&pipe_rx.read_ev, NULL);

	if (strcmp(argv[1], "normal") == 0)
		normal(&dev);
	else if (strcmp(argv[1], "kick") == 0)
		kick_early(&dev, 0);
	else if (strcmp(argv[1], "inject") == 0)
		kick_early(&dev, 1);
	else if (strcmp(argv[1], "driverok") == 0)
		ready_late(&dev);
	else if (strcmp(argv[1], "reset") == 0)
		reset(&dev);
	else if (strcmp(argv[1], "cleared") == 0)
		cleared(&dev);
	else
		errx(1, "unknown case %s", argv[1]);

	assert(otherwarn == 0);
	return (0);
}
