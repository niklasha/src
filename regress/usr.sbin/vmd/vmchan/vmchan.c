/*
 * Feed vmm_dispatch_vm() what a misbehaving VM process can put on its
 * channel to the vmm process.  Each case must cost that VM only: vmm logs
 * one line naming it, stops reading its channel, answers a pending pause
 * request and terminates it like a forced stop.  Another VM is served
 * before and after, and the (simulated) exit of the rejected VM reaches
 * the parent like any other exit.
 *
 * The channels are socketpairs set up by vmm_pipe().  fatal(), fatalx(),
 * kill(2) and waitpid(2) are stubs: reaching fatal() fails the case, no
 * process is signalled, and no VM, daemon or /dev/vmm is involved.
 */
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/tree.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <assert.h>
#include <err.h>
#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "proc.h"
#include "vmd.h"

/* Above PID_MAX: not even a real kill(2) could reach a process. */
#define BADPID		1000001
#define GOODPID		1000002
#define BADID		3
#define GOODID		4
#define UNKNOWN_IMSG	99999

extern struct vmd *env;
void vmm_dispatch_vm(int, short, void *);
void vmm_sighdlr(int, short, void *);

static struct composed {
	enum privsep_procid	 proc;
	uint32_t		 type;
	uint32_t		 peerid;
	size_t			 len;
	union {
		struct vmop_result	 vmr;
		struct vmop_dev_launch	 vdl;
	} u;
} sent[32];
static unsigned int nsent, nkill, nlog;
static pid_t killed, exited;
static int killsig;
static char lastlog[256];

static void
vfail(const char *what, const char *fmt, va_list ap)
{
	int saved_errno = errno;

	fprintf(stderr, "FAIL: %s reached: ", what);
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, " (errno %d: %s)\n", saved_errno,
	    strerror(saved_errno));
	_exit(1);
}

__dead void
__wrap_fatal(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfail("fatal", fmt, ap);
	va_end(ap);
	_exit(1);
}

__dead void
__wrap_fatalx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfail("fatalx", fmt, ap);
	va_end(ap);
	_exit(1);
}

void
__wrap_log_warnx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintf(lastlog, sizeof(lastlog), fmt, ap);
	va_end(ap);
	nlog++;
	fprintf(stderr, "log: %s\n", lastlog);
}

int
__wrap_kill(pid_t pid, int sig)
{
	assert(pid == BADPID || pid == GOODPID);
	killed = pid;
	killsig = sig;
	nkill++;
	return (0);
}

pid_t
__wrap_waitpid(pid_t wpid, int *status, int options)
{
	pid_t pid;

	assert(wpid == -1 && options == WNOHANG);
	if ((pid = exited) == 0)
		return (0);
	exited = 0;
	/* The VM caught SIGTERM and exited asking to be restarted. */
	*status = W_EXITCODE(EAGAIN, 0);
	return (pid);
}

int
__wrap_proc_compose_imsg(struct privsep *ps, enum privsep_procid proc,
    uint32_t type, uint32_t peerid, int fd, void *data, size_t len)
{
	struct composed *c;

	assert(nsent < nitems(sent));
	assert(len <= sizeof(c->u));
	c = &sent[nsent++];
	memset(c, 0, sizeof(*c));
	c->proc = proc;
	c->type = type;
	c->peerid = peerid;
	c->len = len;
	memcpy(&c->u, data, len);
	if (fd != -1)
		close(fd);
	return (0);
}

int
__wrap_proc_forward_imsg(struct privsep *ps, struct imsg *imsg,
    enum privsep_procid proc, uint32_t peerid)
{
	abort();
}

int
__wrap_config_setvm(struct privsep *ps, struct vmd_vm *vm, uint32_t peerid,
    uid_t uid)
{
	abort();
}

int
__wrap_vmd_reload(unsigned int reset, const char *filename)
{
	abort();
}

int
__wrap_control_reset(struct control_sock *cs)
{
	abort();
}

int
__wrap_vm_priv_ifconfig(struct privsep *ps, struct vmd_vm *vm)
{
	abort();
}

static struct vmd_vm *
newvm(uint32_t vmid, const char *name, pid_t pid, struct imsgbuf *vmside)
{
	struct vmd_vm *vm;
	unsigned int i, j;
	int pair[2];

	assert((vm = calloc(1, sizeof(*vm))) != NULL);
	vm->vm_vmid = vmid;
	vm->vm_peerid = 40 + vmid;
	vm->vm_pid = pid;
	(void)strlcpy(vm->vm_params.vmc_name, name,
	    sizeof(vm->vm_params.vmc_name));
	assert(vm_newlaunch(vm) == 0);
	vm->vm_kernel = vm->vm_cdrom = vm->vm_tty = -1;
	for (i = 0; i < VM_MAX_DISKS_PER_VM; i++)
		for (j = 0; j < VM_MAX_BASE_PER_DISK; j++)
			vm->vm_disks[i][j] = -1;
	for (i = 0; i < VM_MAX_NICS_PER_VM; i++)
		vm->vm_ifs[i].vif_fd = -1;
	TAILQ_INSERT_TAIL(env->vmd_vms, vm, vm_entry);

	/* As vmm_start_vm() does it. */
	assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, PF_UNSPEC,
	    pair) == 0);
	assert(vmm_pipe(vm, pair[0], vmm_dispatch_vm) == 0);
	assert(imsgbuf_init(vmside, pair[1]) == 0);
	imsgbuf_allow_fdpass(vmside);
	return (vm);
}

/* The VM process sends; libevent would then call the handler. */
static void
vmsend(struct imsgbuf *vmside, uint32_t type, int fd, const void *data,
    size_t len)
{
	assert(imsg_compose(vmside, type, 0, 0, fd, data, len) == 1);
	assert(imsgbuf_flush(vmside) == 0);
}

static void
deliver(struct vmd_vm *vm, short event)
{
	vmm_dispatch_vm(vm->vm_iev.ibuf.fd, event, vm);
}

/* A well-behaved VM completes a pause request and asks for a device. */
static void
serve(struct vmd_vm *vm, struct imsgbuf *vmside, uint32_t requester)
{
	struct vmop_id vid;
	struct vmop_result vmr;
	struct vmop_dev_launch vdl;
	unsigned int first = nsent, kills = nkill;

	memset(&vid, 0, sizeof(vid));
	vid.vid_id = vm->vm_vmid;
	vid.vid_launchid = vm->vm_params.vmc_launchid;
	assert(vmm_pause(vm, IMSG_VMDOP_PAUSE_VM, requester, 0, &vid) == 0);
	memset(&vmr, 0, sizeof(vmr));
	vmr.vmr_id = vm->vm_vmid;
	vmsend(vmside, IMSG_VMDOP_PAUSE_VM_RESPONSE, -1, &vmr, sizeof(vmr));
	memset(&vdl, 0, sizeof(vdl));
	vdl.vdl_vmid = 999;	/* vmm stamps the real identity */
	vdl.vdl_devtype = VMD_DEVTYPE_VIOFS;
	vmsend(vmside, IMSG_VMDOP_DEV_LAUNCH_REQUEST, -1, &vdl, sizeof(vdl));
	deliver(vm, EV_READ);

	assert(nsent == first + 2 && nkill == kills);
	assert(sent[first].proc == PROC_PARENT);
	assert(sent[first].type == IMSG_VMDOP_PAUSE_VM_RESPONSE);
	assert(sent[first].peerid == requester);
	assert(sent[first].u.vmr.vmr_result == 0);
	assert(sent[first].u.vmr.vmr_id == vm->vm_vmid);
	assert(vm->vm_pause_response == 0);
	assert(sent[first + 1].proc == PROC_PARENT);
	assert(sent[first + 1].type == IMSG_VMDOP_DEV_LAUNCH_REQUEST);
	assert(sent[first + 1].peerid == vm->vm_vmid);
	assert(sent[first + 1].u.vdl.vdl_vmid == vm->vm_vmid);
	assert(sent[first + 1].u.vdl.vdl_launchid ==
	    vm->vm_params.vmc_launchid);
	/* The handler re-armed the channel for more. */
	assert(event_pending(&vm->vm_iev.ev, EV_READ, NULL));
}

int
main(int argc, char **argv)
{
	struct vmd vmd;
	struct vmlist vms;
	struct vmd_vm *bad, *good;
	struct imsgbuf badside, goodside;
	struct imsg_hdr hdr;
	struct vmop_id vid;
	struct vmop_result vmr;
	struct vmop_dev_launch vdl;
	const char *tc;
	uint64_t badlaunch;
	uint32_t badpeer;
	unsigned int i, first, pauses;
	int pending = 0, pfd[2] = { -1, -1 };

	if (argc != 2)
		errx(1, "usage: vmchan case");
	tc = argv[1];

	log_init(1, LOG_DAEMON);	/* to stderr, never to syslog */
	event_init();
	signal(SIGPIPE, SIG_IGN);
	memset(&vmd, 0, sizeof(vmd));
	env = &vmd;
	env->vmd_vms = &vms;
	TAILQ_INIT(&vms);
	privsep_process = PROC_VMM;
	env->vmd_ps.ps_title[PROC_VMM] = "vmm";

	bad = newvm(BADID, "badvm", BADPID, &badside);
	good = newvm(GOODID, "goodvm", GOODPID, &goodside);
	badlaunch = bad->vm_params.vmc_launchid;
	badpeer = bad->vm_peerid;
	serve(good, &goodside, 88);

	nlog = 0;
	first = nsent;
	if (strcmp(tc, "unknown") == 0) {
		memset(&vmr, 0, sizeof(vmr));
		vmsend(&badside, UNKNOWN_IMSG, -1, &vmr, sizeof(vmr));
	} else if (strcmp(tc, "devlaunch") == 0 ||
	    strcmp(tc, "devasync") == 0) {
		/* Short or long, with a descriptor that must not stay open. */
		assert(pipe(pfd) == 0);
		memset(&vdl, 0, sizeof(vdl));
		if (strcmp(tc, "devlaunch") == 0)
			vmsend(&badside, IMSG_VMDOP_DEV_LAUNCH_REQUEST, pfd[0],
			    &vdl, sizeof(vdl) - 1);
		else {
			char big[sizeof(vdl) + 1];

			memset(big, 0, sizeof(big));
			vmsend(&badside, IMSG_VMDOP_DEV_LAUNCH_FD_ASYNC,
			    pfd[0], big, sizeof(big));
		}
	} else if (strcmp(tc, "pause") == 0) {
		memset(&vid, 0, sizeof(vid));
		vid.vid_id = bad->vm_vmid;
		vid.vid_launchid = badlaunch;
		assert(vmm_pause(bad, IMSG_VMDOP_PAUSE_VM, 77, 0, &vid) == 0);
		pending = 1;
		first = nsent;
		memset(&vmr, 0, sizeof(vmr));
		vmsend(&badside, IMSG_VMDOP_PAUSE_VM_RESPONSE, -1, &vmr,
		    sizeof(vmr) - 4);
	} else if (strcmp(tc, "corrupt") == 0 ||
	    strcmp(tc, "oversize") == 0) {
		/* A header whose length is shorter than itself, or too big. */
		memset(&hdr, 0, sizeof(hdr));
		hdr.type = IMSG_VMDOP_VM_SHUTDOWN;
		hdr.len = strcmp(tc, "corrupt") == 0 ? sizeof(hdr) - 1 :
		    MAX_IMSGSIZE + 1;
		hdr.pid = getpid();
		assert(write(badside.fd, &hdr, sizeof(hdr)) == sizeof(hdr));
	} else
		errx(1, "unknown case %s", tc);
	deliver(bad, EV_READ);

	/* vmm survived; the VM is logged once, by name, and terminated. */
	assert(nlog == 1 && strstr(lastlog, "badvm") != NULL);
	assert(nkill == 1 && killed == BADPID && killsig == SIGTERM);
	assert(evtimer_pending(&bad->vm_timeout_ev, NULL));
	assert(bad->vm_state & VM_STATE_SHUTDOWN);
	assert(!event_pending(&bad->vm_iev.ev, EV_READ | EV_WRITE, NULL));
	assert(bad->vm_pause_response == 0);
	if (pending) {
		/* The control client waiting for the pause gets an answer. */
		assert(nsent == first + 1);
		assert(sent[first].proc == PROC_PARENT);
		assert(sent[first].type == IMSG_VMDOP_PAUSE_VM_RESPONSE);
		assert(sent[first].peerid == 77);
		assert(sent[first].u.vmr.vmr_result == EIO);
		assert(sent[first].u.vmr.vmr_id == BADID);
		assert(sent[first].u.vmr.vmr_launchid == badlaunch);
	} else
		assert(nsent == first);
	if (pfd[1] != -1) {
		/* The descriptor sent along was closed, not forwarded. */
		assert(write(pfd[1], "x", 1) == -1 && errno == EPIPE);
		close(pfd[1]);
	}

	/*
	 * Nothing more is taken from that channel, even when vmm queues a
	 * message for the VM (here a verbosity change) and so re-arms it.
	 */
	vmsend(&badside, IMSG_VMDOP_VM_REBOOT, -1, NULL, 0);
	memset(&vdl, 0, sizeof(vdl));
	vmsend(&badside, IMSG_VMDOP_DEV_LAUNCH_REQUEST, -1, &vdl, sizeof(vdl));
	i = 1;
	assert(imsg_compose_event(&bad->vm_iev, IMSG_CTL_VERBOSE, -1, 0, -1,
	    &i, sizeof(i)) == 1);
	first = nsent;
	deliver(bad, EV_READ | EV_WRITE);
	assert(nsent == first && nkill == 1 && nlog == 1);
	assert(bad->vm_state & VM_STATE_SHUTDOWN);
	assert(!event_pending(&bad->vm_iev.ev, EV_READ | EV_WRITE, NULL));

	/* The other VM is still served. */
	serve(good, &goodside, 89);

	/* The VM exits: the parent hears of it as of any other exit. */
	first = nsent;
	exited = BADPID;
	vmm_sighdlr(SIGCHLD, 0, &env->vmd_ps);
	assert(nsent == first + 2);
	assert(sent[first].proc == PROC_PARENT);
	assert(sent[first].type == IMSG_VMDOP_TERMINATE_VM_EVENT);
	assert(sent[first].peerid == badpeer);
	assert(sent[first].u.vmr.vmr_id == BADID);
	assert(sent[first].u.vmr.vmr_launchid == badlaunch);
	/* Shutting down: the EAGAIN exit does not ask for a restart. */
	assert(sent[first].u.vmr.vmr_result == 0);
	assert(sent[first + 1].proc == PROC_PARENT);
	assert(sent[first + 1].type == IMSG_VMDOP_DEV_REAP_REQUEST);
	assert(sent[first + 1].peerid == BADID);
	assert(vm_getbyvmid(BADID) == NULL && vm_getbyvmid(GOODID) == good);
	for (i = 0, pauses = 0; i < nsent; i++)
		if (sent[i].type == IMSG_VMDOP_PAUSE_VM_RESPONSE &&
		    sent[i].peerid == 77)
			pauses++;
	assert(pauses == pending);

	vm_remove(good, __func__);
	imsgbuf_clear(&badside);
	imsgbuf_clear(&goodside);
	close(badside.fd);
	close(goodside.fd);
	return (0);
}
