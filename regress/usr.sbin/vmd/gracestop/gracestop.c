/*
 * Graceful stop of vmd(8) on SIGTERM: run vmd's own signal handler and
 * dispatchers against registered vms and check what is sent to the vmm
 * process and when vmd exits.  No VM, privileged fd or running daemon is
 * needed.  vmd_shutdown() exits, so every case runs in its own process.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/queue.h>
#include <sys/tree.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <assert.h>
#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "proc.h"
#include "vmd.h"

extern struct vmd *env;
int vmd_dispatch_control(int, struct privsep_proc *, struct imsg *);
int vmd_dispatch_vmm(int, struct privsep_proc *, struct imsg *);
void vmd_sighdlr(int, short, void *);

#define NOT_STOPPED	7	/* child exit: vmd did not exit when it should */

static int marker = -1;		/* pipe to the test driver */
static int expect_exit;		/* set just before the step that must exit */
static unsigned int nterm, ncontrol;
static struct vmop_id terms[8];
static struct vmop_result last_reply;
static uint32_t last_reply_type;
static struct imsgbuf tx, rx;

int
__wrap_proc_compose_imsg(struct privsep *ps, enum privsep_procid proc,
    uint32_t type, uint32_t peerid, int fd, void *data, size_t len)
{
	assert(fd == -1);
	if (proc == PROC_VMM) {
		/* The only thing vmd may send the vmm process here. */
		assert(type == IMSG_VMDOP_TERMINATE_VM_REQUEST);
		assert(peerid == (uint32_t)-1 && len == sizeof(struct vmop_id));
		assert(nterm < sizeof(terms) / sizeof(terms[0]));
		memcpy(&terms[nterm++], data, len);
	} else {
		assert(proc == PROC_CONTROL &&
		    len == sizeof(struct vmop_result));
		memcpy(&last_reply, data, len);
		last_reply_type = type;
		ncontrol++;
	}
	return (0);
}

int
__wrap_proc_forward_imsg(struct privsep *ps, struct imsg *imsg,
    enum privsep_procid proc, uint32_t peerid)
{
	abort();
}

/* Nothing may be started or restarted once vmd is stopping. */
int
__wrap_config_setvm(struct privsep *ps, struct vmd_vm *vm, uint32_t peerid,
    uid_t uid)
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
	return (0);
}

/*
 * The real vmd_reload() must refuse to run while vmd is stopping; it links
 * the parser, which needs these from priv.c.  None of them may be reached.
 */
int
priv_getiftype(char *name, char *type, unsigned int *unit)
{
	abort();
}

int
priv_findname(const char *name, const char **names)
{
	abort();
}

int
priv_validgroup(const char *name)
{
	abort();
}

int
vm_priv_brconfig(struct privsep *ps, struct vmd_switch *vsw)
{
	abort();
}

/* vmd_shutdown(): tell the driver, then let vmd free env and exit(0). */
void
__wrap_proc_kill(struct privsep *ps)
{
	/* K: exit at the expected step, E: too early */
	assert(write(marker, expect_exit ? "K" : "E", 1) == 1);
}

static void
dispatch(uint32_t type, uint32_t peerid, const void *data, size_t len,
    int control)
{
	struct imsg imsg;
	struct privsep_proc proc;

	memset(&proc, 0, sizeof(proc));
	proc.p_ps = &env->vmd_ps;
	assert(imsg_compose(&tx, type, peerid, 0, -1, data, len) == 1);
	assert(imsgbuf_flush(&tx) == 0);
	assert(imsgbuf_read(&rx) == 1);
	assert(imsgbuf_get(&rx, &imsg) > 0);
	if (control)
		assert(vmd_dispatch_control(-1, &proc, &imsg) == 0);
	else
		assert(vmd_dispatch_vmm(-1, &proc, &imsg) == 0);
	imsg_free(&imsg);
}

static struct vmd_vm *
running_vm(const char *name)
{
	struct vmop_create_params vmc;
	struct vmd_vm *vm;

	memset(&vmc, 0, sizeof(vmc));
	strlcpy(vmc.vmc_name, name, sizeof(vmc.vmc_name));
	vmc.vmc_flags = VMOP_CREATE_KERNEL;
	vmc.vmc_kernel = -1;
	assert(vm_register(&env->vmd_ps, &vmc, &vm, 0, 0) == 0);
	assert(vm_newlaunch(vm) == 0);
	vm->vm_from_config = 1;
	vm->vm_state = VM_STATE_RUNNING;
	vm->vm_peerid = (uint32_t)-1;
	return (vm);
}

static struct vmop_result
result(struct vmd_vm *vm, int res)
{
	struct vmop_result vmr;

	memset(&vmr, 0, sizeof(vmr));
	vmr.vmr_id = vm->vm_vmid;
	vmr.vmr_launchid = vm->vm_params.vmc_launchid;
	vmr.vmr_result = res;
	return (vmr);
}

static void
setup(void)
{
	int pair[2];

	assert((env = calloc(1, sizeof(*env))) != NULL);
	privsep_process = PROC_PARENT;
	assert(config_init(env) == 0);
	event_init();
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	assert(imsgbuf_init(&tx, pair[0]) == 0);
	assert(imsgbuf_init(&rx, pair[1]) == 0);
}

/* No vm running: vmd exits at once. */
static void
case_idle(void)
{
	struct vmd_vm *vm;

	setup();
	vm = running_vm("idle");
	vm_stop(vm, 0, __func__);
	expect_exit = 1;
	vmd_sighdlr(SIGTERM, 0, NULL);
}

/* Two vms: both asked at once; vmd exits when the last one has stopped. */
static void
case_two(void)
{
	struct vmd_vm *a, *b;
	struct vmop_result vmr;
	struct vmop_create_params vmc;
	unsigned int n;

	setup();
	a = running_vm("a");
	b = running_vm("b");
	vmd_sighdlr(SIGTERM, 0, NULL);
	assert(nterm == 2);
	assert(terms[0].vid_id == a->vm_vmid &&
	    terms[0].vid_launchid == a->vm_params.vmc_launchid);
	assert(terms[1].vid_id == b->vm_vmid &&
	    terms[1].vid_launchid == b->vm_params.vmc_launchid);
	assert((terms[0].vid_flags & VMOP_FORCE) == 0);

	/* The vmm process accepted the request for a. */
	vmr = result(a, 0);
	dispatch(IMSG_VMDOP_TERMINATE_VM_RESPONSE, (uint32_t)-1,
	    &vmr, sizeof(vmr), 0);
	assert(a->vm_state & VM_STATE_SHUTDOWN);

	/* A failed request of vmd's own has no control client to tell. */
	n = ncontrol;
	vmr = result(b, EINVAL);
	dispatch(IMSG_VMDOP_TERMINATE_VM_RESPONSE, (uint32_t)-1,
	    &vmr, sizeof(vmr), 0);
	assert(ncontrol == n);

	/* No reload and no new start while stopping. */
	vmd_sighdlr(SIGHUP, 0, NULL);
	memset(&vmc, 0, sizeof(vmc));
	strlcpy(vmc.vmc_name, "late", sizeof(vmc.vmc_name));
	vmc.vmc_kernel = -1;
	dispatch(IMSG_VMDOP_START_VM_REQUEST, 9, &vmc, sizeof(vmc), 1);
	assert(last_reply_type == IMSG_VMDOP_START_VM_RESPONSE &&
	    last_reply.vmr_result == EBUSY);
	assert(vm_getbyname("late") == NULL);

	/* b finishes starting only now: it is asked to stop again. */
	n = nterm;
	vmr = result(b, 0);
	dispatch(IMSG_VMDOP_START_VM_RESPONSE, b->vm_vmid,
	    &vmr, sizeof(vmr), 0);
	assert(nterm == n + 1 && terms[n].vid_id == b->vm_vmid);

	/* a's guest rebooted instead of halting: it is not started again. */
	vmr = result(a, EAGAIN);
	dispatch(IMSG_VMDOP_TERMINATE_VM_EVENT, (uint32_t)-1,
	    &vmr, sizeof(vmr), 0);
	assert(!(a->vm_state & VM_STATE_RUNNING));
	assert(b->vm_state & VM_STATE_RUNNING);

	/* b stops: the last one, so vmd exits. */
	expect_exit = 1;
	vmr = result(b, 0);
	dispatch(IMSG_VMDOP_TERMINATE_VM_EVENT, (uint32_t)-1,
	    &vmr, sizeof(vmr), 0);
}

/* A second signal stops everything at once. */
static void
case_twice(void)
{
	setup();
	(void)running_vm("stuck");
	vmd_sighdlr(SIGTERM, 0, NULL);
	assert(nterm == 1);
	expect_exit = 1;
	vmd_sighdlr(SIGINT, 0, NULL);
}

static void
run(const char *name, void (*fn)(void))
{
	int p[2], status;
	char c;
	pid_t pid;

	assert(pipe(p) == 0);
	fflush(stdout);
	if ((pid = fork()) == 0) {
		close(p[0]);
		marker = p[1];
		fn();
		_exit(NOT_STOPPED);
	}
	assert(pid > 0);
	close(p[1]);
	assert(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
	    read(p[0], &c, 1) != 1 || c != 'K') {
		fprintf(stderr, "FAILED %s: status 0x%x\n", name, status);
		exit(1);
	}
	close(p[0]);
	printf("ok %s\n", name);
}

int
main(void)
{
	run("idle", case_idle);
	run("two", case_two);
	run("twice", case_twice);
	return (0);
}
