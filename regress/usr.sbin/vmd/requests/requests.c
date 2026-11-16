/* Exercise actual parent dispatch with a different starter and requester. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/queue.h>
#include <sys/tree.h>
#include <sys/uio.h>

#include <assert.h>
#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "proc.h"
#include "vmd.h"

extern struct vmd *env;
int vmd_dispatch_control(int, struct privsep_proc *, struct imsg *);
int vmd_dispatch_vmm(int, struct privsep_proc *, struct imsg *);

static enum privsep_procid destination;
static uint32_t peer;
static struct vmop_result reply;
static unsigned int replies;
static int send_error;

int
__wrap_proc_compose_imsg(struct privsep *ps, enum privsep_procid proc,
    uint32_t type, uint32_t peerid, int fd, void *data, size_t len)
{
	assert(fd == -1);
	destination = proc;
	peer = peerid;
	replies++;
	if (proc == PROC_VMM)
		assert(len == sizeof(struct vmop_id));
	else {
		assert((proc == PROC_CONTROL || proc == PROC_PARENT) &&
		    len == sizeof(reply));
		memcpy(&reply, data, len);
	}
	return (0);
}

int
__wrap_imsg_compose_event(struct imsgev *iev, uint32_t type,
    uint32_t peerid, pid_t pid, int fd, void *data, size_t len)
{
	assert(peerid == 0 && fd == -1 && len == sizeof(struct vmop_id));
	if (send_error) {
		errno = send_error;
		return (-1);
	}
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

static void
dispatch(struct imsgbuf *tx, struct imsgbuf *rx, uint32_t type,
    const void *data, size_t len, int control)
{
	struct imsg imsg;
	struct privsep_proc proc;

	memset(&proc, 0, sizeof(proc));
	proc.p_ps = &env->vmd_ps;
	assert(imsg_compose(tx, type, 73, 0, -1, data, len) == 1);
	assert(imsgbuf_flush(tx) == 0);
	assert(imsgbuf_read(rx) == 1);
	assert(imsgbuf_get(rx, &imsg) > 0);
	if (control) {
		if (control == 1)
			assert(vmd_dispatch_control(-1, &proc, &imsg) == 0);
		else
			vmm_pause_reply(TAILQ_FIRST(env->vmd_vms), &imsg);
	} else
		assert(vmd_dispatch_vmm(-1, &proc, &imsg) == 0);
	imsg_free(&imsg);
}

int
main(void)
{
	struct vmd vmd;
	struct vmd_vm vm;
	struct vmlist vms;
	struct vmop_result result;
	struct vmop_id vid;
	struct imsgbuf tx, rx;
	int pair[2];

	memset(&vmd, 0, sizeof(vmd));
	memset(&vm, 0, sizeof(vm));
	env = &vmd;
	env->vmd_vms = &vms;
	TAILQ_INIT(&vms);
	TAILQ_INSERT_TAIL(&vms, &vm, vm_entry);
	vm.vm_vmid = 1;
	vm.vm_peerid = 41;
	vm.vm_state = VM_STATE_RUNNING;
	assert(vm_newlaunch(&vm) == 0);
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	assert(imsgbuf_init(&tx, pair[0]) == 0);
	assert(imsgbuf_init(&rx, pair[1]) == 0);
	memset(&vid, 0, sizeof(vid));
	vid.vid_id = vm.vm_vmid;
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM, &vid, sizeof(vid), 1);
	assert(destination == PROC_VMM && peer == 73);
	memset(&result, 0, sizeof(result));
	result.vmr_id = vm.vm_vmid;
	result.vmr_launchid = vm.vm_params.vmc_launchid;
	result.vmr_result = EIO;
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM_RESPONSE,
	    &result, sizeof(result), 0);
	assert(destination == PROC_CONTROL && peer == 73);
	assert(reply.vmr_result == EIO && vm.vm_state == VM_STATE_RUNNING);
	result.vmr_result = 0;
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM_RESPONSE,
	    &result, sizeof(result), 0);
	assert(vm.vm_state & VM_STATE_PAUSED);
	dispatch(&tx, &rx, IMSG_VMDOP_UNPAUSE_VM, &vid, sizeof(vid), 1);
	assert(destination == PROC_VMM && peer == 73);
	result.vmr_result = EIO;
	dispatch(&tx, &rx, IMSG_VMDOP_UNPAUSE_VM_RESPONSE,
	    &result, sizeof(result), 0);
	assert(destination == PROC_CONTROL && peer == 73);
	assert(reply.vmr_result == EIO && (vm.vm_state & VM_STATE_PAUSED));
	result.vmr_result = 0;
	dispatch(&tx, &rx, IMSG_VMDOP_UNPAUSE_VM_RESPONSE,
	    &result, sizeof(result), 0);
	assert(!(vm.vm_state & VM_STATE_PAUSED));
	vid.vid_id = 99;
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM, &vid, sizeof(vid), 1);
	assert(destination == PROC_CONTROL && peer == 73);
	assert(reply.vmr_result == ENOENT && reply.vmr_id == 99);

	/* VMM owns the requester; a VM child cannot choose the destination. */
	vid.vid_id = vm.vm_vmid;
	assert(vmm_pause(&vm, IMSG_VMDOP_PAUSE_VM, 113, 0, &vid) == 0);
	assert(vmm_pause(&vm, IMSG_VMDOP_UNPAUSE_VM, 114, 0, &vid) == -1);
	assert(errno == EBUSY && vm.vm_pause_peerid == 113);
	result.vmr_id = 999; /* spoofed VM identity */
	result.vmr_launchid = UINT64_MAX;
	result.vmr_result = 0;
	replies = 0;
	dispatch(&tx, &rx, IMSG_VMDOP_UNPAUSE_VM_RESPONSE,
	    &result, sizeof(result), 2);
	assert(replies == 0 && vm.vm_pause_peerid == 113);
	/* dispatch encodes peer 73; the legitimate requester was 113. */
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM_RESPONSE,
	    &result, sizeof(result), 2);
	assert(replies == 1 && destination == PROC_PARENT && peer == 113);
	assert(reply.vmr_id == vm.vm_vmid && vm.vm_pause_response == 0);
	assert(reply.vmr_launchid == vm.vm_params.vmc_launchid);
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM_RESPONSE,
	    &result, sizeof(result), 2);
	assert(replies == 1); /* a duplicate/unsolicited response is ignored */
	send_error = EIO;
	assert(vmm_pause(&vm, IMSG_VMDOP_PAUSE_VM, 114, 0, &vid) == -1);
	assert(errno == EIO && vm.vm_pause_response == 0);
	send_error = 0;
	assert(vmm_pause(&vm, IMSG_VMDOP_PAUSE_VM, 114, 0, &vid) == 0);
	vmm_pause_done(&vm, EIO); /* the same cleanup used by exit/reset */
	assert(peer == 114 && reply.vmr_result == EIO);
	assert(vm.vm_pause_response == 0);
	imsgbuf_clear(&tx);
	imsgbuf_clear(&rx);
	close(pair[0]);
	close(pair[1]);
	return (0);
}
