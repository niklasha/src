/*
 * Exercise vmd's actual allocator, lookup, stop/reset paths and imsg reader.
 * No VM, privileged fd or running daemon is needed.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/queue.h>
#include <sys/tree.h>
#include <sys/uio.h>

#include <assert.h>
#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "proc.h"
#include "vmd.h"

extern struct vmd *env;
int vmd_dispatch_control(int, struct privsep_proc *, struct imsg *);
int vmd_dispatch_vmm(int, struct privsep_proc *, struct imsg *);

static unsigned int replies;
static uint32_t reply_type, reply_peerid;
static enum privsep_procid reply_proc;
static struct vmop_result reply;
static struct vmop_id request;

/* Capture transport only; dispatch and launch validation are production code. */
int
__wrap_proc_compose_imsg(struct privsep *ps, enum privsep_procid proc,
    uint32_t type, uint32_t peerid, int fd, void *data, size_t len)
{
	assert(fd == -1);
	if (proc == PROC_VMM) {
		assert(len == sizeof(request));
		memcpy(&request, data, len);
	} else {
		assert(proc == PROC_CONTROL && len == sizeof(reply));
		memcpy(&reply, data, len);
	}
	reply_proc = proc;
	reply_type = type;
	reply_peerid = peerid;
	replies++;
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
    uint32_t peerid, const void *data, size_t len, int control)
{
	struct imsg imsg;
	struct privsep_proc proc;

	memset(&proc, 0, sizeof(proc));
	proc.p_ps = &env->vmd_ps;
	assert(imsg_compose(tx, type, peerid, 0, -1, data, len) == 1);
	assert(imsgbuf_flush(tx) == 0);
	assert(imsgbuf_read(rx) == 1);
	assert(imsgbuf_get(rx, &imsg) > 0);
	if (control)
		assert(vmd_dispatch_control(-1, &proc, &imsg) == 0);
	else
		assert(vmd_dispatch_vmm(-1, &proc, &imsg) == 0);
	imsg_free(&imsg);
}

static struct vmd_vm *
register_vm(const char *name)
{
	struct vmop_create_params vmc;
	struct vmd_vm *vm;

	memset(&vmc, 0, sizeof(vmc));
	strlcpy(vmc.vmc_name, name, sizeof(vmc.vmc_name));
	vmc.vmc_flags = VMOP_CREATE_KERNEL;
	vmc.vmc_kernel = -1;
	/* A control client cannot choose the launch identity. */
	vmc.vmc_launchid = 123;
	assert(vm_register(&env->vmd_ps, &vmc, &vm, 0, 0) == 0);
	assert(vm->vm_params.vmc_launchid == 0);
	return (vm);
}

int
main(void)
{
	struct vmd vmd;
	struct vmd_vm *vm;
	struct vmop_result sent, received;
	struct vmop_create_params duplicate;
	struct vmop_id vid;
	struct imsgbuf tx, rx;
	struct imsg imsg;
	uint64_t old_launchid, new_launchid;
	uint32_t old_vmid;
	int pair[2];

	memset(&vmd, 0, sizeof(vmd));
	env = &vmd;
	privsep_process = PROC_PARENT;
	assert(config_init(env) == 0);
	vm = register_vm("reused");
	assert(vm_newlaunch(vm) == 0);
	old_launchid = vm->vm_params.vmc_launchid;
	old_vmid = vm->vm_vmid;
	assert(old_launchid != 0);
	assert(vm_getbylaunchid(old_vmid, old_launchid) == vm);
	assert(vm_getbylaunchid(old_vmid, 0) == NULL);
	assert(vm_getbylaunchid(0, old_launchid) == NULL);

	/* Queue an old failure, then reset and reuse its public VM id. */
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	assert(imsgbuf_init(&tx, pair[0]) == 0);
	assert(imsgbuf_init(&rx, pair[1]) == 0);
	memset(&sent, 0, sizeof(sent));
	sent.vmr_id = old_vmid;
	sent.vmr_launchid = old_launchid;
	sent.vmr_result = EIO;
	assert(imsg_compose(&tx, IMSG_VMDOP_START_VM_RESPONSE, old_vmid,
	    0, -1, &sent, sizeof(sent)) == 1);
	assert(imsgbuf_flush(&tx) == 0);
	config_purge(env, CONFIG_VMS);
	assert(env->vmd_nvm == 0);
	assert(env->vmd_launchid == old_launchid);
	vm = register_vm("replacement");
	assert(vm->vm_vmid == old_vmid);
	assert(vm_newlaunch(vm) == 0);
	new_launchid = vm->vm_params.vmc_launchid;
	assert(new_launchid > old_launchid);
	assert(imsgbuf_read(&rx) == 1);
	assert(imsgbuf_get(&rx, &imsg) > 0);
	vmop_result_read(&imsg, &received);
	assert(received.vmr_result == EIO);
	assert(received.vmr_launchid == old_launchid);
	assert(vm_getbylaunchid(received.vmr_id,
	    received.vmr_launchid) == NULL);
	assert(vm_getbylaunchid(old_vmid, new_launchid) == vm);
	/* Failed registration must not remove the existing, different launch. */
	memset(&duplicate, 0, sizeof(duplicate));
	strlcpy(duplicate.vmc_name, "replacement", sizeof(duplicate.vmc_name));
	duplicate.vmc_flags = VMOP_CREATE_KERNEL;
	duplicate.vmc_launchid = old_launchid;
	assert(config_getvm(&env->vmd_ps, &imsg, &duplicate) == -1);
	assert(errno == EALREADY);
	assert(vm_getbylaunchid(old_vmid, new_launchid) == vm);
	imsg_free(&imsg);

	/* Stale START success/error and TERMINATE must not alter the replacement. */
	vm->vm_from_config = 1;
	vm->vm_state = VM_STATE_RUNNING;
	vm->vm_pid = 12345;
	replies = 0;
	dispatch(&tx, &rx, IMSG_VMDOP_START_VM_RESPONSE, old_vmid,
	    &sent, sizeof(sent), 0);
	assert(vm->vm_pid == 12345 && vm->vm_state == VM_STATE_RUNNING);
	sent.vmr_result = 0;
	dispatch(&tx, &rx, IMSG_VMDOP_START_VM_RESPONSE, old_vmid,
	    &sent, sizeof(sent), 0);
	dispatch(&tx, &rx, IMSG_VMDOP_TERMINATE_VM_EVENT, old_vmid,
	    &sent, sizeof(sent), 0);
	assert(vm->vm_pid == 12345 && vm->vm_state == VM_STATE_RUNNING);
	assert(replies == 0);

	/* Replies go to this request's peer, not the VM's original starter. */
	memset(&vid, 0, sizeof(vid));
	vid.vid_id = old_vmid;
	vid.vid_launchid = old_launchid; /* control cannot pick the token */
	vm->vm_peerid = 41;
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM, 73, &vid, sizeof(vid), 1);
	assert(reply_proc == PROC_VMM && reply_peerid == 73);
	assert(request.vid_launchid == new_launchid);
	sent.vmr_launchid = new_launchid;
	sent.vmr_result = EIO;
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM_RESPONSE, 73,
	    &sent, sizeof(sent), 0);
	assert(reply_proc == PROC_CONTROL && reply_peerid == 73);
	assert(reply.vmr_result == EIO && vm->vm_state == VM_STATE_RUNNING);
	sent.vmr_result = 0;
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM_RESPONSE, 73,
	    &sent, sizeof(sent), 0);
	assert(vm->vm_state & VM_STATE_PAUSED);
	sent.vmr_launchid = old_launchid;
	dispatch(&tx, &rx, IMSG_VMDOP_UNPAUSE_VM_RESPONSE, 73,
	    &sent, sizeof(sent), 0);
	assert(reply_peerid == 73 && (vm->vm_state & VM_STATE_PAUSED));
	sent.vmr_launchid = new_launchid;
	dispatch(&tx, &rx, IMSG_VMDOP_UNPAUSE_VM_RESPONSE, 73,
	    &sent, sizeof(sent), 0);
	assert(!(vm->vm_state & VM_STATE_PAUSED));
	vm_stop(vm, 0, __func__);
	dispatch(&tx, &rx, IMSG_VMDOP_PAUSE_VM, 73, &vid, sizeof(vid), 1);
	assert(reply_proc == PROC_CONTROL && reply_peerid == 73);
	assert(reply_type == IMSG_VMDOP_PAUSE_VM_RESPONSE);
	assert(reply.vmr_result == ENOENT && reply.vmr_id == old_vmid);
	assert(vm_newlaunch(vm) == 0);
	new_launchid = vm->vm_params.vmc_launchid;
	imsgbuf_clear(&tx);
	imsgbuf_clear(&rx);
	close(pair[0]);
	close(pair[1]);

	/* Restarting a retained configuration invalidates its old replies. */
	vm_stop(vm, 0, __func__);
	assert(vm_getbylaunchid(old_vmid, new_launchid) == NULL);
	assert(vm_newlaunch(vm) == 0);
	assert(vm->vm_params.vmc_launchid > new_launchid);
	vm_stop(vm, 0, __func__);
	env->vmd_launchid = UINT32_MAX;
	assert(vm_newlaunch(vm) == 0);
	assert(vm->vm_params.vmc_launchid == (uint64_t)UINT32_MAX + 1);
	vm_stop(vm, 0, __func__);
	env->vmd_launchid = UINT64_MAX - 1;
	assert(vm_newlaunch(vm) == 0);
	assert(vm_getbylaunchid(old_vmid, UINT64_MAX) == vm);
	vm_stop(vm, 0, __func__);
	errno = 0;
	assert(vm_newlaunch(vm) == -1 && errno == EOVERFLOW);
	assert(env->vmd_launchid == UINT64_MAX);
	assert(vm->vm_params.vmc_launchid == 0);
	config_purge(env, CONFIG_VMS);
	free(env->vmd_vms);
	free(env->vmd_known);
	free(env->vmd_switches);
	return (0);
}
