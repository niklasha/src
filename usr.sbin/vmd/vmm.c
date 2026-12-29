/*	$OpenBSD: vmm.c,v 1.143 2026/09/19 17:21:52 dv Exp $	*/

/*
 * Copyright (c) 2015 Mike Larkin <mlarkin@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <signal.h>

#include <dev/vmm/vmm.h>

#include <net/if.h>

#include <errno.h>
#include <event.h>
#include <fcntl.h>
#include <imsg.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vmd.h"
#include "atomicio.h"
#include "proc.h"

void	vmm_sighdlr(int, short, void *);
int	vmm_start_vm(struct imsg *, uint32_t *, pid_t *);
int	vmm_dispatch_parent(int, struct privsep_proc *, struct imsg *);
void	vmm_run(struct privsep *, struct privsep_proc *, void *);
void	vmm_dispatch_vm(int, short, void *);
static void vmm_reject_vm(struct vmd_vm *, const char *, ...)
	    __attribute__((__format__ (printf, 2, 3)));
void	vmm_vm_timeout(int, short, void *);
int	terminate_vm(struct vmd_vm *);
int	get_info_vm(struct privsep *, struct imsg *);
int	opentap(char *);

int	dev_null = -1;
extern struct vmd *env;

static struct privsep_proc procs[] = {
	{ "parent",	PROC_PARENT,	vmm_dispatch_parent  },
};

void
vmm(struct privsep *ps, struct privsep_proc *p)
{
	proc_run(ps, p, procs, nitems(procs), vmm_run, NULL);
}

void
vmm_run(struct privsep *ps, struct privsep_proc *p, void *arg)
{
	if (config_init(ps->ps_env) == -1)
		fatal("failed to initialize configuration");

	/*
	 * Early-open /dev/null so we can dup2(2) std{in,out,err}
	 * after forking to create child processes.
	 */
	if (!env->vmd_debug) {
		dev_null = open("/dev/null", O_RDWR|O_CLOEXEC, 0);
		if (dev_null == -1)
			fatal("/dev/null");
	}

	/*
	 * We aren't root, so we can't chroot(2). Use unveil(2) instead.
	 */
	if (unveil(env->vmd_execpath, "x") == -1)
		fatal("unveil %s", env->vmd_execpath);
	if (unveil(NULL, NULL) == -1)
		fatal("unveil lock");

	/*
	 * pledge in the vmm process:
	 * stdio - for malloc and basic I/O including events.
	 * vmm - for the vmm ioctls and operations.
	 * proc, exec - for forking and execing new vm's.
	 * ps - for querying VM process memory usage.
	 * sendfd - for sending send/recv fds to vm proc.
	 * recvfd - for disks, interfaces and other fds.
	 */
	if (pledge("stdio vmm sendfd recvfd proc exec ps", NULL) == -1)
		fatal("pledge");

	signal_del(&ps->ps_evsigchld);
	signal_set(&ps->ps_evsigchld, SIGCHLD, vmm_sighdlr, ps);
	signal_add(&ps->ps_evsigchld, NULL);
}

int
vmm_dispatch_parent(int fd, struct privsep_proc *p, struct imsg *imsg)
{
	struct privsep		*ps = p->p_ps;
	int			 res = 0, cmd = IMSG_NONE, verbose;
	struct vmd_vm		*vm = NULL;
	struct vmop_id		 vid;
	struct vmop_result	 vmr;
	struct vmop_create_params vmc;
	struct vmop_start	 vms;
	struct vmop_addr_result  var;
	struct vmop_dev_launch	 vdl;
	uint32_t		 id = 0, vm_id, type;
	uint64_t		 launchid = 0;
	pid_t			 pid, vm_pid = 0;
	unsigned int		 mode, flags;

	pid = imsg_get_pid(imsg);
	type = imsg_get_type(imsg);

	/* Parent uses peer id to communicate vm id. */
	vm_id = imsg_get_id(imsg);

	/* Validate every START fragment before it can alter a registration. */
	switch (type) {
	case IMSG_VMDOP_START_VM_CDROM:
	case IMSG_VMDOP_START_VM_NVRAM:
	case IMSG_VMDOP_START_VM_DISK:
	case IMSG_VMDOP_START_VM_IF:
	case IMSG_VMDOP_START_VM_END:
		if (imsg_get_data(imsg, &vms, sizeof(vms)) == -1)
			fatalx("%s: invalid start fragment", __func__);
		launchid = vms.vms_launchid;
		if (vm_getbylaunchid(vm_id, launchid) == NULL) {
			close_fd(imsg_get_fd(imsg));
			res = ENOENT;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
			goto respond;
		}
		break;
	}

	switch (type) {
	case IMSG_VMDOP_START_VM_REQUEST:
		vmop_create_params_read(imsg, &vmc);
		launchid = vmc.vmc_launchid;
		if (launchid == 0)
			fatalx("%s: missing launch identity", __func__);
		res = config_getvm(ps, imsg, &vmc);
		if (res == -1) {
			res = errno;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
		}
		break;
	case IMSG_VMDOP_START_VM_CDROM:
		res = config_getcdrom(ps, imsg);
		if (res == -1) {
			res = errno;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
		}
		break;
	case IMSG_VMDOP_START_VM_NVRAM:
		res = config_getnvram(ps, imsg);
		if (res == -1) {
			res = errno;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
		}
		break;
	case IMSG_VMDOP_START_VM_DISK:
		res = config_getdisk(ps, imsg, vms.vms_index);
		if (res == -1) {
			res = errno;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
		}
		break;
	case IMSG_VMDOP_START_VM_IF:
		res = config_getif(ps, imsg, vms.vms_index);
		if (res == -1) {
			res = errno;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
		}
		break;
	case IMSG_VMDOP_START_VM_END:
		res = vmm_start_vm(imsg, &id, &vm_pid);
		cmd = IMSG_VMDOP_START_VM_RESPONSE;
		break;
	case IMSG_VMDOP_TERMINATE_VM_REQUEST:
		vmop_id_read(imsg, &vid);
		id = vid.vid_id;
		launchid = vid.vid_launchid;
		flags = vid.vid_flags;

		DPRINTF("%s: recv'ed TERMINATE_VM for %d", __func__, id);

		cmd = IMSG_VMDOP_TERMINATE_VM_RESPONSE;

		if (id == 0) {
			res = ENOENT;
		} else if ((vm = vm_getbylaunchid(id, launchid)) != NULL) {
			if (flags & VMOP_FORCE) {
				vm->vm_state |= VM_STATE_SHUTDOWN;
				res = terminate_vm(vm);
			} else if (!(vm->vm_state & VM_STATE_SHUTDOWN)) {
				log_debug("%s: sending shutdown request"
				    " to vm %d", __func__, id);

				/*
				 * Request reboot but mark the VM as shutting
				 * down. This way we can terminate the VM after
				 * the triple fault instead of reboot and
				 * avoid being stuck in the ACPI-less powerdown
				 * ("press any key to reboot") of the VM.
				 */
				vm->vm_state |= VM_STATE_SHUTDOWN;
				if (imsg_compose_event(&vm->vm_iev,
				    IMSG_VMDOP_VM_REBOOT,
				    0, 0, -1, NULL, 0) == -1)
					res = errno;
				else
					res = 0;
			} else {
				/*
				 * VM is currently being shutdown.
				 * Check to see if the VM process is still
				 * active.  If not, return VMD_VM_STOP_INVALID.
				 */
				if (kill(vm->vm_pid, 0) == -1 && errno == ESRCH) {
					log_debug("%s: no vm running anymore",
					    __func__);
					res = VMD_VM_STOP_INVALID;
				}
			}
		} else {
			/* VM doesn't exist, cannot stop vm */
			log_debug("%s: cannot stop vm that is not running",
			    __func__);
			res = VMD_VM_STOP_INVALID;
		}
		break;
	case IMSG_VMDOP_GET_INFO_VM_REQUEST:
		res = get_info_vm(ps, imsg);
		cmd = IMSG_VMDOP_GET_INFO_VM_END_DATA;
		break;
	case IMSG_VMDOP_CONFIG:
		config_getconfig(env, imsg);
		break;
	case IMSG_CTL_RESET:
		mode = imsg_uint_read(imsg);
		if (mode & CONFIG_VMS) {
			/* Terminate and remove all VMs */
			vmm_shutdown();
			mode &= ~CONFIG_VMS;
		}
		config_purge(env, mode);
		break;
	case IMSG_CTL_VERBOSE:
		verbose = imsg_int_read(imsg);
		log_setverbose(verbose);
		env->vmd_verbose = verbose;
		/* Forward message to each VM process */
		TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
			imsg_compose_event(&vm->vm_iev, type, -1, pid, -1,
			    &verbose, sizeof(verbose));
		}
		break;
	case IMSG_VMDOP_PAUSE_VM:
		vmop_id_read(imsg, &vid);
		id = vid.vid_id;
		launchid = vid.vid_launchid;
		if ((vm = vm_getbylaunchid(id, launchid)) == NULL) {
			res = ENOENT;
			cmd = IMSG_VMDOP_PAUSE_VM_RESPONSE;
			break;
		}
		if (vmm_pause(vm, type, vm_id, pid, &vid) == -1) {
			res = errno;
			cmd = IMSG_VMDOP_PAUSE_VM_RESPONSE;
		}
		break;
	case IMSG_VMDOP_UNPAUSE_VM:
		vmop_id_read(imsg, &vid);
		id = vid.vid_id;
		launchid = vid.vid_launchid;
		if ((vm = vm_getbylaunchid(id, launchid)) == NULL) {
			res = ENOENT;
			cmd = IMSG_VMDOP_UNPAUSE_VM_RESPONSE;
			break;
		}
		if (vmm_pause(vm, type, vm_id, pid, &vid) == -1) {
			res = errno;
			cmd = IMSG_VMDOP_UNPAUSE_VM_RESPONSE;
		}
		break;
	case IMSG_VMDOP_PRIV_GET_ADDR_RESPONSE:
		vmop_addr_result_read(imsg, &var);
		if ((vm = vm_getbylaunchid(var.var_vmid,
		    var.var_launchid)) == NULL) {
			res = ENOENT;
			break;
		}
		/* Forward hardware address details to the guest vm */
		imsg_compose_event(&vm->vm_iev, type, -1, pid,
		    imsg_get_fd(imsg), &var, sizeof(var));
		break;
	case IMSG_VMDOP_RECEIVE_VMM_FD:
		if (env->vmd_vmm_fd != -1)
			fatalx("already received vmm fd");
		env->vmd_vmm_fd = imsg_get_fd(imsg);
		break;
	case IMSG_VMDOP_RECEIVE_PSP_FD:
		if (env->vmd_psp_fd != -1)
			fatalx("already received psp fd");
		env->vmd_psp_fd = imsg_get_fd(imsg);
		break;
	case IMSG_VMDOP_DEV_LAUNCH_RESPONSE:
		/*
		 * M3b Phase B: PROC_PARENT reports the result of forking+exec'ing
		 * the transparent viofs.  Forward it DOWN to the requesting VM
		 * child, which is blocked in virtio_dev_launch_await_parent().
		 * The VM is identified by peerid == vm_vmid; no fd is attached.
		 */
		if (imsg_get_data(imsg, &vdl, sizeof(vdl))) {
			log_warnx("%s: malformed dev launch response", __func__);
			break;
		}
		if ((vm = vm_getbylaunchid(vm_id, vdl.vdl_launchid)) == NULL) {
			log_warnx("%s: dev launch response for unknown vmid %u",
			    __func__, vm_id);
			break;
		}
		if (imsg_compose_event(&vm->vm_iev,
		    IMSG_VMDOP_DEV_LAUNCH_RESPONSE, vm_id, pid, -1,
		    &vdl, sizeof(vdl)) == -1)
			return (-1);
		break;
	default:
		return (-1);
	}

 respond:
	switch (cmd) {
	case 0:
		break;
	case IMSG_VMDOP_START_VM_RESPONSE:
		if (res != 0) {
			/* Remove local reference if it exists */
			if ((vm = vm_getbylaunchid(vm_id, launchid)) != NULL) {
				log_debug("%s: removing vm, START_VM_RESPONSE",
				    __func__);
				vm_remove(vm, __func__);
			}
		}
		if (id == 0)
			id = vm_id;
		/* FALLTHROUGH */
	case IMSG_VMDOP_PAUSE_VM_RESPONSE:
	case IMSG_VMDOP_UNPAUSE_VM_RESPONSE:
	case IMSG_VMDOP_TERMINATE_VM_RESPONSE:
		memset(&vmr, 0, sizeof(vmr));
		vmr.vmr_result = res;
		vmr.vmr_launchid = launchid;
		vmr.vmr_id = id;
		vmr.vmr_pid = vm_pid;
		if (proc_compose_imsg(ps, PROC_PARENT, cmd, vm_id, -1, &vmr,
		    sizeof(vmr)) == -1)
			return (-1);
		break;
	default:
		if (proc_compose_imsg(ps, PROC_PARENT, cmd, vm_id, -1, &res,
		    sizeof(res)) == -1)
			return (-1);
		break;
	}

	return (0);
}

void
vmm_sighdlr(int sig, short event, void *arg)
{
	struct privsep *ps = arg;
	int status, ret;
	pid_t pid;
	struct vmop_result vmr;
	struct vmop_dev_launch vdl;
	struct vmd_vm *vm;

	log_debug("%s: handling signal %d", __func__, sig);
	switch (sig) {
	case SIGCHLD:
		do {
			pid = waitpid(-1, &status, WNOHANG);
			if (pid <= 0)
				continue;
			ret = 0;

			if (WIFEXITED(status) || WIFSIGNALED(status)) {
				vm = vm_getbypid(pid);
				if (vm == NULL) {
					/*
					 * If the VM is gone already, it
					 * got terminated via a
					 * IMSG_VMDOP_TERMINATE_VM_REQUEST.
					 */
					continue;
				}

				if (WIFEXITED(status))
					ret = WEXITSTATUS(status);
				else if (WIFSIGNALED(status))
					ret = EIO;

				/* Don't reboot on pending shutdown */
				if (ret == EAGAIN &&
				    (vm->vm_state & VM_STATE_SHUTDOWN))
					ret = 0;

				log_debug("%s: vm %s exited (id %d)",
				    __func__, vm->vm_params.vmc_name,
				    vm->vm_vmid);

				memset(&vmr, 0, sizeof(vmr));
				vmr.vmr_result = ret;
				vmr.vmr_id = vm->vm_vmid;
				vmr.vmr_launchid = vm->vm_params.vmc_launchid;
				if (proc_compose_imsg(ps, PROC_PARENT,
				    IMSG_VMDOP_TERMINATE_VM_EVENT,
				    vm->vm_peerid, -1, &vmr, sizeof(vmr)) == -1)
					log_warnx("could not signal "
					    "termination of VM %u to "
					    "parent", vm->vm_vmid);
				event_del(&vm->vm_timeout_ev);
				vmm_pause_done(vm, EIO);

				/*
				 * M3b Phase B: a transparent viofs for this VM
				 * (if any) was fork+exec'd by PROC_PARENT, not by
				 * the now-dead VM process.  Tell PARENT the VM is
				 * gone so it can reap that orphaned root device.
				 * Keyed by vmid (peerid + payload); harmless if
				 * the VM had no PARENT-launched device.
				 */
				memset(&vdl, 0, sizeof(vdl));
				vdl.vdl_vmid = vm->vm_vmid;
				vdl.vdl_launchid = vm->vm_params.vmc_launchid;
				if (proc_compose_imsg(ps, PROC_PARENT,
				    IMSG_VMDOP_DEV_REAP_REQUEST,
				    vm->vm_vmid, -1, &vdl, sizeof(vdl)) == -1)
					log_warnx("%s: could not request dev "
					    "reap for VM %u", __func__,
					    vm->vm_vmid);

				vm_remove(vm, __func__);
			} else
				fatalx("unexpected cause of SIGCHLD");
		} while (pid > 0 || (pid == -1 && errno == EINTR));
		break;
	default:
		fatalx("unexpected signal");
	}
}

/*
 * vmm_shutdown
 *
 * Terminate VMs on shutdown to avoid "zombie VM" processes.
 */
void
vmm_shutdown(void)
{
	struct vmd_vm *vm, *vm_next;

	TAILQ_FOREACH_SAFE(vm, env->vmd_vms, vm_entry, vm_next) {
		/* XXX suspend or request graceful shutdown */
		if (vm->vm_pid > 0)
			kill(vm->vm_pid, SIGKILL);
		event_del(&vm->vm_timeout_ev);
		vmm_pause_done(vm, EIO);
		vm_remove(vm, __func__);
	}
}

/*
 * vmm_pipe
 *
 * Create a new imsg control channel between vmm parent and a VM
 * (can be called on both sides).
 */
int
vmm_pipe(struct vmd_vm *vm, int fd, void (*cb)(int, short, void *))
{
	struct imsgev	*iev = &vm->vm_iev;

	/*
	 * Set to close-on-exec as vmm_pipe is used after fork+exec to
	 * establish async ipc between vm and vmd's vmm process. This
	 * prevents future vm processes or virtio subprocesses from
	 * inheriting this control channel.
	 */
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) {
		log_warn("failed to set close-on-exec for vmm ipc channel");
		return (-1);
	}

	if (imsgbuf_init(&iev->ibuf, fd) == -1) {
		log_warn("failed to init imsgbuf");
		return (-1);
	}
	imsgbuf_allow_fdpass(&iev->ibuf);
	iev->handler = cb;
	iev->data = vm;
	imsg_event_add(iev);

	return (0);
}

/*
 * vmm_dispatch_vm
 *
 * imsg callback for messages that are received from a VM child process.
 */
void
vmm_dispatch_vm(int fd, short event, void *arg)
{
	struct vmd_vm		*vm = arg;
	struct vmop_dev_launch	 vdl;
	struct imsgev		*iev = &vm->vm_iev;
	struct imsgbuf		*ibuf = &iev->ibuf;
	struct imsg		 imsg;
	int			 n;
	unsigned int		 i;
	uint32_t		 type;

	/* A later imsg_compose_event() re-arms what vmm_reject_vm() ended. */
	if (vm->vm_state & VM_STATE_REJECTED) {
		event_del(&iev->ev);
		return;
	}

	if (event & EV_READ) {
		if ((n = imsgbuf_read(ibuf)) == -1) {
			/*
			 * ERANGE is an imsg header with a length out of
			 * bounds, EPERM a descriptor the kernel would not
			 * pass on: both are what the VM sent.  Any other
			 * error is not the VM's doing.
			 */
			if (errno != ERANGE && errno != EPERM)
				fatal("%s: imsgbuf_read", __func__);
			vmm_reject_vm(vm, "cannot read imsg: %s",
			    strerror(errno));
			return;
		}
		if (n == 0) {
			/* This pipe is dead, so remove the event handler */
			event_del(&iev->ev);
			return;
		}
	}

	if (event & EV_WRITE) {
		if (imsgbuf_write(ibuf) == -1) {
			if (errno == EPIPE) {
				/* This pipe is dead, remove the handler */
				event_del(&iev->ev);
				return;
			}
			fatal("%s: imsgbuf_write fd %d", __func__, ibuf->fd);
		}
	}

	for (;;) {
		if ((n = imsgbuf_get(ibuf, &imsg)) == -1) {
			vmm_reject_vm(vm, "cannot parse imsg: %s",
			    strerror(errno));
			return;
		}
		if (n == 0)
			break;

		type = imsg_get_type(&imsg);
		switch (type) {
		case IMSG_VMDOP_VM_SHUTDOWN:
			vm->vm_state |= VM_STATE_SHUTDOWN;
			break;
		case IMSG_VMDOP_VM_REBOOT:
			vm->vm_state &= ~VM_STATE_SHUTDOWN;
			break;
		case IMSG_VMDOP_PAUSE_VM_RESPONSE:
		case IMSG_VMDOP_UNPAUSE_VM_RESPONSE:
			if (vmm_pause_reply(vm, &imsg) == -1)
				goto reject;
			break;

		case IMSG_VMDOP_DEV_LAUNCH_REQUEST:
		case IMSG_VMDOP_DEV_LAUNCH_FD_ASYNC:
			/*
			 * M3b remediation: the VM child asks the root side to
			 * launch its transparent viofs.  STAMP the authenticated
			 * vm->vm_vmid as the relayed peerid (do NOT preserve the
			 * VM-chosen one): PROC_PARENT keys re-derivation, the
			 * pending entry, and the response on it, so one VM can
			 * neither impersonate nor misroute a launch to another.
			 * The attached device-end socketpair fd rides along.
			 */
			if (imsg_get_data(&imsg, &vdl, sizeof(vdl)) == -1)
				goto reject;
			vdl.vdl_vmname[sizeof(vdl.vdl_vmname) - 1] = '\0';
			vdl.vdl_vmid = vm->vm_vmid;
			vdl.vdl_launchid = vm->vm_params.vmc_launchid;
			for (i = 0; i < nitems(procs); i++) {
				if (procs[i].p_id == PROC_PARENT) {
					proc_compose_imsg(procs[i].p_ps,
					    PROC_PARENT, type, vm->vm_vmid,
					    imsg_get_fd(&imsg), &vdl, sizeof(vdl));
					break;
				}
			}
			break;

		default:
			goto reject;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
	return;

 reject:
	vmm_reject_vm(vm, "invalid imsg %u with %zu bytes", type,
	    imsg_get_len(&imsg));
	imsg_free(&imsg);
}

/*
 * The VM process sent what vmm cannot use.  That is the VM's failure, not
 * vmm's: log it, stop reading the channel, answer a pending pause request
 * and terminate the VM as a forced stop does.  vmm_sighdlr() then reports
 * its exit to the parent and removes it, as for any other exit.
 */
static void
vmm_reject_vm(struct vmd_vm *vm, const char *fmt, ...)
{
	char	 why[128];
	va_list	 ap;

	va_start(ap, fmt);
	(void)vsnprintf(why, sizeof(why), fmt, ap);
	va_end(ap);
	log_warnx("vm %s (id %u): %s, terminating it",
	    vm->vm_params.vmc_name, vm->vm_vmid, why);

	vm->vm_state |= VM_STATE_REJECTED | VM_STATE_SHUTDOWN;
	event_del(&vm->vm_iev.ev);
	vmm_pause_done(vm, EIO);
	(void)terminate_vm(vm);
}

/*
 * The VM child may echo arbitrary peer ids. Keep the control requester only
 * in VMM and accept one expected reply; concurrent operations get EBUSY.
 */
int
vmm_pause(struct vmd_vm *vm, uint32_t type, uint32_t peerid, pid_t pid,
    struct vmop_id *vid)
{
	uint32_t response;

	if (type == IMSG_VMDOP_PAUSE_VM)
		response = IMSG_VMDOP_PAUSE_VM_RESPONSE;
	else if (type == IMSG_VMDOP_UNPAUSE_VM)
		response = IMSG_VMDOP_UNPAUSE_VM_RESPONSE;
	else {
		errno = EINVAL;
		return (-1);
	}
	if (vm->vm_pause_response != 0) {
		errno = EBUSY;
		return (-1);
	}
	if (imsg_compose_event(&vm->vm_iev, type, 0, pid, -1,
	    vid, sizeof(*vid)) == -1)
		return (-1);
	vm->vm_pause_peerid = peerid;
	vm->vm_pause_response = response;
	return (0);
}

/* Returns -1 if the expected reply is malformed; others are ignored. */
int
vmm_pause_reply(struct vmd_vm *vm, struct imsg *imsg)
{
	struct vmop_result vmr;

	if (vm->vm_pause_response == 0 ||
	    imsg_get_type(imsg) != vm->vm_pause_response)
		return (0);
	if (imsg_get_data(imsg, &vmr, sizeof(vmr)) == -1)
		return (-1);
	vmm_pause_done(vm, vmr.vmr_result);
	return (0);
}

/* Also complete pending requests when their VM exits or is reset. */
void
vmm_pause_done(struct vmd_vm *vm, int result)
{
	struct vmop_result vmr;
	uint32_t type, peerid;

	if ((type = vm->vm_pause_response) == 0)
		return;
	peerid = vm->vm_pause_peerid;
	vm->vm_pause_response = 0;
	vm->vm_pause_peerid = 0;
	memset(&vmr, 0, sizeof(vmr));
	vmr.vmr_id = vm->vm_vmid;
	vmr.vmr_launchid = vm->vm_params.vmc_launchid;
	vmr.vmr_result = result;
	if (proc_compose_imsg(&env->vmd_ps, PROC_PARENT, type, peerid, -1,
	    &vmr, sizeof(vmr)) == -1)
		log_warn("%s: cannot complete pause request", __func__);
}

int
terminate_vm(struct vmd_vm *vm)
{
	struct timeval tv;

	if (vm->vm_pid <= 0)
		return (EINVAL);

	/* Force the vm process out of its event loop. */
	if (kill(vm->vm_pid, SIGTERM) == -1) {
		log_warn("failed to signal termination to vm for pid %u",
		    vm->vm_pid);
		return (errno);
	}

	/* Give it 10 seconds to exit before trying to kill. */
	timerclear(&tv);
	tv.tv_sec = 10;
	evtimer_del(&vm->vm_timeout_ev);
	evtimer_set(&vm->vm_timeout_ev, vmm_vm_timeout, vm);

	if (evtimer_add(&vm->vm_timeout_ev, &tv) == -1) {
		log_warn("failed to schedule timeout for vm %u", vm->vm_vmid);
		if (kill(vm->vm_pid, SIGKILL) == -1)
			return (errno);
	}

	return (0);
}

/*
 * opentap
 *
 * Opens the next available tap device, up to MAX_TAP.
 *
 * Parameters
 *  ifname: a buffer of at least IF_NAMESIZE bytes.
 *
 * Returns a file descriptor to the tap node opened or -1 if no tap devices were
 * available, setting errno to the open(2) error.
 */
int
opentap(char *ifname)
{
	int err = 0, i, fd;
	char path[PATH_MAX];

	for (i = 0; i < MAX_TAP; i++) {
		snprintf(path, PATH_MAX, "/dev/tap%d", i);

		errno = 0;
		fd = open(path, O_RDWR | O_NONBLOCK);
		if (fd != -1)
			break;
		err = errno;
		if (err == EBUSY) {
			/* Busy...try next tap. */
			continue;
		} else if (err == ENOENT) {
			/* Ran out of /dev/tap* special files. */
			break;
		} else {
			log_warn("%s: unexpected error", __func__);
			break;
		}
	}

	/* Record the last opened tap device. */
	snprintf(ifname, IF_NAMESIZE, "tap%d", i);

	if (err)
		errno = err;
	return (fd);
}

/*
 * vmm_start_vm
 *
 * Prepares and fork+execs a new VM process.
 *
 * Parameters:
 *  imsg: The VM data structure that is including the VM create parameters.
 *  id: Returns the vmd(8) VM identifier.
 *  pid: Returns the VM pid to the parent.
 *
 * Return values:
 *  0: success
 *  !0: failure - typically an errno indicating the source of the failure
 */
int
vmm_start_vm(struct imsg *imsg, uint32_t *id, pid_t *pid)
{
	struct vmd_vm		*vm, vm_copy;
	char			*nargv[12], num[32], vmm_fd[32], psp_fd[32];
	char			 size[32];
	int			 ret = EINVAL;
	int			 fds[2] = { -1, -1 };
	pid_t			 vm_pid;
	size_t			 i, j, sz;
	uint32_t		 peer_id;

	peer_id = imsg_get_id(imsg);
	if ((vm = vm_getbyvmid(peer_id)) == NULL) {
		log_warnx("%s: can't find vm", __func__);
		return (ENOENT);
	}

	if ((vm->vm_tty = imsg_get_fd(imsg)) == -1) {
		log_warnx("%s: can't get tty", __func__);
		goto err;
	}

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, PF_UNSPEC, fds)
	    == -1)
		fatal("socketpair");

	/* Start child vmd for this VM (fork, chroot, drop privs) */
	vm_pid = fork();
	if (vm_pid == -1) {
		log_warn("%s: start child failed", __func__);
		close_fd(fds[1]);
		ret = EIO;
		goto err;
	}

	if (vm_pid > 0) {
		/* Parent */
		vm->vm_pid = vm_pid;
		close_fd(fds[1]);

		/* Send the details over the pipe to the child. */
		memcpy(&vm_copy, vm, sizeof(vm_copy));
		vm_copy.vm_kernel_path = NULL;
		vm_copy.vm_nvram_path = NULL;
		bzero(&vm_copy.vm_entry, sizeof(vm_copy.vm_entry));
		bzero(&vm_copy.vm_iev, sizeof(vm_copy.vm_iev));
		for (i = 0; i < nitems(vm_copy.vm_ifs); i++) {
			vm_copy.vm_ifs[i].vif_name = NULL;
			vm_copy.vm_ifs[i].vif_switch = NULL;
			vm_copy.vm_ifs[i].vif_group = NULL;
			bzero(&vm_copy.vm_ifs[i].vif_entry,
			    sizeof(vm_copy.vm_ifs[i].vif_entry));
		}
		sz = atomicio(vwrite, fds[0], &vm_copy, sizeof(vm_copy));
		if (sz != sizeof(vm_copy)) {
			log_warnx("%s: failed to send config for vm '%s'",
			    __func__, vm->vm_params.vmc_name);
			ret = EIO;
			/* Defer error handling until after fd closing. */
		}

		/* As the parent/vmm process, we no longer need these fds. */
		for (i = 0 ; i < vm->vm_params.vmc_ndisks; i++) {
			for (j = 0; j < VM_MAX_BASE_PER_DISK; j++) {
				if (close_fd(vm->vm_disks[i][j]) == 0)
				    vm->vm_disks[i][j] = -1;
			}
		}
		for (i = 0 ; i < vm->vm_params.vmc_nnics; i++) {
			if (close_fd(vm->vm_ifs[i].vif_fd) == 0)
			    vm->vm_ifs[i].vif_fd = -1;
		}
		if (close_fd(vm->vm_kernel) == 0)
			vm->vm_kernel = -1;
		if (close_fd(vm->vm_cdrom) == 0)
			vm->vm_cdrom = -1;
		if (close_fd(vm->vm_nvram) == 0)
			vm->vm_nvram = -1;
		if (close_fd(vm->vm_tty) == 0)
			vm->vm_tty = -1;

		/* Deferred error handling from sending the vm struct. */
		if (ret == EIO)
			goto err;

		/* Send the current local prefix configuration. */
		sz = atomicio(vwrite, fds[0], &env->vmd_cfg.cfg_localprefix,
		    sizeof(env->vmd_cfg.cfg_localprefix));
		if (sz != sizeof(env->vmd_cfg.cfg_localprefix)) {
			log_warnx("%s: failed to send local prefix for vm '%s'",
			    __func__, vm->vm_params.vmc_name);
			ret = EIO;
			goto err;
		}

		/* Read back the VM start status from the child. */
		sz = atomicio(read, fds[0], &ret, sizeof(ret));
		if (sz != sizeof(ret)) {
			log_debug("%s: failed to receive vm start status from vm %s",
			    __func__, vm->vm_params.vmc_name);
			ret = EIO;
			goto err;
		}

		if (ret != 0)
			goto err;

		*id = vm->vm_vmid;
		*pid = vm->vm_pid;

		/* Wire up our pipe into the event handling. */
		if (vmm_pipe(vm, fds[0], vmm_dispatch_vm) == -1)
			fatal("setup vm pipe");
	} else {
		/* Child. Create a new session. */
		if (setsid() == -1)
			fatal("setsid");

		close_fd(fds[0]);
		close_fd(PROC_PARENT_SOCK_FILENO);

		/* Detach from terminal. */
		if (!env->vmd_debug) {
			dup2(dev_null, STDIN_FILENO);
			dup2(dev_null, STDOUT_FILENO);
			dup2(dev_null, STDERR_FILENO);
			if (dev_null > 2)
				close(dev_null);
		}

		if (env->vmd_vmm_fd > 0)
			fcntl(env->vmd_vmm_fd, F_SETFD, 0); /* /dev/vmm fd */
		if (env->vmd_psp_fd > 0)
			fcntl(env->vmd_psp_fd, F_SETFD, 0); /* psp device fd */

		/*
		 * Prepare our new argv for execvp(2) with the fd of our open
		 * pipe to the parent/vmm process as an argument.
		 */
		memset(num, 0, sizeof(num));
		snprintf(num, sizeof(num), "%d", fds[1]);
		memset(vmm_fd, 0, sizeof(vmm_fd));
		snprintf(vmm_fd, sizeof(vmm_fd), "%d", env->vmd_vmm_fd);
		memset(psp_fd, 0, sizeof(psp_fd));
		snprintf(psp_fd, sizeof(psp_fd), "%d", env->vmd_psp_fd);
		snprintf(size, sizeof(size), "%zu", sizeof(vm_copy));

		i = 0;
		nargv[i++] = env->vmd_execpath;
		nargv[i++] = "-V";
		nargv[i++] = num;
		nargv[i++] = "-i";
		nargv[i++] = vmm_fd;
		nargv[i++] = "-j";
		nargv[i++] = psp_fd;
		nargv[i++] = "-s";
		nargv[i++] = size;
		if (env->vmd_debug)
			nargv[i++] = "-d";
		if (env->vmd_verbose == 1)
			nargv[i++] = "-v";
		else if (env->vmd_verbose > 1)
			nargv[i++] = "-vv";
		nargv[i++] = NULL;
		if (i > sizeof(nargv) / sizeof(nargv[0]))
			fatalx("%s: nargv overflow", __func__);

		/* Control resumes in vmd main(). */
		execv(nargv[0], nargv);

		ret = errno;
		log_warn("execvp %s", nargv[0]);
		_exit(ret);
		/* NOTREACHED */
	}

	return (0);

 err:
	/* Our end of the pipe has no owner before vmm_pipe() takes it. */
	close_fd(fds[0]);
	if (!vm->vm_from_config)
		vm_remove(vm, __func__);

	return (ret);
}

/*
 * get_info_vm
 *
 * Returns a list of running VMs known to this vmd(8) instance.
 *
 * Parameters:
 *  ps: the privsep context.
 *  imsg: the received imsg including the peer id.
 *
 * Return values:
 *  0: success
 *  !0: failure (EIO or an error code from sysctl(2))
 */
int
get_info_vm(struct privsep *ps, struct imsg *imsg)
{
	struct kinfo_proc kp;
	struct vmop_info_result vir;
	struct vmd_vm *vm;
	int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, 0,
	    sizeof(kp), 1 };
	size_t len, pagesize;
	uint32_t peer_id;

	peer_id = imsg_get_id(imsg);
	pagesize = getpagesize();
	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		if (vm->vm_pid <= 0)
			continue;

		mib[3] = vm->vm_pid;
		len = sizeof(kp);
		if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) == -1)
			return (errno);
		if (len == 0)
			continue;
		if (len != sizeof(kp))
			return (EIO);

		memset(&vir, 0, sizeof(vir));
		vir.vir_memory_size = vm->vm_params.vmc_memranges[0].vmr_size;
		/* RSS includes the VM process itself as well as guest memory. */
		vir.vir_used_size = (size_t)kp.p_vm_rssize * pagesize;
		vir.vir_ncpus = vm->vm_params.vmc_ncpus;
		vir.vir_creator_pid = vm->vm_pid;
		vir.vir_id = vm->vm_vmid;
		vir.vir_launchid = vm->vm_params.vmc_launchid;
		strlcpy(vir.vir_name, vm->vm_params.vmc_name, sizeof(vir.vir_name));

		if (proc_compose_imsg(ps, PROC_PARENT,
		    IMSG_VMDOP_GET_INFO_VM_DATA, peer_id, -1,
		    &vir, sizeof(vir)) == -1)
			return (EIO);
	}

	return (0);
}

void
vmm_vm_timeout(int fd, short event, void *arg)
{
	struct vmd_vm *vm = (struct vmd_vm *)arg;

	if (vm->vm_pid <= 0)
		fatalx("%s: invalid pid %u", __func__, vm->vm_pid);

	if (kill(vm->vm_pid, SIGKILL) == -1)
		log_warn("failed to kill vm %u", vm->vm_vmid);
	else
		log_warn("force killed vm %u", vm->vm_vmid);
}
