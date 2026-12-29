/*	$OpenBSD: vmd.c,v 1.185 2026/09/19 17:21:52 dv Exp $	*/

/*
 * Copyright (c) 2015 Reyk Floeter <reyk@openbsd.org>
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
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/tty.h>
#include <sys/ttycom.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <event.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <syslog.h>
#include <unistd.h>
#include <util.h>
#include <ctype.h>
#include <grp.h>

#include <dev/vmm/vmm.h>

#include "proc.h"
#include "vmd.h"

__dead void usage(void);

int	 main(int, char **);
int	 vmd_configure(void);
void	 vmd_sighdlr(int sig, short event, void *arg);
void	 vmd_shutdown(void);
int	 vmd_dispatch_control(int, struct privsep_proc *, struct imsg *);
int	 vmd_dispatch_vmm(int, struct privsep_proc *, struct imsg *);
int	 vmd_dispatch_agentx(int, struct privsep_proc *, struct imsg *);
int	 vmd_dispatch_priv(int, struct privsep_proc *, struct imsg *);
int	 vmd_dispatch_viofs(int, struct privsep_proc *, struct imsg *);

int	 vm_instance(struct privsep *, struct vmd_vm **,
	    struct vmop_create_params *, uid_t);
int	 vm_checkinsflag(struct vmop_create_params *, unsigned int, uid_t);
int	 vm_claimid(const char *, int, uint32_t *);
void	 start_vm_batch(int, short, void*);

static inline void vm_terminate(struct vmd_vm *, const char *);
static void vm_restart(struct privsep *, struct vmd_vm *);
static const char *vm_start_errstr(int);
static void vmd_stop_vms(int);
static void vmd_stop_vm(struct vmd_vm *);
static void vmd_stop_check(void);
static void vmd_stop_timeout(int, short, void *);

/*
 * M3b: the dedicated root launcher PROC_VIOFS.  PROC_PARENT no longer
 * fork+execs devices: it authenticates the vmid and re-derives the TRUSTED
 * share policy from config, then relays the launch to PROC_VIOFS, the ONLY
 * process that fork+execs the transparent (root) viofs.  parent_launch_viofs()
 * and the pending/track/reap/sighdlr helpers below run in PROC_VIOFS.
 */
void		 viofs_proc(struct privsep *, struct privsep_proc *);
void		 viofs_run(struct privsep *, struct privsep_proc *, void *);
void		 viofs_shutdown(void);
int		 viofs_dispatch_parent(int, struct privsep_proc *,
		    struct imsg *);
static pid_t	 parent_launch_viofs(struct vmop_dev_launch *, int, int,
		    int *);
static int	 parent_dev_track(uint32_t, uint64_t, pid_t);
static void	 parent_dev_untrack_pid(pid_t);
static void	 parent_dev_reap_vmid(uint32_t, uint64_t);
static struct dev_launch_pending *
		 dev_launch_find(uint32_t, uint64_t);
static void	 parent_sighdlr(int, short, void *);

struct vmd	*env;

static struct privsep_proc procs[] = {
	/* Keep "priv" on top as procs[0] */
	{ "priv",	PROC_PRIV,	vmd_dispatch_priv, priv },
	{ "control",	PROC_CONTROL,	vmd_dispatch_control, control },
	{ "vmm",	PROC_VMM,	vmd_dispatch_vmm, vmm,
	  vmm_shutdown, "/" },
	{ "agentx", 	PROC_AGENTX,	vmd_dispatch_agentx, vm_agentx,
	  vm_agentx_shutdown, "/" },
	{ "viofs",	PROC_VIOFS,	vmd_dispatch_viofs, viofs_proc,
	  viofs_shutdown, "/" }
};

/* PROC_VIOFS talks only to PROC_PARENT (which relays to/from PROC_VMM). */
static struct privsep_proc viofs_peers[] = {
	{ "parent",	PROC_PARENT,	viofs_dispatch_parent }
};

enum privsep_procid privsep_process;

struct event staggered_start_timer;

/*
 * The first SIGTERM or SIGINT stops vmd gracefully: every running vm is
 * asked to shut down, as by "vmctl stop", and vmd exits once all of them
 * have stopped.  The vm process gives a guest VMMCI_TIMEOUT_SHORT (3 s)
 * to acknowledge and then VMMCI_TIMEOUT_LONG (120 s) to stop before it
 * powers the guest off; vmd forces whatever is left after
 * VMD_STOP_TIMEOUT, or at once at a second signal.  rc.d/vmd waits a
 * little longer than that before it kills vmd.
 */
#define VMD_STOP_TIMEOUT	130
static int		 vmd_stopping;
static struct event	 vmd_stop_timer;

/* For the privileged process */
static struct privsep_proc *proc_priv = &procs[0];
static struct passwd proc_privpw;
/* M3b: the viofs launcher stays root (all-zero pw), chroot "/" (procs[]). */
static struct privsep_proc *proc_viofs = &procs[4];
static struct passwd proc_viofspw;
static const uint8_t zero_mac[ETHER_ADDR_LEN];

/*
 * M3b Phase B PROC_PARENT bookkeeping.
 *
 * A transparent-viofs launch arrives as TWO consecutive single-fd imsgs
 * (REQUEST carries sync_fds[1] + the vmop_dev_launch payload, FD_ASYNC carries
 * async_fds[1]).  PARENT must hold the first fd until the second arrives.  The
 * pending list, keyed by vmid (imsg peerid), bridges that gap; VMs can start
 * concurrently so a list (not a single slot) is required.
 */
struct dev_launch_pending {
	uint32_t			 vmid;
	struct vmop_dev_launch		 vdl;
	int				 sync_fd;
	int				 async_fd;
	SLIST_ENTRY(dev_launch_pending)	 entry;
};
static SLIST_HEAD(, dev_launch_pending) dev_launch_pending =
    SLIST_HEAD_INITIALIZER(dev_launch_pending);

/* M3b: bound concurrent transparent-viofs launches in flight (anti-DoS, H2). */
#define DEV_LAUNCH_PENDING_MAX	64

/*
 * Once launched, the device pid is tracked here so the PARENT SIGCHLD reaper
 * can recognise (and only reap) its own viofs children -- never the four
 * long-lived privsep children, which proc_kill() reaps at daemon teardown.
 */
struct dev_track {
	uint64_t		 launchid;
	uint32_t		 vmid;
	pid_t			 pid;
	SLIST_ENTRY(dev_track)	 entry;
};
static SLIST_HEAD(, dev_track) dev_track_list =
    SLIST_HEAD_INITIALIZER(dev_track_list);

const char		 default_conffile[] = VMD_CONF;
const char		*conffile = default_conffile;

int
vmd_dispatch_control(int fd, struct privsep_proc *p, struct imsg *imsg)
{
	struct privsep			*ps = p->p_ps;
	int				 kernfd = -1, res = 0;
	int				 cmd = IMSG_NONE, verbose;
	unsigned int			 v = 0, flags;
	struct vmop_create_params	 vmc;
	struct vmop_id			 vid;
	struct vmop_result		 vmr;
	struct vmd_vm			*vm = NULL;
	char				*str = NULL;
	uint32_t			 peer_id, type, vm_id = 0;

	peer_id = imsg_get_id(imsg);
	type = imsg_get_type(imsg);

	switch (type) {
	case IMSG_VMDOP_START_VM_REQUEST:
		vmop_create_params_read(imsg, &vmc);
		kernfd = imsg_get_fd(imsg);
		vmc.vmc_kernel = kernfd;

		/* vmd is stopping its vms and will exit. */
		if (vmd_stopping) {
			res = EBUSY;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
			goto start_failed;
		}

		/* Try registering our VM in our list of known VMs. */
		if (vm_register(ps, &vmc, &vm, 0, vmc.vmc_owner.uid)) {
			res = errno;

			/* Did we have a failure during lookup of a parent? */
			if (vm == NULL) {
				cmd = IMSG_VMDOP_START_VM_RESPONSE;
				goto start_failed;
			}

			/* Does the VM already exist? */
			if (res == EALREADY) {
				/* Is it already running? */
				if (vm->vm_state & VM_STATE_RUNNING) {
					cmd = IMSG_VMDOP_START_VM_RESPONSE;
					goto start_failed;
				}

				/* If not running, are our overrides valid? */
				if (vmc.vmc_flags & ~(VMOP_CREATE_KERNEL |
				    VMOP_CREATE_CPU)) {
					cmd = IMSG_VMDOP_START_VM_RESPONSE;
					goto start_failed;
				}

				if (vmc.vmc_flags & VMOP_CREATE_CPU) {
					if (vmc.vmc_ncpus == 0 ||
					    vmc.vmc_ncpus > VMM_MAX_VCPUS_PER_VM) {
						res = EINVAL;
						cmd = IMSG_VMDOP_START_VM_RESPONSE;
						goto start_failed;
					}
					vm->vm_params.vmc_ncpus = vmc.vmc_ncpus;
				}

				close_fd(vm->vm_kernel);
				vm->vm_kernel = kernfd;
				kernfd = -1;
			}
			res = 0;
		} else
			kernfd = -1;

		/* Try to start the launch of the VM. */
		res = config_setvm(ps, vm, peer_id,
		    vm->vm_params.vmc_owner.uid);
		if (res) {
			if (vm->vm_from_config)
				vm->vm_params.vmc_ncpus = vm->vm_ncpus_config;
			cmd = IMSG_VMDOP_START_VM_RESPONSE;
		}
		break;
	start_failed:
		close_fd(kernfd);
		kernfd = -1;
		break;
	case IMSG_VMDOP_WAIT_VM_REQUEST:
	case IMSG_VMDOP_TERMINATE_VM_REQUEST:
		vmop_id_read(imsg, &vid);
		flags = vid.vid_flags;
		cmd = IMSG_VMDOP_TERMINATE_VM_RESPONSE;

		if ((vm_id = vid.vid_id) == 0) {
			/* Lookup vm (id) by name */
			if ((vm = vm_getbyname(vid.vid_name)) == NULL) {
				res = ENOENT;
				break;
			}
			vm_id = vm->vm_vmid;
		} else if ((vm = vm_getbyvmid(vm_id)) == NULL) {
			res = ENOENT;
			break;
		}

		/* Validate current state of vm */
		if ((vm->vm_state & VM_STATE_SHUTDOWN) &&
		    (flags & VMOP_FORCE) == 0) {
				res = EALREADY;
				break;
		} else if (!(vm->vm_state & VM_STATE_RUNNING)) {
			res = EINVAL;
			break;
		} else if (vm_checkperm(vm, &vm->vm_params.vmc_owner,
		    vid.vid_uid)) {
			res = EPERM;
			break;
		}

		/* Only relay TERMINATION requests, not WAIT requests */
		if (type == IMSG_VMDOP_TERMINATE_VM_REQUEST) {
			memset(&vid, 0, sizeof(vid));
			vid.vid_id = vm_id;
			vid.vid_launchid = vm->vm_params.vmc_launchid;
			vid.vid_flags = flags;

			if (proc_compose_imsg(ps, PROC_VMM, type, peer_id,
			    -1, &vid, sizeof(vid)) == -1)
				return (-1);
		}
		break;
	case IMSG_VMDOP_GET_INFO_VM_REQUEST:
		proc_forward_imsg(ps, imsg, PROC_VMM, -1);
		break;
	case IMSG_VMDOP_LOAD:
		str = imsg_string_read(imsg, PATH_MAX);
		if (str == NULL || *str == '\0') {
			free(str);
			cmd = IMSG_CTL_FAIL;
			break;
		}
		/* fallthrough */
	case IMSG_VMDOP_RELOAD:
		if (vmd_reload(0, str) == -1)
			cmd = IMSG_CTL_FAIL;
		else
			cmd = IMSG_CTL_OK;
		free(str);
		break;
	case IMSG_CTL_RESET:
		v = imsg_uint_read(imsg);
		if (vmd_reload(v, NULL) == -1)
			cmd = IMSG_CTL_FAIL;
		else
			cmd = IMSG_CTL_OK;
		break;
	case IMSG_CTL_VERBOSE:
		verbose = imsg_int_read(imsg);
		log_setverbose(verbose);

		proc_compose_imsg(ps, PROC_VMM, type, -1, -1, &verbose,
		    sizeof(verbose));
		proc_compose_imsg(ps, PROC_PRIV, type, -1, -1, &verbose,
		    sizeof(verbose));
		cmd = IMSG_CTL_OK;
		break;
	case IMSG_VMDOP_PAUSE_VM:
	case IMSG_VMDOP_UNPAUSE_VM:
		vmop_id_read(imsg, &vid);
		vm_id = vid.vid_id;
		if (vid.vid_id == 0) {
			if ((vm = vm_getbyname(vid.vid_name)) == NULL) {
				res = ENOENT;
				cmd = type == IMSG_VMDOP_PAUSE_VM
				    ? IMSG_VMDOP_PAUSE_VM_RESPONSE
				    : IMSG_VMDOP_UNPAUSE_VM_RESPONSE;
				break;
			} else {
				vid.vid_id = vm->vm_vmid;
			}
		} else if ((vm = vm_getbyvmid(vid.vid_id)) == NULL) {
			res = ENOENT;
			cmd = type == IMSG_VMDOP_PAUSE_VM
			    ? IMSG_VMDOP_PAUSE_VM_RESPONSE
			    : IMSG_VMDOP_UNPAUSE_VM_RESPONSE;
			break;
		}
		vm_id = vm->vm_vmid;
		if (vm_checkperm(vm, &vm->vm_params.vmc_owner,
		    vid.vid_uid) != 0) {
			res = EPERM;
			cmd = type == IMSG_VMDOP_PAUSE_VM
			    ? IMSG_VMDOP_PAUSE_VM_RESPONSE
			    : IMSG_VMDOP_UNPAUSE_VM_RESPONSE;
			break;
		}
		if (!(vm->vm_state & VM_STATE_RUNNING)) {
			res = ENOENT;
			cmd = type == IMSG_VMDOP_PAUSE_VM
			    ? IMSG_VMDOP_PAUSE_VM_RESPONSE
			    : IMSG_VMDOP_UNPAUSE_VM_RESPONSE;
			break;
		}
		vid.vid_launchid = vm->vm_params.vmc_launchid;
		proc_compose_imsg(ps, PROC_VMM, type, peer_id, -1,
		    &vid, sizeof(vid));
		break;
	case IMSG_VMDOP_DONE:
		control_reset(&ps->ps_csock);
		break;
	default:
		return (-1);
	}

	switch (cmd) {
	case IMSG_NONE:
		break;
	case IMSG_VMDOP_START_VM_RESPONSE:
	case IMSG_VMDOP_TERMINATE_VM_RESPONSE:
	case IMSG_VMDOP_PAUSE_VM_RESPONSE:
	case IMSG_VMDOP_UNPAUSE_VM_RESPONSE:
		memset(&vmr, 0, sizeof(vmr));
		vmr.vmr_result = res;
		vmr.vmr_id = vm_id;
		if (proc_compose_imsg(ps, PROC_CONTROL, cmd, peer_id, -1,
		    &vmr, sizeof(vmr)) == -1)
			return (-1);
		break;
	default:
		if (proc_compose_imsg(ps, PROC_CONTROL, cmd, peer_id, -1,
		    &res, sizeof(res)) == -1)
			return (-1);
		break;
	}

	return (0);
}

int
vmd_dispatch_vmm(int fd, struct privsep_proc *p, struct imsg *imsg)
{
	struct vmop_result	 vmr;
	struct privsep		*ps = p->p_ps;
	struct vmd_vm		*vm = NULL;
	struct vmop_info_result	 vir;
	uint32_t		 peer_id, type;

	peer_id = imsg_get_id(imsg);
	type = imsg_get_type(imsg);

	switch (type) {
	case IMSG_VMDOP_PAUSE_VM_RESPONSE:
		vmop_result_read(imsg, &vmr);
		proc_compose_imsg(ps, PROC_CONTROL, type, peer_id, -1,
		    &vmr, sizeof(vmr));
		if ((vm = vm_getbylaunchid(vmr.vmr_id,
		    vmr.vmr_launchid)) == NULL)
			break;
		if (vmr.vmr_result != 0)
			break;
		log_info("%s: paused vm %d successfully",
		    vm->vm_params.vmc_name, vm->vm_vmid);
		vm->vm_state |= VM_STATE_PAUSED;
		break;
	case IMSG_VMDOP_UNPAUSE_VM_RESPONSE:
		vmop_result_read(imsg, &vmr);
		proc_compose_imsg(ps, PROC_CONTROL, type, peer_id, -1,
		    &vmr, sizeof(vmr));
		if ((vm = vm_getbylaunchid(vmr.vmr_id,
		    vmr.vmr_launchid)) == NULL)
			break;
		if (vmr.vmr_result != 0)
			break;
		log_info("%s: unpaused vm %d successfully.",
		    vm->vm_params.vmc_name, vm->vm_vmid);
		vm->vm_state &= ~VM_STATE_PAUSED;
		break;
	case IMSG_VMDOP_START_VM_RESPONSE:
		vmop_result_read(imsg, &vmr);
		if ((vm = vm_getbylaunchid(vmr.vmr_id,
		    vmr.vmr_launchid)) == NULL)
			break;
		vm->vm_pid = vmr.vmr_pid;

		/*
		 * If the peerid is not -1, forward the response back to the
		 * the control socket.  If it is -1, the request originated
		 * from the parent, not the control socket.
		 */
		if (vm->vm_peerid != (uint32_t)-1) {
			(void)strlcpy(vmr.vmr_ttyname, vm->vm_ttyname,
			    sizeof(vmr.vmr_ttyname));
			if (proc_compose_imsg(ps, PROC_CONTROL, type,
			    vm->vm_peerid, -1, &vmr, sizeof(vmr)) == -1) {
				errno = vmr.vmr_result;
				log_warn("%s: failed to forward vm result",
				    vm->vm_params.vmc_name);
				vm_terminate(vm, __func__);
				return (-1);
			}
		}

		if (vmr.vmr_result) {
			log_warnx("%s: failed to start vm",
			    vm->vm_params.vmc_name);
			vm_terminate(vm, __func__);
			errno = vmr.vmr_result;
			vmd_stop_check();
			break;
		}

		/* Now configure all the interfaces */
		if (vm_priv_ifconfig(ps, vm) == -1) {
			log_warn("%s: failed to configure vm",
			    vm->vm_params.vmc_name);
			vm_terminate(vm, __func__);
			vmd_stop_check();
			break;
		}

		log_info("started %s (vm %d) successfully, tty %s",
		    vm->vm_params.vmc_name, vm->vm_vmid, vm->vm_ttyname);

		/* Started while vmd was stopping: stop it again. */
		if (vmd_stopping)
			vmd_stop_vm(vm);
		break;
	case IMSG_VMDOP_TERMINATE_VM_RESPONSE:
		vmop_result_read(imsg, &vmr);

		if (vmr.vmr_result) {
			/* vmd's own stop requests have no control client. */
			if (peer_id == (uint32_t)-1) {
				log_debug("%s: stop request for vm id %d "
				    "failed: %d", __func__, vmr.vmr_id,
				    vmr.vmr_result);
				break;
			}
			DPRINTF("%s: forwarding TERMINATE VM for vm id %d",
			    __func__, vmr.vmr_id);
			proc_compose_imsg(ps, PROC_CONTROL, type, peer_id, -1,
			    &vmr, sizeof(vmr));
		} else {
			if ((vm = vm_getbylaunchid(vmr.vmr_id,
			    vmr.vmr_launchid)) == NULL)
				break;
			/* Mark VM as shutting down */
			vm->vm_state |= VM_STATE_SHUTDOWN;
		}
		break;
	case IMSG_VMDOP_TERMINATE_VM_EVENT:
		vmop_result_read(imsg, &vmr);
		DPRINTF("%s: handling TERMINATE_EVENT for vm id %d ret %d",
		    __func__, vmr.vmr_id, vmr.vmr_result);
		if ((vm = vm_getbylaunchid(vmr.vmr_id,
		    vmr.vmr_launchid)) == NULL) {
			log_debug("%s: vm %d is no longer available",
			    __func__, vmr.vmr_id);
			break;
		}
		if (vmr.vmr_result != EAGAIN ||
		    vm->vm_params.vmc_bootdevice || vmd_stopping) {
			vm_terminate(vm, __func__);
		} else {
			/* Stop VM instance but keep the tty open */
			vm_stop(vm, 1, __func__);
			vm_restart(ps, vm);
		}

		/* The error is meaningless for deferred responses */
		vmr.vmr_result = 0;

		if (proc_compose_imsg(ps, PROC_CONTROL,
		    IMSG_VMDOP_TERMINATE_VM_EVENT, peer_id, -1, &vmr,
		    sizeof(vmr)) == -1)
			return (-1);
		vmd_stop_check();
		break;
	case IMSG_VMDOP_GET_INFO_VM_DATA:
		vmop_info_result_read(imsg, &vir);
		if ((vm = vm_getbylaunchid(vir.vir_id,
		    vir.vir_launchid)) == NULL)
			break;
		memset(vir.vir_ttyname, 0, sizeof(vir.vir_ttyname));
		if (vm->vm_ttyname[0] != '\0')
			strlcpy(vir.vir_ttyname, vm->vm_ttyname,
			    sizeof(vir.vir_ttyname));
		log_debug("%s: running vm: %d, vm_state: 0x%x",
		    __func__, vm->vm_vmid, vm->vm_state);
		vir.vir_state = vm->vm_state;
		/* get the user id who started the vm */
		vir.vir_uid = vm->vm_uid;
		vir.vir_gid = vm->vm_params.vmc_owner.gid;
		if (proc_compose_imsg(ps,
		    peer_id == IMSG_AGENTX_PEERID ? PROC_AGENTX : PROC_CONTROL,
		    type, peer_id, -1, &vir, sizeof(vir)) == -1) {
			if (vm)
				vm_terminate(vm, __func__);
			return (-1);
		}
		break;
	case IMSG_VMDOP_GET_INFO_VM_END_DATA:
		/*
		 * PROC_VMM has responded with the *running* VMs, now we
		 * append the others. These use the special value 0 for their
		 * kernel id to indicate that they are not running.
		 */
		TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
			if (!(vm->vm_state & VM_STATE_RUNNING)) {
				memset(&vir, 0, sizeof(vir));
				vir.vir_id = vm->vm_vmid;
				strlcpy(vir.vir_name, vm->vm_params.vmc_name,
				    sizeof(vir.vir_name));
				vir.vir_memory_size =
				    vm->vm_params.vmc_memranges[0].vmr_size;
				vir.vir_ncpus = vm->vm_params.vmc_ncpus;
				/* get the configured user id for this vm */
				vir.vir_uid = vm->vm_params.vmc_owner.uid;
				vir.vir_gid = vm->vm_params.vmc_owner.gid;
				log_debug("%s: vm: %d, vm_state: 0x%x",
				    __func__, vm->vm_vmid, vm->vm_state);
				vir.vir_state = vm->vm_state;
				if (proc_compose_imsg(ps,
				    peer_id == IMSG_AGENTX_PEERID ?
				    PROC_AGENTX : PROC_CONTROL,
				    IMSG_VMDOP_GET_INFO_VM_DATA, peer_id, -1,
				    &vir, sizeof(vir)) == -1) {
					log_debug("%s: GET_INFO_VM_END failed",
					    __func__);
					vm_terminate(vm, __func__);
					return (-1);
				}
			}
		}
		proc_forward_imsg(ps, imsg,
		    peer_id == IMSG_AGENTX_PEERID ? PROC_AGENTX : PROC_CONTROL,
		    -1);
		break;
	case IMSG_VMDOP_DEV_LAUNCH_REQUEST: {
		/*
		 * M3b: PROC_PARENT is the trust authority for transparent-viofs
		 * launches.  The peerid was stamped by PROC_VMM with the
		 * AUTHENTICATED vmid; re-derive ALL security policy from THIS vm's
		 * own parsed config (never from the _vmd-supplied payload), accept
		 * only transparent shares (squash is fork+exec'd by the _vmd VM
		 * process and never arrives here), then RELAY the request + the
		 * sync fd to the dedicated root launcher PROC_VIOFS, which is the
		 * only process that fork+execs the device.
		 */
		struct vmop_dev_launch	 vdl;
		struct vmd_vm		*dvm;
		struct group		*gr;
		struct stat		 sb;
		unsigned int		 idx;
		int			 reqfd;

		reqfd = imsg_get_fd(imsg);
		vmop_dev_launch_read(imsg, &vdl);
		if (vdl.vdl_devtype != VMD_DEVTYPE_VIOFS) {
			log_warnx("%s: refusing dev launch type '%c'", __func__,
			    vdl.vdl_devtype);
			goto dev_launch_reject;
		}
		if ((dvm = vm_getbylaunchid(peer_id,
		    vdl.vdl_launchid)) == NULL) {
			log_warnx("%s: dev launch for unknown vmid %u",
			    __func__, peer_id);
			goto dev_launch_reject;
		}
		idx = vdl.vdl_share_idx;
		if (idx >= dvm->vm_params.vmc_nshares ||
		    idx >= VM_MAX_SHARES_PER_VM) {
			log_warnx("%s: vm %u dev launch bad share idx %u",
			    __func__, peer_id, idx);
			goto dev_launch_reject;
		}
		if (dvm->vm_params.vmc_share_credmode[idx] !=
		    VMSHARE_CRED_TRANSPARENT) {
			log_warnx("%s: vm %u share %u is not transparent",
			    __func__, peer_id, idx);
			goto dev_launch_reject;
		}
		/* Overwrite every security field with the TRUSTED config value. */
		vdl.vdl_vmid = peer_id;
		vdl.vdl_share_idx = idx;
		vdl.vdl_credmode = VMSHARE_CRED_TRANSPARENT;
		vdl.vdl_flags = dvm->vm_params.vmc_share_flags[idx];
		vdl.vdl_maproot = dvm->vm_params.vmc_share_maproot[idx];
		vdl.vdl_owner_uid = dvm->vm_params.vmc_owner.uid;
		vdl.vdl_owner_gid = dvm->vm_params.vmc_owner.gid;
		if (strlcpy(vdl.vdl_path, dvm->vm_params.vmc_shares[idx],
		    sizeof(vdl.vdl_path)) >= sizeof(vdl.vdl_path)) {
			log_warnx("%s: vm %u share %u path too long",
			    __func__, peer_id, idx);
			goto dev_launch_reject;
		}
		/*
		 * The group guest root, guest callers with gid 0 and guests
		 * without per-request identities act with: the owner group,
		 * else the share root's group, else nogroup.  Never gid 0,
		 * and never -1 (a VM without an owner group).
		 */
		vdl.vdl_guest_gid = vdl.vdl_owner_gid;
		if (vdl.vdl_guest_gid == 0 || vdl.vdl_guest_gid == (gid_t)-1) {
			if (stat(vdl.vdl_path, &sb) == 0)
				vdl.vdl_guest_gid = sb.st_gid;
			else
				log_warn("%s: stat %s", __func__,
				    vdl.vdl_path);
		}
		if (vdl.vdl_guest_gid == 0 || vdl.vdl_guest_gid == (gid_t)-1) {
			if ((gr = getgrnam("nogroup")) == NULL) {
				log_warnx("%s: vm %u share %u: no guest group",
				    __func__, peer_id, idx);
				goto dev_launch_reject;
			}
			vdl.vdl_guest_gid = gr->gr_gid;
		}
		if (proc_compose_imsg(ps, PROC_VIOFS,
		    IMSG_VMDOP_DEV_LAUNCH_REQUEST, peer_id, reqfd, &vdl,
		    sizeof(vdl)) == -1) {
			log_warn("%s: relay dev launch request", __func__);
			goto dev_launch_reject;
		}
		break;
 dev_launch_reject:
		close_fd(reqfd);
		/* Fail the waiting VM fast instead of letting it time out. */
		vdl.vdl_status = EPERM;
		(void)proc_compose_imsg(ps, PROC_VMM,
		    IMSG_VMDOP_DEV_LAUNCH_RESPONSE, peer_id, -1, &vdl,
		    sizeof(vdl));
		break;
	}
	case IMSG_VMDOP_DEV_LAUNCH_FD_ASYNC: {
		/* Relay the async fd to PROC_VIOFS; it correlates by vmid. */
		struct vmop_dev_launch	vdl;
		int			afd;

		afd = imsg_get_fd(imsg);
		vmop_dev_launch_read(imsg, &vdl);
		if (vm_getbylaunchid(peer_id, vdl.vdl_launchid) == NULL) {
			close_fd(afd);
			break;
		}
		if (proc_compose_imsg(ps, PROC_VIOFS,
		    IMSG_VMDOP_DEV_LAUNCH_FD_ASYNC, peer_id, afd, &vdl,
		    sizeof(vdl)) == -1) {
			log_warn("%s: relay dev launch async fd", __func__);
			close_fd(afd);
		}
		break;
	}
	case IMSG_VMDOP_DEV_REAP_REQUEST: {
		/* Relay VM-death to PROC_VIOFS so it reaps that vm's device. */
		struct vmop_dev_launch	vdl;

		vmop_dev_launch_read(imsg, &vdl);
		(void)proc_compose_imsg(ps, PROC_VIOFS,
		    IMSG_VMDOP_DEV_REAP_REQUEST, peer_id, -1, &vdl,
		    sizeof(vdl));
		break;
	}
	default:
		return (-1);
	}

	return (0);
}

/*
 * M3b Phase B: find the pending launch for a vmid (the REQUEST half stashed it;
 * the FD_ASYNC half completes it).  Keyed by vmid == imsg peerid.
 */
static struct dev_launch_pending *
dev_launch_find(uint32_t vmid, uint64_t launchid)
{
	struct dev_launch_pending	*pend;

	SLIST_FOREACH(pend, &dev_launch_pending, entry)
		if (pend->vmid == vmid && pend->vdl.vdl_launchid == launchid)
			return (pend);
	return (NULL);
}

/*
 * M3b Phase B: record a PARENT-launched device pid so the SIGCHLD reaper only
 * ever reaps its own viofs children (never the long-lived privsep children).
 */
static int
parent_dev_track(uint32_t vmid, uint64_t launchid, pid_t pid)
{
	struct dev_track	*dt;

	if ((dt = calloc(1, sizeof(*dt))) == NULL)
		return (-1);
	dt->vmid = vmid;
	dt->launchid = launchid;
	dt->pid = pid;
	SLIST_INSERT_HEAD(&dev_track_list, dt, entry);
	return (0);
}

/* Drop a tracked device pid from the table (after it has been reaped). */
static void
parent_dev_untrack_pid(pid_t pid)
{
	struct dev_track	*dt;

	SLIST_FOREACH(dt, &dev_track_list, entry) {
		if (dt->pid == pid) {
			SLIST_REMOVE(&dev_track_list, dt, dev_track, entry);
			free(dt);
			return;
		}
	}
}

/*
 * M3b Phase B: a VM died.  Reap that vm's tracked device pid if the SIGCHLD
 * reaper has not already collected it.  waitpid() on an already-reaped pid
 * returns ECHILD, which we ignore (double-reap is benign; the track table is
 * the single source of truth).  We deliberately do NOT kill() here: when the
 * VM process exits, the device's sync/async channels see EOF and the device
 * exits on its own; we only mop up the zombie.
 */
static void
parent_dev_reap_vmid(uint32_t vmid, uint64_t launchid)
{
	struct dev_track		*dt, *tmp;
	struct dev_launch_pending	*pend, *ptmp;
	int				 status;

	/*
	 * Purge any half-finished launch for this vmid: a VM that sent the
	 * REQUEST but died before the FD_ASYNC leaves a pending entry holding
	 * the sync fd, which would otherwise leak for the life of the daemon.
	 */
	SLIST_FOREACH_SAFE(pend, &dev_launch_pending, entry, ptmp) {
		if (pend->vmid != vmid || pend->vdl.vdl_launchid != launchid)
			continue;
		close_fd(pend->sync_fd);
		close_fd(pend->async_fd);
		SLIST_REMOVE(&dev_launch_pending, pend, dev_launch_pending,
		    entry);
		free(pend);
	}

	SLIST_FOREACH_SAFE(dt, &dev_track_list, entry, tmp) {
		if (dt->vmid != vmid || dt->launchid != launchid)
			continue;
		if (waitpid(dt->pid, &status, WNOHANG) == 0) {
			/*
			 * Still alive: the channels' EOF will make it exit
			 * shortly; the SIGCHLD reaper collects it then.  Leave
			 * the entry; do not block here.
			 */
			log_debug("%s: dev pid %d (vm %u) not yet exited",
			    __func__, dt->pid, vmid);
			continue;
		}
		/* Reaped now, or already gone (ECHILD); drop the entry. */
		SLIST_REMOVE(&dev_track_list, dt, dev_track, entry);
		free(dt);
	}
}

/*
 * M3b Phase B PROC_PARENT runtime SIGCHLD reaper.
 *
 * PROC_PARENT historically ignores SIGCHLD at runtime (proc_sig_handler in
 * proc.c reaps only at full-daemon teardown via proc_kill).  Now that PARENT
 * fork+execs transparent viofs devices, those children must be reaped promptly
 * (including a crash while the VM is still alive) to avoid zombies.  This
 * handler reaps with WNOHANG and removes ONLY tracked device pids; any pid not
 * in the track table is one of the four long-lived privsep children -- it is
 * left for proc_kill()'s blocking waitpid(WAIT_ANY) at teardown, exactly as
 * before, so this reaper never disturbs the privsep lifecycle.
 */
static void
parent_sighdlr(int sig, short event, void *arg)
{
	pid_t	 pid;
	int	 status, save_errno;

	/* Runs in PROC_VIOFS: reaps the transparent viofs devices it forks. */
	if (privsep_process != PROC_VIOFS)
		return;
	if (sig != SIGCHLD)
		return;

	save_errno = errno;
	for (;;) {
		pid = waitpid(WAIT_ANY, &status, WNOHANG);
		if (pid <= 0)
			break;
		/*
		 * Only our viofs device pids are in the track table.  If the
		 * reaped pid is not tracked, it is a long-lived privsep child;
		 * proc_kill() owns its reaping at teardown, so swallow it here
		 * (it has already been collected, no-op for the table) without
		 * disturbing that lifecycle.
		 */
		if (WIFEXITED(status) || WIFSIGNALED(status))
			parent_dev_untrack_pid(pid);
	}
	errno = save_errno;
}

/*
 * M3b Phase B: fork+exec the transparent viofs device as root from
 * PROC_PARENT.  PARENT never dropped privileges, so the child inherits uid 0,
 * which transparent credmode needs for its per-op seteuid()/setegid().
 *
 * sync_fd/async_fd are the device-end socketpair fds PARENT received over imsg
 * (the VM kept the [0] ends and drives the runtime data path; PARENT never
 * touches that traffic).  They are dup2()'d to the EXACT fd numbers the VM
 * serialized into dev_copy/vm_copy (vdl_sync_fd_no/vdl_async_fd_no) so the
 * re-exec'd viofs reads valid integers out of those structs.  /dev/vmm comes
 * from PARENT's own env->vmd_vmm_fd (opened O_CLOEXEC at startup) dup2()'d to a
 * fresh number and passed via -i; the device needs it only transiently for
 * VMM_IOC_SHAREMEM (the kernel vmid arrives inside vm_copy over the VM-owned
 * sync channel, so PARENT's fd is the same kernel node and is correct).
 *
 * On success returns the child pid and *status = 0; on fork failure returns
 * -1 and *status = errno.  The caller closes its sync/async fd copies on BOTH
 * paths so a failed launch never leaks.
 */
static pid_t
parent_launch_viofs(struct vmop_dev_launch *vdl, int sync_fd, int async_fd,
    int *status)
{
	char	*nargv[16], num[32], vmm_fd[32], vm_name[VM_NAME_MAX], t[2];
	char	 kbuf[80];
	pid_t	 pid;
	int	 vmmfd_no, vmm_src, i;

	/* Defense in depth: only transparent viofs is ever PARENT-launched. */
	if (vdl->vdl_devtype != VMD_DEVTYPE_VIOFS) {
		log_warnx("%s: refusing non-viofs dev type '%c'", __func__,
		    vdl->vdl_devtype);
		*status = EINVAL;
		return (-1);
	}

	/* Validate the VM-supplied dup2 target fd numbers before using them. */
	if (vdl->vdl_sync_fd_no < 0 || vdl->vdl_sync_fd_no > 128 ||
	    vdl->vdl_async_fd_no < 0 || vdl->vdl_async_fd_no > 128 ||
	    vdl->vdl_sync_fd_no == vdl->vdl_async_fd_no ||
	    vdl->vdl_sync_fd_no <= STDERR_FILENO ||
	    vdl->vdl_async_fd_no <= STDERR_FILENO) {
		log_warnx("%s: invalid dev fd numbers (sync %d async %d)",
		    __func__, vdl->vdl_sync_fd_no, vdl->vdl_async_fd_no);
		*status = EINVAL;
		return (-1);
	}

	/*
	 * Pick a /dev/vmm target number that does not collide with the two
	 * device fd targets, std{in,out,err}, or PROC_PARENT_SOCK_FILENO.
	 * 128 is the cap accepted by the re-exec getopt (-i strtonum 0..128).
	 */
	for (vmmfd_no = STDERR_FILENO + 1; vmmfd_no < 128; vmmfd_no++) {
		if (vmmfd_no != vdl->vdl_sync_fd_no &&
		    vmmfd_no != vdl->vdl_async_fd_no &&
		    vmmfd_no != env->vmd_vmm_fd &&
		    vmmfd_no != PROC_PARENT_SOCK_FILENO)
			break;
	}

	pid = fork();
	if (pid == -1) {
		*status = errno;
		log_warn("%s: fork", __func__);
		return (-1);
	}

	if (pid == 0) {
		/*
		 * CHILD (still root).  Place the three inherited fds at the exact
		 * numbers the consumer expects.  dup2(x,y) clears CLOEXEC on y so
		 * it survives execvp; but dup2(x,x) is a no-op that does NOT clear
		 * CLOEXEC, so for an fd already on its target clear CLOEXEC
		 * explicitly (M3: the env->vmd_vmm_fd==vmmfd_no case previously
		 * dropped /dev/vmm at exec -- vmmfd_no is now chosen clear of it).
		 * Relocate /dev/vmm if it sits on a device target first, so no
		 * dup2 clobbers a still-needed source.  Targets are validated
		 * <= 128, so everything stays inside RLIMIT_NOFILE.
		 */
		vmm_src = env->vmd_vmm_fd;
		if (vmm_src == vdl->vdl_sync_fd_no ||
		    vmm_src == vdl->vdl_async_fd_no) {
			vmm_src = dup(vmm_src);		/* dup() clears CLOEXEC */
			if (vmm_src == -1)
				_exit(errno);
		}
		if (sync_fd == vdl->vdl_sync_fd_no) {
			if (fcntl(sync_fd, F_SETFD, 0) == -1)
				_exit(errno);
		} else if (dup2(sync_fd, vdl->vdl_sync_fd_no) == -1)
			_exit(errno);
		if (async_fd == vdl->vdl_async_fd_no) {
			if (fcntl(async_fd, F_SETFD, 0) == -1)
				_exit(errno);
		} else if (dup2(async_fd, vdl->vdl_async_fd_no) == -1)
			_exit(errno);
		if (vmm_src == vmmfd_no) {
			if (fcntl(vmm_src, F_SETFD, 0) == -1)
				_exit(errno);
		} else if (dup2(vmm_src, vmmfd_no) == -1)
			_exit(errno);

		memset(num, 0, sizeof(num));
		snprintf(num, sizeof(num), "%d", vdl->vdl_sync_fd_no);
		memset(vmm_fd, 0, sizeof(vmm_fd));
		snprintf(vmm_fd, sizeof(vmm_fd), "%d", vmmfd_no);
		memset(vm_name, 0, sizeof(vm_name));
		snprintf(vm_name, sizeof(vm_name), "%s", vdl->vdl_vmname);
		/*
		 * TRUSTED policy (re-derived by PROC_PARENT from vmd.conf) passed
		 * by argv so the device overrides the _vmd-supplied copies:
		 * -R <path>
		 * -K <credmode>:<flags>:<maproot>:<owner_uid>:<owner_gid>:
		 *    <guest_gid>
		 */
		snprintf(kbuf, sizeof(kbuf), "%u:%u:%u:%u:%u:%u",
		    vdl->vdl_credmode, vdl->vdl_flags,
		    (unsigned int)vdl->vdl_maproot,
		    (unsigned int)vdl->vdl_owner_uid,
		    (unsigned int)vdl->vdl_owner_gid,
		    (unsigned int)vdl->vdl_guest_gid);

		t[0] = vdl->vdl_devtype;
		t[1] = '\0';

		/*
		 * Identical argv shape to the VM-launched form (virtio.c);
		 * only the launcher and the inherited uid differ.  Control
		 * resumes in vmd.c main() -> viofs_main().  PARENT hard-codes
		 * env->vmd_execpath and the argv shape; the VM cannot inject argv.
		 */
		i = 0;
		nargv[i++] = env->vmd_execpath;
		nargv[i++] = "-X";
		nargv[i++] = num;
		nargv[i++] = "-t";
		nargv[i++] = t;
		nargv[i++] = "-i";
		nargv[i++] = vmm_fd;
		nargv[i++] = "-p";
		nargv[i++] = vm_name;
		nargv[i++] = "-R";
		nargv[i++] = vdl->vdl_path;
		nargv[i++] = "-K";
		nargv[i++] = kbuf;
		if (env->vmd_debug)
			nargv[i++] = "-d";
		if (env->vmd_verbose == 1)
			nargv[i++] = "-v";
		else if (env->vmd_verbose > 1)
			nargv[i++] = "-vv";
		nargv[i++] = NULL;
		if (i > (int)(sizeof(nargv) / sizeof(nargv[0])))
			fatalx("%s: nargv overflow", __func__);

		execvp(env->vmd_execpath, nargv);

		/* execvp failed; nothing left to do but exit. */
		_exit(errno);
		/* NOTREACHED */
	}

	/* PROC_VIOFS: track the pid for the SIGCHLD reaper / reap-request. */
	if (parent_dev_track(vdl->vdl_vmid, vdl->vdl_launchid, pid) == -1)
		log_warnx("%s: could not track dev pid %d (vm %u)", __func__,
		    pid, vdl->vdl_vmid);

	*status = 0;
	return (pid);
}

/*
 * PROC_PARENT side: the launcher reports a launch result; relay it down to the
 * requesting VM via PROC_VMM (peerid = the authenticated vmid).
 */
int
vmd_dispatch_viofs(int fd, struct privsep_proc *p, struct imsg *imsg)
{
	struct privsep		*ps = p->p_ps;
	struct vmop_dev_launch	 vdl;
	uint32_t		 peer_id, type;

	peer_id = imsg_get_id(imsg);
	type = imsg_get_type(imsg);

	switch (type) {
	case IMSG_VMDOP_DEV_LAUNCH_RESPONSE:
		vmop_dev_launch_read(imsg, &vdl);
		if (vm_getbylaunchid(peer_id, vdl.vdl_launchid) == NULL)
			break;
		(void)proc_compose_imsg(ps, PROC_VMM,
		    IMSG_VMDOP_DEV_LAUNCH_RESPONSE, peer_id, -1, &vdl,
		    sizeof(vdl));
		break;
	default:
		return (-1);
	}
	return (0);
}

/*
 * PROC_VIOFS: the dedicated root launcher.  It holds pledge "exec" (PROC_PARENT
 * no longer does), opened /dev/vmm in main(), and fork+execs each transparent
 * viofs from the TRUSTED policy PROC_PARENT relayed.  It correlates the two
 * device-end fds (REQUEST=sync, FD_ASYNC=async) and reaps its own children.
 */
void
viofs_proc(struct privsep *ps, struct privsep_proc *p)
{
	proc_run(ps, p, viofs_peers, nitems(viofs_peers), viofs_run, NULL);
}

void
viofs_run(struct privsep *ps, struct privsep_proc *p, void *arg)
{
	/*
	 * proc_run installed proc_sig_handler for SIGCHLD (which ignores it);
	 * replace it so we reap the viofs devices we fork+exec.  This proc has
	 * no other children, so WAIT_ANY in parent_sighdlr is correct here.
	 */
	signal_del(&ps->ps_evsigchld);
	signal_set(&ps->ps_evsigchld, SIGCHLD, parent_sighdlr, ps);
	signal_add(&ps->ps_evsigchld, NULL);

	/*
	 * stdio - logging + imsg.  proc/exec - fork+execvp the device.
	 * recvfd - the device-end socketpair fds arrive over imsg.  No "id":
	 * the launcher never changes identity (the child re-pledges after
	 * exec).  /dev/vmm was opened in main() before this pledge.
	 */
	if (pledge("stdio proc exec recvfd", NULL) == -1)
		fatal("pledge");
}

void
viofs_shutdown(void)
{
	struct dev_track	*dt;

	/*
	 * Terminate our launched devices so PROC_PARENT's proc_kill() blocking
	 * waitpid() cannot wedge on a viofs whose VM has not closed its
	 * channels, and so we exit promptly at teardown (M3b M5 finding).
	 */
	SLIST_FOREACH(dt, &dev_track_list, entry)
		(void)kill(dt->pid, SIGTERM);
}

/*
 * PROC_VIOFS side: handle the launch relay from PROC_PARENT.  All security
 * policy in the payload was re-derived by PARENT from trusted config.
 */
int
viofs_dispatch_parent(int fd, struct privsep_proc *p, struct imsg *imsg)
{
	struct privsep			*ps = p->p_ps;
	struct dev_launch_pending	*pend;
	struct vmop_dev_launch		 vdl;
	uint32_t			 peer_id, type;

	peer_id = imsg_get_id(imsg);
	type = imsg_get_type(imsg);

	switch (type) {
	case IMSG_VMDOP_DEV_LAUNCH_REQUEST: {
		unsigned int	npend = 0;
		int		dup = 0;

		vmop_dev_launch_read(imsg, &vdl);
		/* One in-flight request per launch; bound the table. */
		SLIST_FOREACH(pend, &dev_launch_pending, entry) {
			if (pend->vmid == peer_id &&
			    pend->vdl.vdl_launchid == vdl.vdl_launchid)
				dup = 1;
			npend++;
		}
		if (dup || npend >= DEV_LAUNCH_PENDING_MAX) {
			log_warnx("%s: vm %u launch refused (dup=%d n=%u)",
			    __func__, peer_id, dup, npend);
			close_fd(imsg_get_fd(imsg));
			break;
		}
		if ((pend = calloc(1, sizeof(*pend))) == NULL) {
			log_warn("%s: calloc", __func__);
			close_fd(imsg_get_fd(imsg));
			break;
		}
		pend->vdl = vdl;
		pend->vmid = peer_id;
		pend->sync_fd = imsg_get_fd(imsg);	/* sync_fds[1] */
		pend->async_fd = -1;
		SLIST_INSERT_HEAD(&dev_launch_pending, pend, entry);
		break;
	}
	case IMSG_VMDOP_DEV_LAUNCH_FD_ASYNC: {
		struct vmop_dev_launch	resp;
		pid_t			dev_pid;
		int			status = 0;

		vmop_dev_launch_read(imsg, &vdl);
		pend = dev_launch_find(peer_id, vdl.vdl_launchid);
		if (pend == NULL) {
			log_warnx("%s: async fd for unknown launch vmid %u",
			    __func__, peer_id);
			close_fd(imsg_get_fd(imsg));
			break;
		}
		pend->async_fd = imsg_get_fd(imsg);	/* async_fds[1] */

		dev_pid = parent_launch_viofs(&pend->vdl, pend->sync_fd,
		    pend->async_fd, &status);

		resp = pend->vdl;
		resp.vdl_status = status;
		if (proc_compose_imsg(ps, PROC_PARENT,
		    IMSG_VMDOP_DEV_LAUNCH_RESPONSE, peer_id, -1, &resp,
		    sizeof(resp)) == -1)
			log_warn("%s: reply dev launch response", __func__);

		close_fd(pend->sync_fd);
		close_fd(pend->async_fd);
		SLIST_REMOVE(&dev_launch_pending, pend, dev_launch_pending,
		    entry);
		free(pend);

		if (status == 0)
			log_debug("%s: launched transparent viofs pid %d vm %u",
			    __func__, dev_pid, peer_id);
		break;
	}
	case IMSG_VMDOP_DEV_REAP_REQUEST:
		vmop_dev_launch_read(imsg, &vdl);
		parent_dev_reap_vmid(peer_id, vdl.vdl_launchid);
		break;
	case IMSG_VMDOP_CONFIG:
		/* Broadcast at config load to every proc; consume (unused). */
		config_getconfig(ps->ps_env, imsg);
		break;
	default:
		return (-1);
	}
	return (0);
}

int
vmd_dispatch_agentx(int fd, struct privsep_proc *p, struct imsg *imsg)
{
	struct privsep	*ps = p->p_ps;
	uint32_t	 type;

	type = imsg_get_type(imsg);
	switch (type) {
	case IMSG_VMDOP_GET_INFO_VM_REQUEST:
		proc_forward_imsg(ps, imsg, PROC_VMM, -1);
		return (0);
	default:
		break;
	}
	return (-1);
}

int
vmd_dispatch_priv(int fd, struct privsep_proc *p, struct imsg *imsg)
{
	uint32_t	 type;

	type = imsg_get_type(imsg);
	switch (type) {
	case IMSG_VMDOP_PRIV_GET_ADDR_RESPONSE:
		proc_forward_imsg(p->p_ps, imsg, PROC_VMM, -1);
		break;
	default:
		return (-1);
	}

	return (0);
}


void
vmd_sighdlr(int sig, short event, void *arg)
{
	if (privsep_process != PROC_PARENT)
		return;
	log_debug("%s: handling signal", __func__);

	switch (sig) {
	case SIGHUP:
		log_info("%s: reload requested with SIGHUP", __func__);

		/*
		 * This is safe because libevent uses async signal handlers
		 * that run in the event loop and not in signal context.
		 */
		(void)vmd_reload(0, NULL);
		break;
	case SIGPIPE:
		log_info("%s: ignoring SIGPIPE", __func__);
		break;
	case SIGUSR1:
		log_info("%s: ignoring SIGUSR1", __func__);
		break;
	case SIGTERM:
	case SIGINT:
		if (vmd_stopping) {
			log_warnx("%s: %s while stopping, stopping all vms "
			    "at once", __func__, strsignal(sig));
			vmd_shutdown();
		} else
			vmd_stop_vms(sig);
		break;
	default:
		fatalx("unexpected signal");
	}
}

/*
 * Ask every running vm to shut down and exit when all have stopped.
 * No vm is started or restarted from now on.
 */
static void
vmd_stop_vms(int sig)
{
	struct vmd_vm	*vm;
	struct timeval	 tv = { VMD_STOP_TIMEOUT, 0 };
	unsigned int	 n = 0;

	vmd_stopping = 1;
	if (evtimer_initialized(&staggered_start_timer))
		evtimer_del(&staggered_start_timer);

	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		vm->vm_state &= ~VM_STATE_WAITING;
		if (vm->vm_state & VM_STATE_RUNNING)
			n++;
	}
	if (n == 0) {
		log_info("%s: no vms running", strsignal(sig));
		vmd_shutdown();
		return;
	}

	log_info("%s: stopping %u vm%s, forcing them after %d s or at "
	    "a second signal", strsignal(sig), n, n == 1 ? "" : "s",
	    VMD_STOP_TIMEOUT);
	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry)
		vmd_stop_vm(vm);

	evtimer_set(&vmd_stop_timer, vmd_stop_timeout, NULL);
	evtimer_add(&vmd_stop_timer, &tv);
}

/* Send a running vm the same shutdown request as "vmctl stop". */
static void
vmd_stop_vm(struct vmd_vm *vm)
{
	struct vmop_id	 vid;

	if (!(vm->vm_state & VM_STATE_RUNNING) ||
	    (vm->vm_state & VM_STATE_SHUTDOWN))
		return;

	memset(&vid, 0, sizeof(vid));
	vid.vid_id = vm->vm_vmid;
	vid.vid_launchid = vm->vm_params.vmc_launchid;
	if (proc_compose_imsg(&env->vmd_ps, PROC_VMM,
	    IMSG_VMDOP_TERMINATE_VM_REQUEST, (uint32_t)-1, -1,
	    &vid, sizeof(vid)) == -1)
		log_warn("%s: vm %s", __func__, vm->vm_params.vmc_name);
}

/* Exit once the last vm has stopped. */
static void
vmd_stop_check(void)
{
	struct vmd_vm	*vm;

	if (!vmd_stopping)
		return;
	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		if (vm->vm_state & VM_STATE_RUNNING)
			return;
	}
	log_info("all vms stopped");
	vmd_shutdown();
}

static void
vmd_stop_timeout(int fd, short event, void *arg)
{
	struct vmd_vm	*vm;

	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		if (vm->vm_state & VM_STATE_RUNNING)
			log_warnx("vm %s (id %u) did not stop within %d s",
			    vm->vm_params.vmc_name, vm->vm_vmid,
			    VMD_STOP_TIMEOUT);
	}
	vmd_shutdown();
}

__dead void
usage(void)
{
	extern char *__progname;
	fprintf(stderr, "usage: %s [-dnv] [-D macro=value] [-f file]\n",
	    __progname);
	exit(1);
}

int
main(int argc, char **argv)
{
	struct privsep		*ps;
	int			 ch;
	enum privsep_procid	 proc_id = PROC_PARENT;
	int			 vm_launch = 0;
	int			 vmm_fd = -1, vm_fd = -1, psp_fd = -1;
	size_t			 vm_size = VMD_VM_MINSIZE;
	const char		*errp, *title = NULL;
	int			 argc0 = argc;
	char			 dev_type = '\0';

	log_init(0, LOG_DAEMON);

	if ((env = calloc(1, sizeof(*env))) == NULL)
		fatal("calloc: env");

	if (getexecpath(env->vmd_execpath, sizeof(env->vmd_execpath)))
		fatal("getexecpath");

	env->vmd_ptm_fd = -1;
	env->vmd_psp_fd = -1;
	env->vmd_sock_fd = -1;
	env->vmd_sock_fd6 = -1;
	env->vmd_vmm_fd = -1;

	while ((ch = getopt(argc, argv, "D:P:V:X:df:i:j:ns:t:vp:R:K:")) != -1) {
		switch (ch) {
		case 'D':
			if (cmdline_symset(optarg) < 0)
				log_warnx("could not parse macro definition %s",
				    optarg);
			break;
		case 'd':
			env->vmd_debug = 2;
			break;
		case 'f':
			conffile = optarg;
			break;
		case 'v':
			env->vmd_verbose++;
			break;
		/* vmd fork/exec */
		case 'n':
			env->vmd_noaction = 1;
			break;
		case 'P':
			title = optarg;
			proc_id = proc_getid(procs, nitems(procs), title);
			if (proc_id == PROC_MAX)
				fatalx("invalid process name");
			break;
		/* child vm and device fork/exec */
		case 'p':
			title = optarg;
			break;
		case 'V':
			vm_launch = VMD_LAUNCH_VM;
			vm_fd = strtonum(optarg, 0, INT_MAX, &errp);
			if (errp)
				fatalx("invalid vm fd");
			break;
		case 'X':
			vm_launch = VMD_LAUNCH_DEV;
			vm_fd = strtonum(optarg, 0, INT_MAX, &errp);
			if (errp)
				fatalx("invalid device fd");
			break;
		case 't':
			dev_type = *optarg;
			switch (dev_type) {
			case VMD_DEVTYPE_NET:
			case VMD_DEVTYPE_DISK:
			case VMD_DEVTYPE_SCSI:
			case VMD_DEVTYPE_VIOFS:
				break;
			default: fatalx("invalid device type");
			}
			break;
		case 'i':
			vmm_fd = strtonum(optarg, 0, INT_MAX, &errp);
			if (errp)
				fatalx("invalid vmm fd");
			break;
		case 'j':
			/* -1 means no PSP available */
			psp_fd = strtonum(optarg, -1, INT_MAX, &errp);
			if (errp)
				fatalx("invalid psp fd");
			break;
		case 's':
			vm_size = strtonum(optarg, 0, INT_MAX, &errp);
			if (errp)
				fatalx("invalid vm size");
			break;
		case 'R':
			/*
			 * M3b: TRUSTED transparent-viofs share path, passed by
			 * the root launcher (PROC_PARENT re-derived it from
			 * vmd.conf).  Its presence marks a launcher-launched
			 * device that overrides the _vmd-supplied policy.
			 */
			if (strlcpy(env->vmd_dev_path, optarg,
			    sizeof(env->vmd_dev_path)) >=
			    sizeof(env->vmd_dev_path))
				fatalx("device share path too long");
			env->vmd_dev_launched = 1;
			break;
		case 'K': {
			/* M3b: TRUSTED device policy (parent_launch_viofs). */
			unsigned int	cm, fl, mr, ou, og, gg;

			if (sscanf(optarg, "%u:%u:%u:%u:%u:%u", &cm, &fl, &mr,
			    &ou, &og, &gg) != 6)
				fatalx("malformed device policy");
			env->vmd_dev_credmode = cm;
			env->vmd_dev_flags = fl;
			env->vmd_dev_maproot = (uid_t)mr;
			env->vmd_dev_owner_uid = (uid_t)ou;
			env->vmd_dev_owner_gid = (gid_t)og;
			env->vmd_dev_guest_gid = (gid_t)gg;
			break;
		}
		default:
			usage();
		}
	}

	argc -= optind;
	if (argc > 0)
		usage();

	if (env->vmd_noaction && !env->vmd_debug)
		env->vmd_debug = 1;

	log_init(env->vmd_debug, LOG_DAEMON);
	log_setverbose(env->vmd_verbose);

	/* check for root privileges */
	if (env->vmd_noaction == 0 && !vm_launch) {
		if (geteuid())
			fatalx("need root privileges");
	}

	ps = &env->vmd_ps;
	ps->ps_env = env;
	env->vmd_psp_fd = psp_fd;

	if (config_init(env) == -1)
		fatal("failed to initialize configuration");

	if ((ps->ps_pw = getpwnam(VMD_USER)) == NULL)
		fatal("unknown user %s", VMD_USER);

	/* First proc runs as root without pledge but in default chroot */
	proc_priv->p_pw = &proc_privpw; /* initialized to all 0 */
	proc_priv->p_chroot = ps->ps_pw->pw_dir; /* from VMD_USER */

	/*
	 * M3b: the viofs launcher stays root (all-zero pw) so the transparent
	 * viofs it fork+execs inherits uid 0; chroot "/" (procs[]) keeps the
	 * host share paths and env->vmd_execpath reachable for execvp.
	 */
	proc_viofs->p_pw = &proc_viofspw;

	/*
	 * If we're launching a new vm or its device, we short out here.
	 */
	if (vm_launch == VMD_LAUNCH_VM) {
		vm_main(vm_fd, vmm_fd, vm_size);
		/* NOTREACHED */
	} else if (vm_launch == VMD_LAUNCH_DEV) {
		if (dev_type == VMD_DEVTYPE_NET) {
			log_procinit("vm/%s/vionet", title);
			vionet_main(vm_fd, vmm_fd);
			/* NOTREACHED */
		} else if (dev_type == VMD_DEVTYPE_DISK) {
			log_procinit("vm/%s/vioblk", title);
			vioblk_main(vm_fd, vmm_fd);
			/* NOTREACHED */
		} else if (dev_type == VMD_DEVTYPE_SCSI) {
			log_procinit("vm/%s/vioscsi", title);
			vioscsi_main(vm_fd, vmm_fd);
			/* NOTREACHED */
		} else if (dev_type == VMD_DEVTYPE_VIOFS) {
			log_procinit("vm/%s/vio9p", title);
			viofs_main(vm_fd, vmm_fd);
			/* NOTREACHED */
		}
		fatalx("unsupported device type '%c'", dev_type);
	}

	/* Open /dev/vmm early. */
	if (env->vmd_noaction == 0 &&
	    (proc_id == PROC_PARENT || proc_id == PROC_VIOFS)) {
		/* PROC_VIOFS needs its own /dev/vmm to hand to launched devices
		 * (re-exec'd privsep children do not inherit PARENT's CLOEXEC fd). */
		env->vmd_vmm_fd = open(VMM_NODE, O_RDWR | O_CLOEXEC);
		if (env->vmd_vmm_fd == -1)
			fatal("%s", VMM_NODE);
	}

	/* Configure the control socket */
	ps->ps_csock.cs_name = SOCKET_NAME;

	/* Configuration will be parsed after forking the children */
	env->vmd_conffile = conffile;

	if (env->vmd_noaction)
		ps->ps_noaction = 1;
	if (title != NULL)
		ps->ps_title[proc_id] = title;

	/* only the parent returns */
	proc_init(ps, procs, nitems(procs), env->vmd_debug, env->vmd_execpath,
	    argc0, argv, proc_id);

	if (ps->ps_noaction == 0)
		log_info("startup");

	event_init();

	signal_set(&ps->ps_evsigint, SIGINT, vmd_sighdlr, ps);
	signal_set(&ps->ps_evsigterm, SIGTERM, vmd_sighdlr, ps);
	signal_set(&ps->ps_evsighup, SIGHUP, vmd_sighdlr, ps);
	signal_set(&ps->ps_evsigpipe, SIGPIPE, vmd_sighdlr, ps);
	signal_set(&ps->ps_evsigusr1, SIGUSR1, vmd_sighdlr, ps);
	/*
	 * M3b: PROC_PARENT does NOT fork+exec devices anymore (PROC_VIOFS does)
	 * and, as before M3b, takes no runtime SIGCHLD handler: proc_kill()
	 * reaps the privsep children at teardown.
	 */

	signal_add(&ps->ps_evsigint, NULL);
	signal_add(&ps->ps_evsigterm, NULL);
	signal_add(&ps->ps_evsighup, NULL);
	signal_add(&ps->ps_evsigpipe, NULL);
	signal_add(&ps->ps_evsigusr1, NULL);

	if (!env->vmd_noaction)
		proc_connect(ps);

	env->vmd_psp_fd = -1;
	if (env->vmd_noaction == 0 && proc_id == PROC_PARENT)
		psp_setup();

	if (vmd_configure() == -1)
		fatalx("configuration failed");

	event_dispatch();

	log_debug("exiting");

	return (0);
}

void
start_vm_batch(int fd, short type, void *args)
{
	int		i = 0;
	struct vmd_vm	*vm;

	log_debug("%s: starting batch of %d vms", __func__,
	    env->vmd_cfg.parallelism);
	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		if (!(vm->vm_state & VM_STATE_WAITING)) {
			log_debug("%s: not starting vm %s (disabled)",
			    __func__, vm->vm_params.vmc_name);
			continue;
		}
		i++;
		if (i > env->vmd_cfg.parallelism) {
			evtimer_add(&staggered_start_timer,
			    &env->vmd_cfg.delay);
			break;
		}
		vm->vm_state &= ~VM_STATE_WAITING;
		config_setvm(&env->vmd_ps, vm, -1, vm->vm_params.vmc_owner.uid);
	}
	log_debug("%s: done starting vms", __func__);
}

int
vmd_configure(void)
{
	int			ncpus;
	struct vmd_switch	*vsw;
	int ncpu_mib[] = {CTL_HW, HW_NCPUONLINE};
	size_t ncpus_sz = sizeof(ncpus);

	/*
	 * pledge in the parent process:
	 * stdio - for malloc and basic I/O including events.
	 * rpath - for reload to open and read the configuration files.
	 * wpath - for opening disk images and tap devices.
	 * tty - for openpty and TIOCUCNTL.
	 * proc - run kill to terminate its children safely.
	 * sendfd - for disks, interfaces and other fds.
	 * recvfd - for send and receive.
	 * getpw - lookup user or group id by name.
	 * chown, fattr - change tty ownership
	 * flock - locking disk files
	 */
	if (pledge("stdio rpath wpath proc tty recvfd sendfd getpw"
	    " chown fattr flock", NULL) == -1)
		fatal("pledge");

	if ((env->vmd_ptm_fd = getptmfd()) == -1)
		fatal("getptmfd %s", PATH_PTMDEV);

	if (parse_config(env->vmd_conffile) == -1) {
		proc_kill(&env->vmd_ps);
		exit(1);
	}

	if (env->vmd_noaction) {
		fprintf(stderr, "configuration OK\n");
		proc_kill(&env->vmd_ps);
		exit(0);
	}

	/*
	 * Send VMM device fd to vmm proc.  Send a DUP, not env->vmd_vmm_fd itself:
	 * imsg fd-passing CLOSES the sender's fd after the send, and M3b needs
	 * PROC_PARENT to retain a live /dev/vmm so it can hand one to a
	 * PARENT-launched transparent viofs (parent_launch_viofs).  Without this
	 * env->vmd_vmm_fd is stale and the launched device's VMM_IOC_SHAREMEM fails.
	 */
	{
		int vmmfd_send = dup(env->vmd_vmm_fd);

		if (vmmfd_send == -1)
			fatal("dup vmd_fd for vmm");
		proc_compose_imsg(&env->vmd_ps, PROC_VMM,
		    IMSG_VMDOP_RECEIVE_VMM_FD, -1, vmmfd_send, NULL, 0);
	}

	/* Send PSP device fd to vmm proc. */
	if (env->vmd_psp_fd != -1) {
		proc_compose_imsg(&env->vmd_ps, PROC_VMM,
		    IMSG_VMDOP_RECEIVE_PSP_FD, -1, env->vmd_psp_fd, NULL, 0);
	}

	/* Send shared global configuration to all children */
	if (config_setconfig(env) == -1)
		return (-1);

	TAILQ_FOREACH(vsw, env->vmd_switches, sw_entry) {
		if (vsw->sw_running)
			continue;
		if (vm_priv_brconfig(&env->vmd_ps, vsw) == -1) {
			log_warn("%s: failed to create switch %s",
			    __func__, vsw->sw_name);
			switch_remove(vsw);
			return (-1);
		}
	}

	if (!(env->vmd_cfg.cfg_flags & VMD_CFG_STAGGERED_START)) {
		env->vmd_cfg.delay.tv_sec = VMD_DEFAULT_STAGGERED_START_DELAY;
		if (sysctl(ncpu_mib, nitems(ncpu_mib), &ncpus, &ncpus_sz, NULL, 0) == -1)
			ncpus = 1;
		env->vmd_cfg.parallelism = ncpus;
		log_debug("%s: setting staggered start configuration to "
		    "parallelism: %d and delay: %lld",
		    __func__, ncpus, (long long) env->vmd_cfg.delay.tv_sec);
	}

	log_debug("%s: starting vms in staggered fashion", __func__);
	evtimer_set(&staggered_start_timer, start_vm_batch, NULL);
	/* start first batch */
	start_vm_batch(0, 0, NULL);

	return (0);
}

int
vmd_reload(unsigned int reset, const char *filename)
{
	struct vmd_vm		*vm, *next_vm;
	struct vmd_switch	*vsw;
	int			 reload = 0;

	if (vmd_stopping) {
		log_warnx("%s: vmd is stopping its vms, not reloading",
		    __func__);
		return (-1);
	}

	/* Switch back to the default config file */
	if (filename == NULL || *filename == '\0') {
		filename = env->vmd_conffile;
		reload = 1;
	}

	log_debug("%s: level %d config file %s", __func__, reset, filename);

	if (reset) {
		/* Purge the configuration */
		config_purge(env, reset);
		config_setreset(env, reset);
	} else {
		/*
		 * Load or reload the configuration.
		 *
		 * Reloading removes all non-running VMs before processing the
		 * config file, whereas loading only adds to the existing list
		 * of VMs.
		 */

		if (reload) {
			TAILQ_FOREACH_SAFE(vm, env->vmd_vms, vm_entry,
			    next_vm) {
				if (!(vm->vm_state & VM_STATE_RUNNING)) {
					DPRINTF("%s: calling vm_remove",
					    __func__);
					vm_remove(vm, __func__);
				}
			}
		}

		if (parse_config(filename) == -1) {
			log_debug("%s: failed to load config file %s",
			    __func__, filename);
			return (-1);
		}

		if (reload) {
			/* Update shared global configuration in all children */
			if (config_setconfig(env) == -1)
				return (-1);
		}

		TAILQ_FOREACH(vsw, env->vmd_switches, sw_entry) {
			if (vsw->sw_running)
				continue;
			if (vm_priv_brconfig(&env->vmd_ps, vsw) == -1) {
				log_warn("%s: failed to create switch %s",
				    __func__, vsw->sw_name);
				switch_remove(vsw);
				return (-1);
			}
		}

		log_debug("%s: starting vms in staggered fashion", __func__);
		evtimer_set(&staggered_start_timer, start_vm_batch, NULL);
		/* start first batch */
		start_vm_batch(0, 0, NULL);

		}

	return (0);
}

void
vmd_shutdown(void)
{
	struct vmd_vm	*vm, *vm_next;

	log_debug("%s: performing shutdown", __func__);

	TAILQ_FOREACH_SAFE(vm, env->vmd_vms, vm_entry, vm_next) {
		vm_remove(vm, __func__);
	}

	proc_kill(&env->vmd_ps);
	free(env);

	log_warnx("terminating");
	exit(0);
}

struct vmd_vm *
vm_getbyvmid(uint32_t vmid)
{
	struct vmd_vm	*vm;

	if (vmid == 0)
		return (NULL);
	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		if (vm->vm_vmid == vmid)	// XXX check this
			return (vm);
	}

	return (NULL);
}

/* A VM id names a configuration; a launch id names one execution of it. */
struct vmd_vm *
vm_getbylaunchid(uint32_t vmid, uint64_t launchid)
{
	struct vmd_vm	*vm;

	if (launchid == 0 || (vm = vm_getbyvmid(vmid)) == NULL ||
	    vm->vm_params.vmc_launchid != launchid)
		return (NULL);
	return (vm);
}

int
vm_newlaunch(struct vmd_vm *vm)
{
	/* Refuse exhaustion instead of making an old message current again. */
	if (env->vmd_launchid == UINT64_MAX) {
		errno = EOVERFLOW;
		return (-1);
	}
	vm->vm_params.vmc_launchid = ++env->vmd_launchid;
	return (0);
}

struct vmd_vm *
vm_getbyname(const char *name)
{
	struct vmd_vm	*vm;

	if (name == NULL)
		return (NULL);
	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		if (strcmp(vm->vm_params.vmc_name, name) == 0)
			return (vm);
	}

	return (NULL);
}

struct vmd_vm *
vm_getbypid(pid_t pid)
{
	struct vmd_vm	*vm;

	TAILQ_FOREACH(vm, env->vmd_vms, vm_entry) {
		if (vm->vm_pid == pid)
			return (vm);
	}

	return (NULL);
}

void
vm_stop(struct vmd_vm *vm, int keeptty, const char *caller)
{
	struct privsep	*ps = &env->vmd_ps;
	unsigned int	 i, j;

	if (vm == NULL)
		return;

	log_debug("%s: %s %s stopping vm %d%s",
	    __func__, ps->ps_title[privsep_process], caller,
	    vm->vm_vmid, keeptty ? ", keeping tty open" : "");

	vm->vm_state &= ~(VM_STATE_RUNNING | VM_STATE_SHUTDOWN);
	vm->vm_params.vmc_launchid = 0;
	/* Command-line CPU counts override one boot, not vm.conf. */
	vm->vm_params.vmc_ncpus = vm->vm_ncpus_config;

	if (vm->vm_iev.ibuf.fd != -1) {
		event_del(&vm->vm_iev.ev);
		close(vm->vm_iev.ibuf.fd);
		vm->vm_iev.ibuf.fd = -1;
	}
	for (i = 0; i < VM_MAX_DISKS_PER_VM; i++) {
		for (j = 0; j < VM_MAX_BASE_PER_DISK; j++) {
			if (vm->vm_disks[i][j] != -1) {
				close(vm->vm_disks[i][j]);
				vm->vm_disks[i][j] = -1;
			}
		}
	}
	for (i = 0; i < VM_MAX_NICS_PER_VM; i++) {
		if (vm->vm_ifs[i].vif_fd != -1) {
			close(vm->vm_ifs[i].vif_fd);
			vm->vm_ifs[i].vif_fd = -1;
		}
		free(vm->vm_ifs[i].vif_name);
		free(vm->vm_ifs[i].vif_switch);
		free(vm->vm_ifs[i].vif_group);
		vm->vm_ifs[i].vif_name = NULL;
		vm->vm_ifs[i].vif_switch = NULL;
		vm->vm_ifs[i].vif_group = NULL;
	}
	if (vm->vm_kernel != -1) {
		close(vm->vm_kernel);
		vm->vm_kernel = -1;
	}
	if (vm->vm_nvram != -1) {
		close(vm->vm_nvram);
		vm->vm_nvram = -1;
	}
	if (vm->vm_cdrom != -1) {
		close(vm->vm_cdrom);
		vm->vm_cdrom = -1;
	}
	if (!keeptty) {
		vm_closetty(vm);
		vm->vm_uid = 0;
	}
}

void
vm_remove(struct vmd_vm *vm, const char *caller)
{
	struct privsep	*ps = &env->vmd_ps;

	if (vm == NULL)
		return;

	log_debug("%s: %s %s removing vm %d from running config",
	    __func__, ps->ps_title[privsep_process], caller,
	    vm->vm_vmid);

	TAILQ_REMOVE(env->vmd_vms, vm, vm_entry);

	vm_stop(vm, 0, caller);
	free(vm->vm_kernel_path);
	free(vm->vm_nvram_path);
	free(vm);
}

int
vm_claimid(const char *name, int uid, uint32_t *id)
{
	struct name2id *n2i = NULL;

	TAILQ_FOREACH(n2i, env->vmd_known, entry)
		if (strcmp(n2i->name, name) == 0 && n2i->uid == uid)
			goto out;

	if (++env->vmd_nvm == 0) {
		log_warnx("too many vms");
		return (-1);
	}
	if ((n2i = calloc(1, sizeof(struct name2id))) == NULL) {
		log_warnx("could not alloc vm name");
		return (-1);
	}
	n2i->id = env->vmd_nvm;
	n2i->uid = uid;
	if (strlcpy(n2i->name, name, sizeof(n2i->name)) >= sizeof(n2i->name)) {
		log_warnx("vm name too long");
		free(n2i);
		return (-1);
	}
	TAILQ_INSERT_TAIL(env->vmd_known, n2i, entry);

out:
	*id = n2i->id;
	return (0);
}

int
vm_register(struct privsep *ps, struct vmop_create_params *vmc,
    struct vmd_vm **ret_vm, uint32_t id, uid_t uid)
{
	struct vmd_vm		*vm = NULL, *vm_parent = NULL;
	struct vmop_owner	*vmo = NULL;
	uint32_t		 nid, rng;
	unsigned int		 i, j;
	struct vmd_switch	*sw;
	char			*s;
	int			 ret = 0;

	*ret_vm = NULL;

	/*
	 * Bound the counts that index the request's fixed arrays before
	 * vm_instance() walks them.
	 */
	if (vmc->vmc_ndisks > VM_MAX_DISKS_PER_VM) {
		log_warnx("invalid number of disks");
		errno = EINVAL;
		return (-1);
	} else if (vmc->vmc_nnics > VM_MAX_NICS_PER_VM) {
		log_warnx("invalid number of interfaces");
		errno = EINVAL;
		return (-1);
	} else if (vmc->vmc_nshares > VM_MAX_SHARES_PER_VM) {
		log_warnx("invalid number of shares");
		errno = EINVAL;
		return (-1);
	}

	/* Check if this is an instance of another VM */
	if ((ret = vm_instance(ps, &vm_parent, vmc, uid)) != 0) {
		errno = ret; /* XXX might set invalid errno */
		return (-1);
	}

	errno = 0;
	*ret_vm = NULL;

	if ((vm = vm_getbyname(vmc->vmc_name)) != NULL ||
	    (vm = vm_getbyvmid(vmc->vmc_id)) != NULL) {
		if (vm_checkperm(vm, &vm->vm_params.vmc_owner,
		    uid) != 0) {
			errno = EPERM;
			goto fail;
		}
		*ret_vm = vm;
		errno = EALREADY;
		goto fail;
	}

	if (vm_parent != NULL)
		vmo = &vm_parent->vm_params.vmc_insowner;

	/* non-root users can only start existing VMs or instances */
	if (vm_checkperm(NULL, vmo, uid) != 0) {
		log_warnx("permission denied");
		errno = EPERM;
		goto fail;
	}
	if (vmc->vmc_flags == 0) {
		log_warnx("invalid configuration, no devices");
		errno = VMD_DISK_MISSING;
		goto fail;
	}
	if (vmc->vmc_ncpus == 0)
		vmc->vmc_ncpus = 1;
	if (vmc->vmc_memranges[0].vmr_size == 0)
		vmc->vmc_memranges[0].vmr_size = VM_DEFAULT_MEMORY;
	if (vmc->vmc_ncpus > VMM_MAX_VCPUS_PER_VM) {
		log_warnx("invalid number of CPUs");
		goto fail;
	} else if (vmc->vmc_nmemranges > VMM_MAX_MEM_RANGES) {
		log_warnx("invalid number of memory ranges");
		goto fail;
	} else if ((vmc->vmc_flags & VMOP_CREATE_KERNEL) == 0 &&
	    vmc->vmc_ndisks == 0 && strlen(vmc->vmc_cdrom) == 0) {
		log_warnx("no kernel or disk/cdrom specified");
		goto fail;
	} else if (strlen(vmc->vmc_name) == 0) {
		log_warnx("invalid VM name");
		goto fail;
	} else if (*vmc->vmc_name == '-' || *vmc->vmc_name == '.' ||
	    *vmc->vmc_name == '_') {
		log_warnx("invalid VM name");
		goto fail;
	} else {
		for (s = vmc->vmc_name; *s != '\0'; ++s) {
			if (!(isalnum((unsigned char)*s) || *s == '.' || \
			    *s == '-' || *s == '_')) {
				log_warnx("invalid VM name");
				goto fail;
			}
		}
	}

	if ((vm = calloc(1, sizeof(*vm))) == NULL)
		goto fail;

	memcpy(&vm->vm_params, vmc, sizeof(vm->vm_params));
	/* Only the parent allocates launch identities, never control clients. */
	vm->vm_params.vmc_launchid = 0;
	vmc = &vm->vm_params;
	vm->vm_ncpus_config = vmc->vmc_ncpus;
	vm->vm_pid = -1;
	vm->vm_tty = -1;
	vm->vm_fd = -1;
	vm->vm_kernel = -1;
	vm->vm_nvram = -1;
	vm->vm_state &= ~VM_STATE_PAUSED;

	if (vmc->vmc_kernel > -1)
		vm->vm_kernel = vmc->vmc_kernel;

	for (i = 0; i < VM_MAX_DISKS_PER_VM; i++)
		for (j = 0; j < VM_MAX_BASE_PER_DISK; j++)
			vm->vm_disks[i][j] = -1;
	for (i = 0; i < VM_MAX_NICS_PER_VM; i++)
		vm->vm_ifs[i].vif_fd = -1;
	for (i = 0; i < vmc->vmc_nnics; i++) {
		if ((sw = switch_getbyname(vmc->vmc_ifswitch[i])) != NULL) {
			/* inherit per-interface flags from the switch */
			vmc->vmc_ifflags[i] |= (sw->sw_flags & VMIFF_OPTMASK);
		}

		/*
		 * If the MAC address is zero, always randomize it in vmd(8)
		 * because we cannot rely on the guest OS to do the right
		 * thing like OpenBSD does.  Based on ether_fakeaddr()
		 * from the kernel, incremented by one to differentiate
		 * the source.
		 */
		if (memcmp(zero_mac, &vmc->vmc_macs[i], ETHER_ADDR_LEN) == 0) {
			rng = arc4random();
			vmc->vmc_macs[i][0] = 0xfe;
			vmc->vmc_macs[i][1] = 0xe1;
			vmc->vmc_macs[i][2] = 0xba + 1;
			vmc->vmc_macs[i][3] = 0xd0 | ((i + 1) & 0xf);
			vmc->vmc_macs[i][4] = rng;
			vmc->vmc_macs[i][5] = rng >> 8;
		}
	}
	vm->vm_cdrom = -1;
	vm->vm_iev.ibuf.fd = -1;

	/*
	 * Assign a new internal Id if not specified and we succeed in
	 * claiming a new Id.
	 */
	if (id != 0)
		vm->vm_vmid = id;
	else if (vm_claimid(vmc->vmc_name, uid, &nid) == -1)
		goto fail;
	else
		vm->vm_vmid = nid;

	log_debug("%s: registering vm %d", __func__, vm->vm_vmid);
	TAILQ_INSERT_TAIL(env->vmd_vms, vm, vm_entry);

	*ret_vm = vm;
	return (0);
 fail:
	if (errno == 0)
		errno = EINVAL;
	return (-1);
}

int
vm_instance(struct privsep *ps, struct vmd_vm **vm_parent,
    struct vmop_create_params *vmc, uid_t uid)
{
	char				*name;
	struct vmop_create_params	*vmc_parent;
	unsigned int			 i, j;

	/* return without error if the parent is NULL (nothing to inherit) */
	if ((vmc->vmc_flags & VMOP_CREATE_INSTANCE) == 0 ||
	    vmc->vmc_instance[0] == '\0')
		return (0);

	if ((*vm_parent = vm_getbyname(vmc->vmc_instance)) == NULL)
		return (VMD_PARENT_INVALID);

	vmc_parent = &(*vm_parent)->vm_params;

	/* Are we allowed to create an instance from this VM? */
	if (vm_checkperm(NULL, &vmc_parent->vmc_insowner, uid) != 0) {
		log_warnx("vm \"%s\" no permission to create vm instance",
		    vmc->vmc_name);
		return (ENAMETOOLONG);
	}

	name = vmc->vmc_name;

	if (vm_getbyname(name) != NULL || vm_getbyvmid(vmc->vmc_id) != NULL)
		return (EPROCLIM);

	/* CPU */
	if (vmc->vmc_ncpus == 0)
		vmc->vmc_ncpus = vmc_parent->vmc_ncpus;
	if (vm_checkinsflag(vmc_parent, VMOP_CREATE_CPU, uid) != 0 &&
	    vmc->vmc_ncpus != vmc_parent->vmc_ncpus) {
		log_warnx("vm \"%s\" no permission to set cpus", name);
		return (EPERM);
	}

	/* memory */
	if (vmc->vmc_memranges[0].vmr_size == 0)
		vmc->vmc_memranges[0].vmr_size =
		    vmc_parent->vmc_memranges[0].vmr_size;
	if (vm_checkinsflag(vmc_parent, VMOP_CREATE_MEMORY, uid) != 0 &&
	    vmc->vmc_memranges[0].vmr_size !=
	    vmc_parent->vmc_memranges[0].vmr_size) {
		log_warnx("vm \"%s\" no permission to set memory", name);
		return (EPERM);
	}

	/* disks cannot be inherited */
	if (vm_checkinsflag(vmc_parent, VMOP_CREATE_DISK, uid) != 0 &&
	    vmc->vmc_ndisks) {
		log_warnx("vm \"%s\" no permission to set disks", name);
		return (EPERM);
	}
	for (i = 0; i < vmc->vmc_ndisks; i++) {
		/* Check if this disk is already used in the parent */
		for (j = 0; j < vmc_parent->vmc_ndisks; j++) {
			if (strcmp(vmc->vmc_disks[i],
			    vmc_parent->vmc_disks[j]) == 0) {
				log_warnx("vm \"%s\" disk %s cannot be reused",
				    name, vmc->vmc_disks[i]);
				return (EBUSY);
			}
		}
		vmc->vmc_checkaccess |= VMOP_CREATE_DISK;
	}

	/* interfaces */
	if (vmc->vmc_nnics > 0 &&
	    vm_checkinsflag(vmc_parent, VMOP_CREATE_NETWORK, uid) != 0 &&
	    vmc->vmc_nnics != vmc_parent->vmc_nnics) {
		log_warnx("vm \"%s\" no permission to set interfaces", name);
		return (EPERM);
	}
	for (i = 0; i < vmc_parent->vmc_nnics; i++) {
		/* Interface got overwritten */
		if (i < vmc->vmc_nnics)
			continue;

		/* Copy interface from parent */
		vmc->vmc_ifflags[i] = vmc_parent->vmc_ifflags[i];
		(void)strlcpy(vmc->vmc_ifnames[i], vmc_parent->vmc_ifnames[i],
		    sizeof(vmc->vmc_ifnames[i]));
		(void)strlcpy(vmc->vmc_ifswitch[i], vmc_parent->vmc_ifswitch[i],
		    sizeof(vmc->vmc_ifswitch[i]));
		(void)strlcpy(vmc->vmc_ifgroup[i], vmc_parent->vmc_ifgroup[i],
		    sizeof(vmc->vmc_ifgroup[i]));
		memcpy(vmc->vmc_macs[i], vmc_parent->vmc_macs[i],
		    sizeof(vmc->vmc_macs[i]));
		vmc->vmc_ifrdomain[i] = vmc_parent->vmc_ifrdomain[i];
		vmc->vmc_nnics++;
	}
	for (i = 0; i < vmc->vmc_nnics; i++) {
		for (j = 0; j < vmc_parent->vmc_nnics; j++) {
			if (memcmp(zero_mac, vmc->vmc_macs[i],
			    sizeof(vmc->vmc_macs[i])) != 0 &&
			    memcmp(vmc_parent->vmc_macs[i], vmc->vmc_macs[i],
			    sizeof(vmc->vmc_macs[i])) != 0) {
				log_warnx("vm \"%s\" lladdr cannot be reused",
				    name);
				return (EBUSY);
			}
			if (strlen(vmc->vmc_ifnames[i]) &&
			    strcmp(vmc->vmc_ifnames[i],
			    vmc_parent->vmc_ifnames[j]) == 0) {
				log_warnx("vm \"%s\" %s cannot be reused",
				    vmc->vmc_ifnames[i], name);
				return (EBUSY);
			}
		}
	}

	/* kernel */
	if (vmc->vmc_kernel > -1 || ((*vm_parent)->vm_kernel_path != NULL &&
	    strnlen((*vm_parent)->vm_kernel_path, PATH_MAX) < PATH_MAX)) {
		if (vm_checkinsflag(vmc_parent, VMOP_CREATE_KERNEL, uid) != 0) {
			log_warnx("vm \"%s\" no permission to set boot image",
			    name);
			return (EPERM);
		}
		vmc->vmc_checkaccess |= VMOP_CREATE_KERNEL;
	}

	/* cdrom */
	if (strlen(vmc->vmc_cdrom) > 0) {
		if (vm_checkinsflag(vmc_parent, VMOP_CREATE_CDROM, uid) != 0) {
			log_warnx("vm \"%s\" no permission to set cdrom", name);
			return (EPERM);
		}
		vmc->vmc_checkaccess |= VMOP_CREATE_CDROM;
	} else if (strlcpy(vmc->vmc_cdrom, vmc_parent->vmc_cdrom,
	    sizeof(vmc->vmc_cdrom)) >= sizeof(vmc->vmc_cdrom)) {
		log_warnx("vm \"%s\" cdrom name too long", name);
		return (EINVAL);
	}

	/*
	 * shares give the guest host file system access and there is no
	 * "allow instance" permission for them: only root may set them.
	 * Instances do not inherit the parent's shares.
	 */
	if (vmc->vmc_nshares != 0 && uid != 0) {
		log_warnx("vm \"%s\" no permission to set shares", name);
		return (EPERM);
	}

	/* user */
	if (vmc->vmc_owner.uid == 0)
		vmc->vmc_owner.uid = vmc_parent->vmc_owner.uid;
	else if (vmc->vmc_owner.uid != uid &&
	    vmc->vmc_owner.uid != vmc_parent->vmc_owner.uid) {
		log_warnx("vm \"%s\" user mismatch", name);
		return (EPERM);
	}

	/* group */
	if (vmc->vmc_owner.gid == 0)
		vmc->vmc_owner.gid = vmc_parent->vmc_owner.gid;
	else if (vmc->vmc_owner.gid != vmc_parent->vmc_owner.gid) {
		log_warnx("vm \"%s\" group mismatch", name);
		return (EPERM);
	}

	/* child instances */
	if (vmc->vmc_insflags) {
		log_warnx("vm \"%s\" cannot change instance permissions", name);
		return (EPERM);
	}
	if (vmc_parent->vmc_insflags & VMOP_CREATE_INSTANCE) {
		vmc->vmc_insowner.gid = vmc_parent->vmc_insowner.gid;
		vmc->vmc_insowner.uid = vmc_parent->vmc_insowner.uid;
		vmc->vmc_insflags = vmc_parent->vmc_insflags;
	} else {
		vmc->vmc_insowner.gid = 0;
		vmc->vmc_insowner.uid = 0;
		vmc->vmc_insflags = 0;
	}

	/* finished, remove instance flags */
	vmc->vmc_flags &= ~VMOP_CREATE_INSTANCE;

	return (0);
}

/*
 * vm_checkperm
 *
 * Checks if the user represented by the 'uid' parameter is allowed to
 * manipulate the VM described by the 'vm' parameter (or connect to said VM's
 * console.)
 *
 * Parameters:
 *  vm: the VM whose permission is to be checked
 *  vmo: the required uid/gid to be checked
 *  uid: the user ID of the user making the request
 *
 * Return values:
 *   0: the permission should be granted
 *  -1: the permission check failed (also returned if vm == null)
 */
int
vm_checkperm(struct vmd_vm *vm, struct vmop_owner *vmo, uid_t uid)
{
	struct group	*gr;
	struct passwd	*pw;
	char		**grmem;

	/* root has no restrictions */
	if (uid == 0)
		return (0);

	if (vmo == NULL)
		return (-1);

	/* check user */
	if (vm == NULL) {
		if  (vmo->uid == uid)
			return (0);
	} else {
		/*
		 * check user of running vm (the owner of a running vm can
		 * be different to (or more specific than) the configured owner.
		 */
		if (((vm->vm_state & VM_STATE_RUNNING) && vm->vm_uid == uid) ||
		    (!(vm->vm_state & VM_STATE_RUNNING) && vmo->uid == uid))
			return (0);
	}

	/* check groups */
	if (vmo->gid != -1) {
		if ((pw = getpwuid(uid)) == NULL)
			return (-1);
		if (pw->pw_gid == vmo->gid)
			return (0);
		if ((gr = getgrgid(vmo->gid)) != NULL) {
			for (grmem = gr->gr_mem; *grmem; grmem++)
				if (strcmp(*grmem, pw->pw_name) == 0)
					return (0);
		}
	}

	return (-1);
}

/*
 * vm_checkinsflag
 *
 * Checks whether the non-root user is allowed to set an instance option.
 *
 * Parameters:
 *  vmc: the VM create parameters
 *  flag: the flag to be checked
 *  uid: the user ID of the user making the request
 *
 * Return values:
 *   0: the permission should be granted
 *  -1: the permission check failed (also returned if vm == null)
 */
int
vm_checkinsflag(struct vmop_create_params *vmc, unsigned int flag, uid_t uid)
{
	/* root has no restrictions */
	if (uid == 0)
		return (0);

	if ((vmc->vmc_insflags & flag) == 0)
		return (-1);

	return (0);
}

/*
 * vm_checkaccess
 *
 * Checks if the user represented by the 'uid' parameter is allowed to
 * access the file described by the 'path' parameter.
 *
 * Parameters:
 *  fd: the file descriptor of the opened file
 *  uflag: check if the userid has access to the file
 *  uid: the user ID of the user making the request
 *  amode: the access flags of R_OK and W_OK
 *
 * Return values:
 *   0: the permission should be granted
 *  -1: the permission check failed
 */
int
vm_checkaccess(int fd, unsigned int uflag, uid_t uid, int amode)
{
	struct group	*gr;
	struct passwd	*pw;
	char		**grmem;
	struct stat	 st;
	mode_t		 mode;

	if (fd == -1)
		return (-1);

	/*
	 * File has to be accessible and a regular file
	 */
	if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode))
		return (-1);

	/* root has no restrictions */
	if (uid == 0 || uflag == 0)
		return (0);

	/* check other */
	mode = amode & W_OK ? S_IWOTH : 0;
	mode |= amode & R_OK ? S_IROTH : 0;
	if ((st.st_mode & mode) == mode)
		return (0);

	/* check user */
	mode = amode & W_OK ? S_IWUSR : 0;
	mode |= amode & R_OK ? S_IRUSR : 0;
	if (uid == st.st_uid && (st.st_mode & mode) == mode)
		return (0);

	/* check groups */
	mode = amode & W_OK ? S_IWGRP : 0;
	mode |= amode & R_OK ? S_IRGRP : 0;
	if ((st.st_mode & mode) != mode)
		return (-1);
	if ((pw = getpwuid(uid)) == NULL)
		return (-1);
	if (pw->pw_gid == st.st_gid)
		return (0);
	if ((gr = getgrgid(st.st_gid)) != NULL) {
		for (grmem = gr->gr_mem; *grmem; grmem++)
			if (strcmp(*grmem, pw->pw_name) == 0)
				return (0);
	}

	return (-1);
}

int
vm_opentty(struct vmd_vm *vm)
{
	struct stat		 st;
	struct group		*gr;
	uid_t			 uid;
	gid_t			 gid;
	mode_t			 mode;
	int			 on = 1, tty_slave;

	/*
	 * Open tty with pre-opened PTM fd
	 */
	if (fdopenpty(env->vmd_ptm_fd, &vm->vm_tty, &tty_slave, vm->vm_ttyname,
	    NULL, NULL) == -1) {
		log_warn("fdopenpty");
		return (-1);
	}
	close(tty_slave);

	/*
	 * We use user ioctl(2) mode to pass break commands.
	 */
	if (ioctl(vm->vm_tty, TIOCUCNTL, &on) == -1) {
		log_warn("could not enable user ioctl mode on %s",
		    vm->vm_ttyname);
		goto fail;
	}

	uid = vm->vm_uid;
	gid = vm->vm_params.vmc_owner.gid;

	if (vm->vm_params.vmc_owner.gid != -1) {
		mode = 0660;
	} else if ((gr = getgrnam("tty")) != NULL) {
		gid = gr->gr_gid;
		mode = 0620;
	} else {
		mode = 0600;
		gid = 0;
	}

	log_debug("%s: vm %s tty %s uid %d gid %d mode %o", __func__,
	    vm->vm_params.vmc_name, vm->vm_ttyname, uid, gid, mode);

	/*
	 * Change ownership and mode of the tty as required.
	 * Loosely based on the implementation of sshpty.c
	 */
	if (fstat(vm->vm_tty, &st) == -1) {
		log_warn("fstat failed for %s", vm->vm_ttyname);
		goto fail;
	}

	if (st.st_uid != uid || st.st_gid != gid) {
		if (chown(vm->vm_ttyname, uid, gid) == -1) {
			log_warn("chown %s %d %d failed, uid %d",
			    vm->vm_ttyname, uid, gid, getuid());

			/* Ignore failure on read-only filesystems */
			if (!((errno == EROFS) &&
			    (st.st_uid == uid || st.st_uid == 0)))
				goto fail;
		}
	}

	if ((st.st_mode & (S_IRWXU|S_IRWXG|S_IRWXO)) != mode) {
		if (chmod(vm->vm_ttyname, mode) == -1) {
			log_warn("chmod %s %o failed, uid %d",
			    vm->vm_ttyname, mode, getuid());

			/* Ignore failure on read-only filesystems */
			if (!((errno == EROFS) &&
			    (st.st_uid == uid || st.st_uid == 0)))
				goto fail;
		}
	}

	return (0);
 fail:
	vm_closetty(vm);
	return (-1);
}

void
vm_closetty(struct vmd_vm *vm)
{
	if (vm->vm_tty != -1) {
		/* Release and close the tty */
		if (fchown(vm->vm_tty, 0, 0) == -1)
			log_warn("chown %s 0 0 failed", vm->vm_ttyname);
		if (fchmod(vm->vm_tty, 0666) == -1)
			log_warn("chmod %s 0666 failed", vm->vm_ttyname);
		close(vm->vm_tty);
		vm->vm_tty = -1;
	}
	memset(&vm->vm_ttyname, 0, sizeof(vm->vm_ttyname));
}

void
switch_remove(struct vmd_switch *vsw)
{
	if (vsw == NULL)
		return;

	TAILQ_REMOVE(env->vmd_switches, vsw, sw_entry);

	free(vsw->sw_group);
	free(vsw->sw_name);
	free(vsw);
}

struct vmd_switch *
switch_getbyname(const char *name)
{
	struct vmd_switch	*vsw;

	if (name == NULL)
		return (NULL);
	TAILQ_FOREACH(vsw, env->vmd_switches, sw_entry) {
		if (strcmp(vsw->sw_name, name) == 0)
			return (vsw);
	}

	return (NULL);
}

uint32_t
prefixlen2mask(uint8_t prefixlen)
{
	if (prefixlen == 0)
		return (0);

	if (prefixlen > 32)
		prefixlen = 32;

	return (htonl(0xffffffff << (32 - prefixlen)));
}

void
prefixlen2mask6(uint8_t prefixlen, struct in6_addr *mask)
{
	struct in6_addr	 s6;
	int		 i;

	if (prefixlen > 128)
		prefixlen = 128;

	memset(&s6, 0, sizeof(s6));
	for (i = 0; i < prefixlen / 8; i++)
		s6.s6_addr[i] = 0xff;
	i = prefixlen % 8;
	if (i)
		s6.s6_addr[prefixlen / 8] = 0xff00 >> i;

	memcpy(mask, &s6, sizeof(s6));
}

void
getmonotime(struct timeval *tv)
{
	struct timespec	 ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		fatal("clock_gettime");

	TIMESPEC_TO_TIMEVAL(tv, &ts);
}

static inline void
vm_terminate(struct vmd_vm *vm, const char *caller)
{
	if (vm->vm_from_config)
		vm_stop(vm, 0, caller);
	else {
		/* vm_remove calls vm_stop */
		vm_remove(vm, caller);
	}
}

/*
 * Start a vm again after its guest rebooted; the caller has stopped it
 * but kept the tty open. If that fails, log why and leave the vm stopped
 * like one that shut down. The vm may be freed on return.
 */
static void
vm_restart(struct privsep *ps, struct vmd_vm *vm)
{
	char		 name[VMM_MAX_NAME_LEN];
	const char	*reason;
	uint32_t	 id = vm->vm_vmid;
	int		 ret;

	(void)strlcpy(name, vm->vm_params.vmc_name, sizeof(name));
	if ((ret = config_setvm(ps, vm, (uint32_t)-1, vm->vm_uid)) == 0)
		return;

	/*
	 * config_setvm() has logged the details. It has stopped the vm, or
	 * removed one not from vm.conf, unless it returned early, as at the
	 * restart rate limit: that leaves the tty open and owned by the
	 * vm's user. Terminate what is left like a vm that shut down, and
	 * reset the rate limit, so that a later "vmctl start" starts it
	 * from a clean state.
	 */
	vm = vm_getbyvmid(id);
	if (vm != NULL && vm->vm_start_limit >= VM_START_RATE_LIMIT)
		reason = "restarted too quickly";
	else
		reason = vm_start_errstr(ret);
	log_warnx("%s: vm %s rebooted but could not be restarted (%s), "
	    "leaving it stopped", __func__, name, reason);
	if (vm != NULL) {
		vm->vm_start_limit = 0;
		vm_terminate(vm, __func__);
	}
}

/*
 * Describe a config_setvm() error for the log.
 */
static const char *
vm_start_errstr(int error)
{
	switch (error) {
	case VMD_BIOS_MISSING:
		return ("BIOS image not found");
	case VMD_DISK_MISSING:
		return ("cannot open disk image");
	case VMD_CDROM_MISSING:
		return ("cannot open cdrom image");
	case VMD_NVRAM_MISSING:
		return ("cannot open nvram file");
	case VMD_NVRAM_INVALID:
		return ("nvram file or boot image is not usable for UEFI variables");
	}
	if (error > 0)
		return (strerror(error));
	return ("see previous messages");
}

/*
 * Utility function for closing vm file descriptors. Assumes an fd of -1 was
 * already closed or never opened.
 *
 * Returns 0 on success, otherwise -1 on failure.
 */
int
close_fd(int fd)
{
	int	ret;

	if (fd == -1)
		return (0);

#ifdef POSIX_CLOSE_RESTART
	do { ret = close(fd); } while (ret == -1 && errno == EINTR);
#else
	ret = close(fd);
#endif /* POSIX_CLOSE_RESTART */

	if (ret == -1 && errno == EIO)
		log_warn("%s(%d)", __func__, fd);

	return (ret);
}


void
vmop_result_read(struct imsg *imsg, struct vmop_result *vmr)
{
	if (imsg_get_data(imsg, vmr, sizeof(*vmr)))
		fatal("%s", __func__);

	vmr->vmr_ttyname[sizeof(vmr->vmr_ttyname) - 1] = '\0';
}

void
vmop_info_result_read(struct imsg *imsg, struct vmop_info_result *vir)
{
	if (imsg_get_data(imsg, vir, sizeof(*vir)))
		fatal("%s", __func__);

	vir->vir_name[sizeof(vir->vir_name) - 1] = '\0';
	vir->vir_ttyname[sizeof(vir->vir_ttyname) - 1] = '\0';
}

void
vmop_id_read(struct imsg *imsg, struct vmop_id *vid)
{
	if (imsg_get_data(imsg, vid, sizeof(*vid)))
		fatal("%s", __func__);

	vid->vid_name[sizeof(vid->vid_name) - 1] = '\0';
}

void
vmop_ifreq_read(struct imsg *imsg, struct vmop_ifreq *vfr)
{
	if (imsg_get_data(imsg, vfr, sizeof(*vfr)))
		fatal("%s", __func__);

	vfr->vfr_name[sizeof(vfr->vfr_name) - 1] = '\0';
	vfr->vfr_value[sizeof(vfr->vfr_value) - 1] = '\0';
}

void
vmop_addr_req_read(struct imsg *imsg, struct vmop_addr_req *var)
{
	if (imsg_get_data(imsg, var, sizeof(*var)))
		fatal("%s", __func__);
}

void
vmop_addr_result_read(struct imsg *imsg, struct vmop_addr_result *var)
{
	if (imsg_get_data(imsg, var, sizeof(*var)))
		fatal("%s", __func__);
}

void
vmop_owner_read(struct imsg *imsg, struct vmop_owner *vo)
{
	if (imsg_get_data(imsg, vo, sizeof(*vo)))
		fatal("%s", __func__);
}

void
vmop_dev_launch_read(struct imsg *imsg, struct vmop_dev_launch *vdl)
{
	if (imsg_get_data(imsg, vdl, sizeof(*vdl)))
		fatal("%s", __func__);

	vdl->vdl_vmname[sizeof(vdl->vdl_vmname) - 1] = '\0';
}

void
vmop_create_params_read(struct imsg *imsg, struct vmop_create_params *vmc)
{
	size_t i, n;

	if (imsg_get_data(imsg, vmc, sizeof(*vmc)))
		fatal("%s", __func__);

	vmc->vmc_name[sizeof(vmc->vmc_name) - 1] = '\0';

	n = sizeof(vmc->vmc_disks) / sizeof(vmc->vmc_disks[0]);
	for (i = 0; i < n; i++)
		vmc->vmc_disks[i][sizeof(vmc->vmc_disks[i]) - 1] = '\0';

	n = sizeof(vmc->vmc_shares) / sizeof(vmc->vmc_shares[0]);
	for (i = 0; i < n; i++)
		vmc->vmc_shares[i][sizeof(vmc->vmc_shares[i]) - 1] = '\0';

	n = sizeof(vmc->vmc_share_tag) / sizeof(vmc->vmc_share_tag[0]);
	for (i = 0; i < n; i++)
		vmc->vmc_share_tag[i][sizeof(vmc->vmc_share_tag[i]) - 1] = '\0';

	n = sizeof(vmc->vmc_ifnames) / sizeof(vmc->vmc_ifnames[0]);
	for (i = 0; i < n; i++)
		vmc->vmc_ifnames[i][sizeof(vmc->vmc_ifnames[i]) - 1] = '\0';

	n = sizeof(vmc->vmc_ifswitch) / sizeof(vmc->vmc_ifswitch[0]);
	for (i = 0; i < n; i++)
		vmc->vmc_ifswitch[i][sizeof(vmc->vmc_ifswitch[i]) - 1] = '\0';

	n = sizeof(vmc->vmc_ifgroup) / sizeof(vmc->vmc_ifgroup[0]);
	for (i = 0; i < n; i++)
		vmc->vmc_ifgroup[i][sizeof(vmc->vmc_ifgroup[i]) - 1] = '\0';

	vmc->vmc_cdrom[sizeof(vmc->vmc_cdrom) - 1] = '\0';
	vmc->vmc_instance[sizeof(vmc->vmc_instance) - 1] = '\0';
}

void
vmop_config_read(struct imsg *imsg, struct vmd_config *cfg)
{
	struct vmd_agentx *ax;

	if (imsg_get_data(imsg, cfg, sizeof(*cfg)))
		fatal("%s", __func__);

	ax = &cfg->cfg_agentx;
	ax->ax_path[sizeof(ax->ax_path) - 1] = '\0';
	ax->ax_context[sizeof(ax->ax_context) - 1] = '\0';
}
