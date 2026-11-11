/*
 * Copyright (c) 2026 Niklas Hallqvist <niklas@appli.se>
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

/*
 * Start a vm.conf VM through the parent's real launch path and look at the
 * descriptors the parent keeps.  vmd_reload() parses a vm.conf with a boot
 * image, start_vm_batch() calls config_setvm(), which opens the image and a
 * pty and hands them to the vmm process.  The imsg transport is replaced by
 * a recorder that checks each descriptor and closes it, as imsg does once a
 * message is sent.  The VM ends with a TERMINATE_VM_EVENT passed to
 * vmd_dispatch_vmm(), as the vmm process sends it.  No VM, privileged
 * descriptor or running daemon is needed: the pty comes from /dev/ptm like
 * any terminal's, and releasing it warns that its owner cannot be reset.
 * The case badvm puts a VM that fails to register in front of the one that
 * boots the image and only checks that the second one is registered with it.
 */

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/tree.h>
#include <sys/uio.h>

#include <err.h>
#include <errno.h>
#include <event.h>
#include <fcntl.h>
#include <imsg.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <util.h>

#include "proc.h"
#include "vmd.h"
#include "virtio.h"

#define VMNAME	"setvm"

extern struct vmd *env;
int	vmd_dispatch_vmm(int, struct privsep_proc *, struct imsg *);
int	__real_config_setvm(struct privsep *, struct vmd_vm *, uint32_t,
	    uid_t);

static const char *cases[] = {
	"start", "reboot", "reload", "newlaunch", "badvm"
};

static char dir[] = "/tmp/vmd-setvm.XXXXXXXX";
static char conf[PATH_MAX], image[PATH_MAX], path[PATH_MAX];
static struct stat image_st;
static unsigned int setvm_calls, starts, ends;
static int setvm_ret = -1;
static char *before;		/* descriptors open before the VM is loaded */
static int maxfd;
static int failures;
static int havedir;

static void	fail(const char *, ...)
		    __attribute__((__format__ (printf, 1, 2)));

/* Note a failed check and go on, so that one run shows all the damage. */
static void
fail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vwarnx(fmt, ap);
	va_end(ap);
	failures++;
}

/* Remove the directory however the test ends. */
static void
cleanup(void)
{
	if (!havedir)
		return;
	(void)unlink(conf);
	(void)unlink(image);
	if (rmdir(dir) == -1)
		warn("cannot remove %s", dir);
}

/*
 * The imsg transport.  The vmm process must get the boot image with the
 * VM and the pty at the end; nothing else carries a descriptor here.
 */
int
__wrap_proc_compose_imsg(struct privsep *ps, enum privsep_procid proc,
    uint32_t type, uint32_t peerid, int fd, void *data, size_t len)
{
	struct stat st;

	memset(&st, 0, sizeof(st));
	if (fd != -1 && fstat(fd, &st) == -1) {
		fail("message %u: descriptor %d: %s", type, fd,
		    strerror(errno));
		fd = -1;
	}
	switch (type) {
	case IMSG_VMDOP_START_VM_REQUEST:
		if (proc != PROC_VMM || fd == -1 ||
		    st.st_dev != image_st.st_dev ||
		    st.st_ino != image_st.st_ino)
			fail("START_VM_REQUEST does not carry the boot image");
		starts++;
		break;
	case IMSG_VMDOP_START_VM_END:
		if (proc != PROC_VMM || fd == -1 || !S_ISCHR(st.st_mode))
			fail("START_VM_END does not carry the pty");
		ends++;
		break;
	default:
		if (fd != -1)
			fail("message %u carries descriptor %d", type, fd);
		break;
	}
	if (fd != -1)
		close(fd);
	return (0);
}

int
__wrap_proc_compose(struct privsep *ps, enum privsep_procid proc,
    uint32_t type, void *data, size_t len)
{
	return (__wrap_proc_compose_imsg(ps, proc, type, -1, -1, data, len));
}

/* The real config_setvm(); start_vm_batch() ignores what it returns. */
int
__wrap_config_setvm(struct privsep *ps, struct vmd_vm *vm, uint32_t peerid,
    uid_t uid)
{
	setvm_calls++;
	setvm_ret = __real_config_setvm(ps, vm, peerid, uid);
	return (setvm_ret);
}

int
__wrap_proc_forward_imsg(struct privsep *ps, struct imsg *imsg,
    enum privsep_procid proc, uint32_t peerid)
{
	errx(1, "%s: not reached", __func__);
}

int
__wrap_control_reset(struct control_sock *cs)
{
	errx(1, "%s: not reached", __func__);
}

int
__wrap_vm_priv_ifconfig(struct privsep *ps, struct vmd_vm *vm)
{
	errx(1, "%s: not reached", __func__);
}

/* The test VM has no disk, interface, switch or group. */
int
priv_getiftype(char *ifname, char *type, unsigned int *unitptr)
{
	errx(1, "%s: not reached", __func__);
}

int
priv_findname(const char *name, const char **names)
{
	errx(1, "%s: not reached", __func__);
}

int
priv_validgroup(const char *name)
{
	errx(1, "%s: not reached", __func__);
}

int
vm_priv_brconfig(struct privsep *ps, struct vmd_switch *vsw)
{
	errx(1, "%s: not reached", __func__);
}

int
opentap(char *ifname)
{
	errx(1, "%s: not reached", __func__);
}

enum vm_disk_fmt
virtio_get_disktype(int fd)
{
	errx(1, "%s: not reached", __func__);
}

ssize_t
virtio_qcow2_get_base(int fd, char *path, size_t npath, const char *dpath,
    int flags)
{
	errx(1, "%s: not reached", __func__);
}

static void
snapshot(void)
{
	int fd;

	maxfd = getdtablesize();
	if ((before = calloc(maxfd, 1)) == NULL)
		err(1, NULL);
	for (fd = 0; fd < maxfd; fd++)
		before[fd] = fcntl(fd, F_GETFD) != -1;
}

/* Report each descriptor opened since the snapshot, except one. */
static void
opened(const char *when, int except)
{
	struct stat st;
	int fd;

	for (fd = 0; fd < maxfd; fd++) {
		if (before[fd] || fd == except || fstat(fd, &st) == -1)
			continue;
		if (st.st_dev == image_st.st_dev &&
		    st.st_ino == image_st.st_ino)
			fail("%s: descriptor %d is open on the boot image",
			    when, fd);
		else if (S_ISCHR(st.st_mode))
			fail("%s: descriptor %d is open on a character device",
			    when, fd);
		else
			fail("%s: descriptor %d is open", when, fd);
	}
}

/* The vmm process reports that the VM's process has exited. */
static void
terminated(struct vmd_vm *vm, int result)
{
	struct vmop_result vmr;
	struct privsep_proc proc;
	struct imsgbuf tx, rx;
	struct imsg imsg;
	int pair[2];

	memset(&vmr, 0, sizeof(vmr));
	vmr.vmr_id = vm->vm_vmid;
	vmr.vmr_launchid = vm->vm_params.vmc_launchid;
	vmr.vmr_result = result;
	memset(&proc, 0, sizeof(proc));
	proc.p_ps = &env->vmd_ps;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == -1)
		err(1, "socketpair");
	if (imsgbuf_init(&tx, pair[0]) == -1 ||
	    imsgbuf_init(&rx, pair[1]) == -1)
		err(1, "imsgbuf_init");
	if (imsg_compose(&tx, IMSG_VMDOP_TERMINATE_VM_EVENT, vm->vm_vmid, 0,
	    -1, &vmr, sizeof(vmr)) != 1 || imsgbuf_flush(&tx) == -1 ||
	    imsgbuf_read(&rx) != 1 || imsgbuf_get(&rx, &imsg) <= 0)
		errx(1, "cannot pass TERMINATE_VM_EVENT");
	if (vmd_dispatch_vmm(-1, &proc, &imsg) != 0)
		fail("vmd_dispatch_vmm failed");
	imsg_free(&imsg);
	imsgbuf_clear(&tx);
	imsgbuf_clear(&rx);
	close(pair[0]);
	close(pair[1]);
}

/* After launch n the parent keeps the pty and no descriptor on the image. */
static void
launched(struct vmd_vm *vm, unsigned int n)
{
	char when[32];

	(void)snprintf(when, sizeof(when), "launch %u", n);
	if (setvm_calls != n || setvm_ret != 0)
		fail("launch %u: config_setvm call %u returned %d", n,
		    setvm_calls, setvm_ret);
	if (starts != n || ends != n)
		fail("launch %u: %u START_VM_REQUEST, %u START_VM_END", n,
		    starts, ends);
	if (!(vm->vm_state & VM_STATE_RUNNING))
		fail("launch %u: vm is not running", n);
	if (vm->vm_tty == -1 || fcntl(vm->vm_tty, F_GETFD) == -1)
		fail("launch %u: the parent does not keep the pty", n);
	if (vm->vm_kernel != -1)
		fail("launch %u: the parent keeps vm_kernel %d", n,
		    vm->vm_kernel);
	opened(when, vm->vm_tty);
}

/* Once the VM is stopped the parent holds what it held before. */
static void
stopped(struct vmd_vm *vm)
{
	if (vm->vm_state & VM_STATE_RUNNING)
		fail("vm is still running");
	if (vm->vm_kernel != -1 || vm->vm_tty != -1)
		fail("stopped vm keeps vm_kernel %d, vm_tty %d", vm->vm_kernel,
		    vm->vm_tty);
	opened("stopped", -1);
}

int
main(int argc, char *argv[])
{
	struct vmd vmd;
	struct vmd_vm *vm;
	const char *tc;
	FILE *fp;
	size_t i;
	int fd;

	if (argc != 2)
		errx(1, "usage: %s case", getprogname());
	tc = argv[1];
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		if (strcmp(tc, cases[i]) == 0)
			break;
	if (i == sizeof(cases) / sizeof(cases[0]))
		errx(1, "unknown case %s", tc);

	log_init(1, LOG_DAEMON);
	log_setverbose(0);
	memset(&vmd, 0, sizeof(vmd));
	env = &vmd;
	privsep_process = PROC_PARENT;
	env->vmd_ps.ps_title[PROC_PARENT] = "parent";
	if (config_init(env) == -1)
		errx(1, "config_init");
	env->vmd_cfg.parallelism = 1;
	event_init();
	if ((env->vmd_ptm_fd = getptmfd()) == -1)
		err(1, "getptmfd");

	/* A boot image and a vm.conf that boots it, owned by this user. */
	if (atexit(cleanup) == -1)
		err(1, "atexit");
	if (mkdtemp(dir) == NULL)
		err(1, "mkdtemp");
	havedir = 1;
	(void)snprintf(image, sizeof(image), "%s/bsd", dir);
	(void)snprintf(conf, sizeof(conf), "%s/vm.conf", dir);
	if ((fd = open(image, O_WRONLY | O_CREAT | O_EXCL, 0644)) == -1 ||
	    write(fd, "image", 5) != 5 || fstat(fd, &image_st) == -1 ||
	    close(fd) == -1)
		err(1, "%s", image);
	if (realpath(image, path) == NULL)
		err(1, "%s", image);
	if ((fp = fopen(conf, "wx")) == NULL)
		err(1, "%s", conf);
	/* vm_register() refuses a name that starts with '-'. */
	if (strcmp(tc, "badvm") == 0)
		fprintf(fp, "vm \"-%s\" {\n\tboot \"%s\"\n}\n", VMNAME, image);
	fprintf(fp, "vm \"%s\" {\n\tboot \"%s\"\n\towner %u\n}\n", VMNAME,
	    image, (unsigned int)getuid());
	if (fclose(fp) == EOF)
		err(1, "%s", conf);
	env->vmd_conffile = conf;

	snapshot();
	if (strcmp(tc, "newlaunch") == 0)
		env->vmd_launchid = UINT64_MAX;	/* launch ids are used up */

	if (strcmp(tc, "badvm") == 0) {
		/* The parser must not keep the image of the refused VM. */
		if (vmd_reload(0, conf) != -1)
			fail("a vm.conf with an invalid vm loads");
		if ((vm = vm_getbyname(VMNAME)) == NULL)
			fail("vm %s is not registered", VMNAME);
		else if (vm->vm_kernel_path == NULL ||
		    strcmp(vm->vm_kernel_path, path) != 0)
			fail("vm %s does not boot %s", VMNAME, path);
		goto done;
	}

	/* "vmctl load": register the VM and start it. */
	if (vmd_reload(0, conf) == -1)
		errx(1, "cannot load %s", conf);
	if ((vm = vm_getbyname(VMNAME)) == NULL)
		errx(1, "vm %s is not registered", VMNAME);

	if (strcmp(tc, "newlaunch") == 0) {
		/* config_setvm() fails after it has opened everything. */
		if (setvm_calls != 1 || setvm_ret != EOVERFLOW)
			fail("config_setvm call %u returned %d", setvm_calls,
			    setvm_ret);
		if (starts != 0 || ends != 0)
			fail("%u START_VM_REQUEST, %u START_VM_END", starts,
			    ends);
		stopped(vm);
		goto done;
	}

	launched(vm, 1);
	if (strcmp(tc, "reboot") == 0) {
		/* The guest reboots: the parent starts it again. */
		terminated(vm, EAGAIN);
		launched(vm, 2);
	} else if (strcmp(tc, "reload") == 0) {
		/* "vmctl reload" while the VM runs. */
		if (vmd_reload(0, NULL) == -1)
			fail("cannot reload %s", conf);
		if (vm_getbyname(VMNAME) != vm ||
		    !(vm->vm_state & VM_STATE_RUNNING) || setvm_calls != 1)
			fail("reload changed the running vm");
	}
	terminated(vm, 0);
	stopped(vm);

 done:
	config_purge(env, CONFIG_VMS);
	free(before);
	if (failures)
		errx(1, "%s: %d failed checks", tc, failures);
	printf("%s: ok\n", tc);
	return (0);
}
