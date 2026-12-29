/*	$OpenBSD$	*/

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
 * The part of a CFI flash chip (Intel command set) which UEFI firmware needs
 * to keep its variables: read, program and block erase. The chip sits right
 * below the firmware code and is backed by a file, to which every change is
 * written at once.
 */

#include <sys/types.h>

#include <endian.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cfiflash.h"
#include "mmio.h"
#include "vmd.h"

#define CFIFLASH_BLOCK_SIZE	4096

/* Commands */
#define CFIFLASH_CMD_PROGRAM_ALT	0x10
#define CFIFLASH_CMD_ERASE		0x20
#define CFIFLASH_CMD_PROGRAM		0x40
#define CFIFLASH_CMD_CLEAR_STATUS	0x50
#define CFIFLASH_CMD_READ_STATUS	0x70
#define CFIFLASH_CMD_ERASE_CONFIRM	0xD0
#define CFIFLASH_CMD_READ_ARRAY		0xFF

/*
 * Status register. EDK II takes the chip for real flash only if the status
 * is zero once it has been cleared, so "ready" is not set until a program or
 * erase operation has completed.
 */
#define CFIFLASH_STATUS_READY		0x80
#define CFIFLASH_STATUS_ERASE_ERR	0x20
#define CFIFLASH_STATUS_PROGRAM_ERR	0x10

/*
 * EDK II's fault tolerant writes. The variables are followed by a block for
 * the event log, one with the working area, and the spare area.
 */
#define FTW_VARIABLE_SIZE	0x40000
#define FTW_WORK_OFFSET		(FTW_VARIABLE_SIZE + CFIFLASH_BLOCK_SIZE)
#define FTW_WORK_HEADER_SIZE	32

static const uint8_t ftw_work_guid[16] = {
	0x2b, 0x29, 0x58, 0x9e, 0x68, 0x7c, 0x7d, 0x49,
	0xa0, 0xce, 0x65, 0x00, 0xfd, 0x9f, 0x1b, 0x95
};

struct ftw_header {
	uint8_t		flags;
#define FTW_HEADER_ALLOCATED	0x01
#define FTW_WRITES_ALLOCATED	0x02
#define FTW_COMPLETE		0x04
	uint8_t		reserved[3];
	uint8_t		caller[16];
	uint8_t		pad[4];
	uint64_t	nwrites;	/* number of records */
	uint64_t	privsize;	/* private data after each record */
};

struct ftw_record {
	uint8_t		flags;
#define FTW_SPARE_COMPLETE	0x02
#define FTW_DEST_COMPLETE	0x04
	uint8_t		reserved[7];
	uint64_t	lba;
	uint64_t	offset;
	uint64_t	length;
	uint64_t	reloff;		/* target relative to the spare area */
};

enum cfiflash_state {
	CFIFLASH_READ_ARRAY,
	CFIFLASH_READ_STATUS,
	CFIFLASH_PROGRAM,
	CFIFLASH_ERASE
};

static struct {
	pthread_mutex_t		 mtx;
	int			 fd;
	uint8_t			*data;
	enum cfiflash_state	 state;
	uint8_t			 status;
} flash;

static int	cfiflash_mmio(uint32_t, int, paddr_t, uint8_t, uint64_t *);
static void	cfiflash_recover(void);
static void	cfiflash_store(size_t, size_t, uint8_t);
static void	cfiflash_write(size_t, uint8_t, uint64_t);

/*
 * cfiflash_init
 *
 * Load the flash contents and map the chip into the guest.
 *
 * Parameters:
 *  fd: file with the contents of the flash, open for reading and writing
 *
 * Return values:
 *  0: success
 *  Non-zero: the file could not be read or the chip not be mapped
 */
int
cfiflash_init(int fd)
{
	ssize_t	 n;
	int	 ret;

	if ((flash.data = malloc(VM_NVRAM_SIZE)) == NULL) {
		log_warn("%s: malloc", __func__);
		return (1);
	}
	n = pread(fd, flash.data, VM_NVRAM_SIZE, 0);
	if (n != (ssize_t)VM_NVRAM_SIZE) {
		if (n == -1)
			log_warn("%s: can't read nvram", __func__);
		else
			log_warnx("%s: short read of nvram", __func__);
		return (1);
	}
	ret = pthread_mutex_init(&flash.mtx, NULL);
	if (ret) {
		errno = ret;
		log_warn("%s: could not initialize mutex", __func__);
		return (1);
	}
	flash.fd = fd;
	cfiflash_recover();
	flash.state = CFIFLASH_READ_ARRAY;
	flash.status = 0;

	return (mmio_dev_add(VM_NVRAM_BASE, VM_NVRAM_BASE + VM_NVRAM_SIZE - 1,
	    cfiflash_mmio));
}

/*
 * cfiflash_recover
 *
 * EDK II rewrites the variables in three steps: it copies the new contents
 * to the spare area, marks that copy as complete in the working area, and
 * then erases and programs the variables. If the VM was stopped during the
 * last step, only the spare copy is good. OVMF would then load what is left
 * of the variables before it repairs them, or erase the spare copy as well
 * if there is no header left. So finish the job before the VM starts.
 */
static void
cfiflash_recover(void)
{
	struct ftw_header	 hdr;
	struct ftw_record	 rec;
	size_t			 last = 0, off = FTW_WORK_OFFSET, size;
	const size_t		 end = FTW_WORK_OFFSET + CFIFLASH_BLOCK_SIZE;

	if (memcmp(flash.data + off, ftw_work_guid, sizeof(ftw_work_guid)))
		return;

	/* Find the last write, the working area is filled from the start. */
	for (off += FTW_WORK_HEADER_SIZE; off + sizeof(hdr) + sizeof(rec) <=
	    end; off += size) {
		memcpy(&hdr, flash.data + off, sizeof(hdr));
		if (hdr.flags & FTW_HEADER_ALLOCATED)
			break;
		last = off;
		if ((hdr.flags & FTW_WRITES_ALLOCATED) ||
		    letoh64(hdr.nwrites) != 1 ||
		    letoh64(hdr.privsize) >= CFIFLASH_BLOCK_SIZE)
			break;
		size = sizeof(hdr) + sizeof(rec) + letoh64(hdr.privsize);
	}
	if (last == 0)
		return;

	/* The flags are active low. */
	memcpy(&hdr, flash.data + last, sizeof(hdr));
	memcpy(&rec, flash.data + last + sizeof(hdr), sizeof(rec));
	if ((hdr.flags & FTW_WRITES_ALLOCATED) || !(hdr.flags & FTW_COMPLETE) ||
	    (rec.flags & FTW_SPARE_COMPLETE) ||
	    !(rec.flags & FTW_DEST_COMPLETE))
		return;

	/* Only the variables are ever written in this way. */
	if (letoh64(hdr.nwrites) != 1 || letoh64(rec.lba) != 0 ||
	    letoh64(rec.offset) > FTW_VARIABLE_SIZE ||
	    letoh64(rec.length) > FTW_VARIABLE_SIZE - letoh64(rec.offset) ||
	    (int64_t)letoh64(rec.reloff) != -(int64_t)VM_NVRAM_SPARE_OFFSET ||
	    memcmp(flash.data + VM_NVRAM_SPARE_OFFSET + VM_NVRAM_SIG_OFFSET,
	    VM_NVRAM_SIG, sizeof(VM_NVRAM_SIG) - 1) != 0) {
		log_warnx("%s: unknown unfinished write in nvram", __func__);
		return;
	}

	log_info("%s: completing an interrupted write of the UEFI variables",
	    __func__);
	memcpy(flash.data, flash.data + VM_NVRAM_SPARE_OFFSET,
	    FTW_VARIABLE_SIZE);
	cfiflash_store(0, FTW_VARIABLE_SIZE, CFIFLASH_STATUS_PROGRAM_ERR);
	if (flash.status & CFIFLASH_STATUS_PROGRAM_ERR)
		return;
	flash.data[last + sizeof(hdr)] &= ~FTW_DEST_COMPLETE;
	cfiflash_store(last + sizeof(hdr), 1, CFIFLASH_STATUS_PROGRAM_ERR);
	flash.data[last] &= ~FTW_COMPLETE;
	cfiflash_store(last, 1, CFIFLASH_STATUS_PROGRAM_ERR);
}

static int
cfiflash_mmio(uint32_t vcpu_id, int dir, paddr_t addr, uint8_t size,
    uint64_t *data)
{
	size_t	 off = addr - VM_NVRAM_BASE;

	if (size == 0 || size > sizeof(*data) || off > VM_NVRAM_SIZE - size) {
		log_debug("%s: vcpu %u invalid access at 0x%lx size %u",
		    __func__, vcpu_id, addr, size);
		if (dir == MMIO_DIR_READ)
			*data = UINT64_MAX;
		return (0);
	}

	mutex_lock(&flash.mtx);
	if (dir == MMIO_DIR_READ) {
		*data = 0;
		if (flash.state == CFIFLASH_READ_ARRAY)
			memcpy(data, flash.data + off, size);
		else
			memset(data, flash.status, size);
	} else
		cfiflash_write(off, size, *data);
	mutex_unlock(&flash.mtx);

	return (0);
}

static void
cfiflash_write(size_t off, uint8_t size, uint64_t data)
{
	switch (flash.state) {
	case CFIFLASH_PROGRAM:
		memcpy(flash.data + off, &data, size);
		cfiflash_store(off, size, CFIFLASH_STATUS_PROGRAM_ERR);
		flash.state = CFIFLASH_READ_STATUS;
		return;
	case CFIFLASH_ERASE:
		if ((data & 0xFF) == CFIFLASH_CMD_ERASE_CONFIRM) {
			off -= off % CFIFLASH_BLOCK_SIZE;
			memset(flash.data + off, 0xFF, CFIFLASH_BLOCK_SIZE);
			cfiflash_store(off, CFIFLASH_BLOCK_SIZE,
			    CFIFLASH_STATUS_ERASE_ERR);
		} else
			flash.status |= CFIFLASH_STATUS_READY |
			    CFIFLASH_STATUS_ERASE_ERR |
			    CFIFLASH_STATUS_PROGRAM_ERR;
		flash.state = CFIFLASH_READ_STATUS;
		return;
	case CFIFLASH_READ_ARRAY:
	case CFIFLASH_READ_STATUS:
		break;
	}

	switch (data & 0xFF) {
	case CFIFLASH_CMD_PROGRAM:
	case CFIFLASH_CMD_PROGRAM_ALT:
		flash.state = CFIFLASH_PROGRAM;
		break;
	case CFIFLASH_CMD_ERASE:
		flash.state = CFIFLASH_ERASE;
		break;
	case CFIFLASH_CMD_READ_STATUS:
		flash.state = CFIFLASH_READ_STATUS;
		break;
	case CFIFLASH_CMD_CLEAR_STATUS:
		flash.status = 0;
		flash.state = CFIFLASH_READ_ARRAY;
		break;
	case CFIFLASH_CMD_READ_ARRAY:
		flash.state = CFIFLASH_READ_ARRAY;
		break;
	default:
		log_debug("%s: unknown command 0x%02llx", __func__,
		    data & 0xFF);
		flash.state = CFIFLASH_READ_ARRAY;
		break;
	}
}

/* Write a changed part of the flash to its file and set the status. */
static void
cfiflash_store(size_t off, size_t len, uint8_t error)
{
	ssize_t	 n;

	n = pwrite(flash.fd, flash.data + off, len, off);
	if (n != (ssize_t)len) {
		if (n == -1)
			log_warn("%s: can't write nvram", __func__);
		else
			log_warnx("%s: short write of nvram", __func__);
		flash.status |= error;
	}
	flash.status |= CFIFLASH_STATUS_READY;
}
