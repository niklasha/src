# $OpenBSD$

VMD=	${.CURDIR}/../../../../usr.sbin/vmd
.PATH:	${VMD}

PROG=	blkio
SRCS=	blkio.c virtio.c vioraw.c vioqcow2.c
NOMAN=	yes
CFLAGS+= -Wall -I${VMD} -ffunction-sections -fdata-sections
LDFLAGS+= -Wl,--gc-sections

blkio.o: ${VMD}/vioblk.c

.for disk in raw qcow2
.  for case in lastsector span span-split beyond past overflow readend \
    unaligned
REGRESS_TARGETS+= run-${disk}-${case}
run-${disk}-${case}: ${PROG}
	./${PROG} ${disk} ${case}
.  endfor
.endfor

.include <bsd.regress.mk>
