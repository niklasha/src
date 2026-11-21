VMD=	${.CURDIR}/../../../../usr.sbin/vmd
.PATH:	${VMD}

PROG=	reply
SRCS=	reply.c virtio.c
NOMAN=	yes
CFLAGS+= -Wall -I${VMD} -ffunction-sections -fdata-sections
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=write,--wrap=writev,--wrap=free

reply.o: ${VMD}/vionet.c

.for case in consecutive small lockedmac eagain error short reset \
    badhead badnext loop indirect lockedmac-short rewrite rewrite-split \
    rewrite-exact rewrite-behind
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
