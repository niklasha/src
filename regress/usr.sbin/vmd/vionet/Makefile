VMD=	${.CURDIR}/../../../../usr.sbin/vmd

PROG=	reply
SRCS=	reply.c
NOMAN=	yes
CFLAGS+= -Wall -I${VMD} -ffunction-sections -fdata-sections
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=write,--wrap=writev,--wrap=free

reply.o: ${VMD}/vionet.c

.for case in consecutive small lockedmac eagain error short reset
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
