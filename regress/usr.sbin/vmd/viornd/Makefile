VMD=	${.CURDIR}/../../../../usr.sbin/vmd

PROG=	chain
SRCS=	chain.c
NOMAN=	yes
CFLAGS+= -Wall -I${VMD} -ffunction-sections -fdata-sections
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=arc4random_buf,--wrap=free

chain.o: ${VMD}/virtio.c

.for case in ok next loop len busy
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
