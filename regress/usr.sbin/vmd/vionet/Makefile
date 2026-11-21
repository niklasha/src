VMD=	${.CURDIR}/../../../../usr.sbin/vmd
.PATH:	${VMD}

PROGS=	reply rxready
SRCS_reply=	reply.c virtio.c
SRCS_rxready=	rxready.c virtio.c
NOMAN=	yes
CFLAGS+= -Wall -I${VMD} -ffunction-sections -fdata-sections
LDFLAGS+= -Wl,--gc-sections
LDADD_reply=	-Wl,--wrap=write,--wrap=writev,--wrap=free
LDADD_rxready=	-levent -lpthread
DPADD_rxready=	${LIBEVENT} ${LIBPTHREAD}

reply.o rxready.o: ${VMD}/vionet.c

.for case in consecutive small lockedmac eagain error short reset \
    badhead badnext loop indirect lockedmac-short rewrite rewrite-split \
    rewrite-exact rewrite-behind
REGRESS_TARGETS+= run-${case}
run-${case}: reply
	./reply ${case}
.endfor

.for case in normal kick inject driverok reset cleared
REGRESS_TARGETS+= run-rxready-${case}
run-rxready-${case}: rxready
	./rxready ${case}
.endfor

.include <bsd.regress.mk>
