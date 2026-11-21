# $OpenBSD$

VMD_DIR=	${.CURDIR}/../../../../usr.sbin/vmd
.PATH:		${VMD_DIR}

PROG=		options
SRCS=		options.c dhcp.c packet.c log.c
CFLAGS+=	-Wall -I${VMD_DIR}

.for case in end pad exact exact-long cut-length cut-value cut-type \
    type-empty addr-short after-skipped after-end long-skipped ack nak
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
