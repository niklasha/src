# $OpenBSD$

VMD_DIR=	${.CURDIR}/../../../../usr.sbin/vmd

PROG=		read10
SRCS=		read10.c
# read10.c includes vioscsi.c whole; the linker drops what the READ(10)
# and READ(6) handlers do not use, and with it the rest of vmd.
CFLAGS+=	-Wall -I${VMD_DIR} -ffunction-sections -fdata-sections
LDFLAGS+=	-Wl,--gc-sections

.for case in single chunks long later-long zero zero-later short \
	six-single six-chunks six-later-long six-short six-256
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
