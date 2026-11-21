# $OpenBSD$

VMD_DIR=	${.CURDIR}/../../../../usr.sbin/vmd

PROG=		read10
SRCS=		read10.c
# read10.c includes vioscsi.c whole; the linker drops what the READ(10)
# handler does not use, and with it the rest of vmd that would be needed.
CFLAGS+=	-Wall -I${VMD_DIR} -ffunction-sections -fdata-sections
LDFLAGS+=	-Wl,--gc-sections

.for case in single chunks long later-long zero zero-later
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
