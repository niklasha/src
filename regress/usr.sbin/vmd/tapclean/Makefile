VMD= ${.CURDIR}/../../../../usr.sbin/vmd
.PATH: ${VMD}

PROG= tapclean
SRCS= tapclean.c priv.c vmd.c config.c log.c proc.c parse.y
CFLAGS+= -I${VMD} -ffunction-sections -fdata-sections -Wall
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=proc_compose
LDADD+= -lutil -levent
DPADD+= ${LIBUTIL} ${LIBEVENT}
NOMAN= yes

vmd.o: ${VMD}/vmd.c
	${CC} ${CFLAGS} -Dmain=vmd_main -c ${VMD}/vmd.c -o ${.TARGET}

REGRESS_TARGETS= run-tapclean
REGRESS_ROOT_TARGETS= run-tapclean
run-tapclean: ${PROG}
	${SUDO} ./${PROG}

.include <bsd.regress.mk>
