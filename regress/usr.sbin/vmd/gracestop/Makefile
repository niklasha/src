VMD= ${.CURDIR}/../../../../usr.sbin/vmd
.PATH: ${VMD}

PROG= gracestop
SRCS= gracestop.c vmd.c config.c log.c proc.c parse.y
CFLAGS+= -I${VMD} -ffunction-sections -fdata-sections -Wall
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=proc_compose_imsg,--wrap=proc_forward_imsg
LDFLAGS+= -Wl,--wrap=config_setvm,--wrap=control_reset
LDFLAGS+= -Wl,--wrap=vm_priv_ifconfig,--wrap=proc_kill
LDADD+= -lutil -levent
DPADD+= ${LIBUTIL} ${LIBEVENT}
NOMAN= yes

vmd.o: ${VMD}/vmd.c
	${CC} ${CFLAGS} -Dmain=vmd_main -c ${VMD}/vmd.c -o ${.TARGET}

.include <bsd.regress.mk>
