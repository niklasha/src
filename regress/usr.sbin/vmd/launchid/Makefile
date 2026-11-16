VMD= ${.CURDIR}/../../../../usr.sbin/vmd
.PATH: ${VMD}

PROG= launchid
SRCS= launchid.c vmd.c config.c log.c proc.c parse.y
CFLAGS+= -I${VMD} -ffunction-sections -fdata-sections -Wall
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=proc_compose_imsg,--wrap=proc_forward_imsg
LDFLAGS+= -Wl,--wrap=config_setvm,--wrap=vmd_reload
LDFLAGS+= -Wl,--wrap=control_reset,--wrap=vm_priv_ifconfig
LDADD+= -lutil -levent
DPADD+= ${LIBUTIL} ${LIBEVENT}
NOMAN= yes

vmd.o: ${VMD}/vmd.c
	${CC} ${CFLAGS} -Dmain=vmd_main -c ${VMD}/vmd.c -o ${.TARGET}

.include <bsd.regress.mk>
