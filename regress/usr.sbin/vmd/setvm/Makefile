VMD= ${.CURDIR}/../../../../usr.sbin/vmd
.PATH: ${VMD}

PROG= setvm
SRCS= setvm.c vmd.c config.c log.c proc.c parse.y
CFLAGS+= -I${VMD} -ffunction-sections -fdata-sections -Wall
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=proc_compose_imsg,--wrap=proc_compose
LDFLAGS+= -Wl,--wrap=proc_forward_imsg,--wrap=config_setvm
LDFLAGS+= -Wl,--wrap=control_reset,--wrap=vm_priv_ifconfig
LDADD+= -lutil -levent
DPADD+= ${LIBUTIL} ${LIBEVENT}
NOMAN= yes

vmd.o: ${VMD}/vmd.c
	${CC} ${CFLAGS} -Dmain=vmd_main -c ${VMD}/vmd.c -o ${.TARGET}

.for case in start reboot reload newlaunch badvm
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
