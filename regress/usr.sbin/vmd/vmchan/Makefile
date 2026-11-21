VMD= ${.CURDIR}/../../../../usr.sbin/vmd
.PATH: ${VMD}

PROG= vmchan
SRCS= vmchan.c vmd.c vmm.c config.c log.c proc.c parse.y atomicio.c
CFLAGS+= -I${VMD} -ffunction-sections -fdata-sections -Wall
LDFLAGS+= -Wl,--gc-sections
LDFLAGS+= -Wl,--wrap=proc_compose_imsg,--wrap=proc_forward_imsg
LDFLAGS+= -Wl,--wrap=config_setvm,--wrap=vmd_reload
LDFLAGS+= -Wl,--wrap=control_reset,--wrap=vm_priv_ifconfig
LDFLAGS+= -Wl,--wrap=fatal,--wrap=fatalx,--wrap=log_warnx
LDFLAGS+= -Wl,--wrap=kill,--wrap=waitpid
LDADD+= -lutil -levent
DPADD+= ${LIBUTIL} ${LIBEVENT}
NOMAN= yes

vmd.o: ${VMD}/vmd.c
	${CC} ${CFLAGS} -Dmain=vmd_main -c ${VMD}/vmd.c -o ${.TARGET}

.for case in unknown devlaunch devasync pause corrupt oversize
REGRESS_TARGETS+= run-${case}
run-${case}: ${PROG}
	./${PROG} ${case}
.endfor

.include <bsd.regress.mk>
