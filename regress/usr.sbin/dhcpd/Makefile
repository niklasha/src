#	$OpenBSD$

# Simulations of two dhcpd(8) that share their leases: the rules (bind.c), and
# the lease file (bindfile.c).  The seed and the number of runs can be changed,
# or use -t seconds instead of -r runs for a longer test.

SEED ?=		1

DHCPD =		${.CURDIR}/../../../usr.sbin/dhcpd
.PATH:		${DHCPD}

PROGS =		bindsim bftest
SRCS_bindsim =	bindsim.c bind.c
SRCS_bftest =	bftest.c

# Leases are short in the simulation.
CPPFLAGS +=	-I${DHCPD} -DBIND_LEASE=200
CFLAGS +=	-Wall -Wextra -Wno-unused-parameter -Wno-sign-compare

REGRESS_TARGETS =	run-bindsim run-import run-bftest

run-bindsim: bindsim
	./bindsim -s ${SEED} -r 500

# The files of an older version disagree, and the clocks are wrong.
run-import: bindsim
	./bindsim -a -n 400 -s ${SEED} -r 5000

run-bftest: bftest
	./bftest -s ${SEED} -r 500

.include <bsd.regress.mk>
