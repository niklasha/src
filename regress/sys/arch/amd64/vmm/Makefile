# $OpenBSD: Makefile,v 1.2 2022/04/21 19:21:05 bluhm Exp $

.if "${MACHINE_ARCH}" != amd64
regress:
	# MACHINE_ARCH is not amd64
	@echo SKIPPED
.else

PROGS =			vcpu cr0 misc_enable
WARNINGS =		yes

REGRESS_TARGETS =	run-regress-vcpu run-regress-cr0 run-regress-misc_enable
run-regress-vcpu: vcpu
	${SUDO} ./vcpu

run-regress-cr0: cr0
	${SUDO} ./cr0

run-regress-misc_enable: misc_enable
	${SUDO} ./misc_enable

# Not in REGRESS_TARGETS on purpose: this also runs a guest that sets XD
# disable, which takes the whole host down if vmm(4) lets it through.  Run it
# by name on a kernel that is known to be good: make run-regress-misc_enable-guest
run-regress-misc_enable-guest: misc_enable
	${SUDO} ./misc_enable guest

.if ! (make(clean) || make(cleandir) || make(obj))
.include <bsd.own.mk>
VMMDEV_FAIL !=		${SUDO} /bin/sh -c 'true </dev/vmm'; echo $$?

.if "${VMMDEV_FAIL}" != 0
REGRESS_SKIP_TARGETS =		${REGRESS_TARGETS}
.endif
.endif
.endif

.include <bsd.regress.mk>
