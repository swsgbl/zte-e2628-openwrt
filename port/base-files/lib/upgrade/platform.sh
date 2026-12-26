#!/bin/sh
# sysupgrade platform glue for the ZTE ZXHN E2628 system image.
#
# Nothing is accepted yet. A slot write on this board has to keep the kernel
# at slot +0 and the rootfs at slot +0x340000 (the vendor bootloader derives
# both positions) and has to leave the version header block for last, until
# the system has been seen running from flash (E2628-R11). Until an image
# writer that does both is verified on hardware, the one way to change the
# running system is U-Boot over the serial console. Refusing here keeps
# sysupgrade from stopping the network and then finding nothing to write.
. /lib/functions.sh

platform_check_image() {
	echo "sysupgrade is not supported on the ZXHN E2628 yet: nothing was written"
	return 1
}

platform_do_upgrade() {
	echo "sysupgrade is not supported on the ZXHN E2628 yet"
	return 1
}

platform_copy_config() {
	:
}
