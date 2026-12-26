#!/bin/sh
# Loads the radio's driver of the ZXHN E2628: the two modules of package iwlwav-held from /lib/iwlwav
# (2026-12-24). This is the work of /etc/init.d/iwlwav in a file of its own, so that it can be run by
# hand and tested on a host computer (test-iwlwav-load-20261224.sh): every path it reads is a variable
# (IWLWAV_*), and every command it runs comes from the PATH.
#
# The modules are outside /lib/modules on purpose: kmodloader does not load them, so a driver that hung
# the board could not make an image unbootable. This file keeps that safety:
#  - Is the driver in the kernel already, or the radio not on the PCI bus, or the wireless stack not
#    loaded: nothing happens, and syslog says which (tag iwlwav).
#  - Before the load the marker IWLWAV_MARK is written (it lies in the overlay) and synced. The marker
#    names its load: how many loads in a row did not finish, the id of this boot, the process number.
#  - The marker goes when the load is taken as good: IWLWAV_SETTLE seconds after a phy appeared, or at
#    an orderly stop of the system (the init script's stop runs "load.sh settled"), whichever comes
#    first. A removal that comes late never touches the marker of another load.
#  - An orderly stop removes the marker whatever state the load is in: the system was alive when it
#    stopped, so that load is not one that hung the board - the next start may try again.
#  - Is the marker still there at the next run, the board went down without an orderly stop and that
#    load did not get that far (a power cut, a hang, an oops). The load is tried again, up to
#    IWLWAV_TRIES times in a row: a power cut soon after a boot costs nothing, a load that goes wrong
#    every time stops after that many. Then the driver is NOT loaded, every time, until the marker is
#    removed by hand:
#        rm /etc/iwlwav.loading; /etc/init.d/iwlwav start
#    A marker of the boot that is running now is left alone (that load did not get to a phy, or is still
#    running). A marker that is no number (empty, garbage) counts as one.
#  - Did an earlier load of this boot leave mtlkroot.ko in the kernel, it is not loaded again (insmod
#    refuses a module that is in already): mtlk.ko is tried on its own.
#  - After the load it waits up to 30 s for the phy. None: the driver refused or failed cleanly (the
#    kernel log says why), the marker goes at once and the next start tries again.
#  - Can the marker not be written, the driver is not loaded: without the marker there is no safety net.
#    The marker is made exclusively, so a second load at the same time gives way.
# Nothing here transmits: an access point comes up only when /etc/config/wireless says so.
# usage: load.sh              (logs through syslog; prints nothing)   rc 0: every outcome is logged
#        load.sh settled      the orderly stop above (any other argument: rc 2)
MARK=${IWLWAV_MARK:-/etc/iwlwav.loading}
DIR=${IWLWAV_DIR:-/lib/iwlwav}
MODULES=${IWLWAV_PROC_MODULES:-/proc/modules}
SYSFS=${IWLWAV_SYSFS:-/sys}
SETTLE=${IWLWAV_SETTLE:-300}
TRIES=${IWLWAV_TRIES:-1}
BOOTID=${IWLWAV_BOOTID:-/proc/sys/kernel/random/boot_id}
# the commands it runs, as variables: a test puts its own in their place, whatever shell it runs under
INSMOD=${IWLWAV_INSMOD:-insmod}
SYNC=${IWLWAV_SYNC:-sync}
LOGGER=${IWLWAV_LOGGER:-logger}
SLEEP=${IWLWAV_SLEEP:-sleep}

case "$TRIES" in '' | *[!0-9]* | 0) TRIES=1 ;; esac    # nothing useful given: strict

log() { "$LOGGER" -t iwlwav "$@"; }

radio_there() {                              # a PCI device 8086:09d0 (the WAVE600 B0 of this board)
	local d
	for d in "$SYSFS"/bus/pci/devices/*; do
		[ -r "$d/vendor" ] && [ "$(cat "$d/vendor" 2>/dev/null)" = 0x8086 ] && [ "$(cat "$d/device" 2>/dev/null)" = 0x09d0 ] && return 0
	done
	return 1
}

phy_there() { ls "$SYSFS"/class/ieee80211/phy* > /dev/null 2>&1; }

in_kernel() { grep -q "^$1 " "$MODULES"; }

load() {
	local count=1 token boot n old=0     # this load is the first of a row, unless a marker of the boot before says otherwise
	if in_kernel mtlk; then log "the driver is in the kernel already: nothing to load"; return; fi
	boot=$(cat "$BOOTID" 2>/dev/null)
	if [ -e "$MARK" ]; then
		set -- $(cat "$MARK" 2>/dev/null)
		case "$1" in '' | *[!0-9]*) count=1 ;; *) count=$1 ;; esac
		[ "${#count}" -le 6 ] || count=999999         # too long to be a number of this script: taken as the last of a row
		if [ -n "$boot" ] && [ "$2" = "$boot" ]; then
			log "marker $MARK found from this boot: that load did not get to a phy, or is still running - nothing is done; remove the marker and run '/etc/init.d/iwlwav start' to try again"
			return
		fi
		if [ "$count" -ge "$TRIES" ]; then
			log "marker $MARK found: $count loads in a row did not finish - the driver is NOT loaded at this start; remove the marker and run '/etc/init.d/iwlwav start' to try again"
			return
		fi
		log "marker $MARK found: the last load did not finish ($count time(s) in a row) - this start tries again"
		count=$((count + 1))
		old=1
	fi
	[ -r "$DIR/mtlkroot.ko" ] && [ -r "$DIR/mtlk.ko" ] || { log "no modules in $DIR: nothing to load"; return; }
	radio_there || { log "no PCI device 8086:09d0 (the radio) under $SYSFS/bus/pci: nothing to load"; return; }
	n=0
	while [ $n -lt 50 ]; do
		in_kernel cfg80211 && in_kernel mac80211 && break
		"$SLEEP" 0.2; n=$((n + 1))
	done
	if ! in_kernel cfg80211 || ! in_kernel mac80211; then
		log "cfg80211 and mac80211 are not both in the kernel after 10 s: nothing to load"
		return
	fi
	token="$count $boot $$"
	[ "$old" = 1 ] && rm -f "$MARK"                # the marker of the boot before, replaced by this load's
	( set -C; echo "$token" > "$MARK" ) 2> /dev/null || { log "cannot create the marker $MARK (it is there already: another load may be running, or one stopped while writing it): the driver is NOT loaded"; return; }
	[ -s "$MARK" ] || { rm -f "$MARK"; log "cannot write the marker $MARK: the driver is NOT loaded (without the marker there is no safety net)"; return; }
	"$SYNC"
	if in_kernel mtlkroot; then
		log "mtlkroot.ko is in the kernel already (an earlier load of this boot stopped behind it): it is not loaded again"
		n=0
	else
		"$INSMOD" "$DIR/mtlkroot.ko"; n=$?
		log "insmod mtlkroot.ko: $n"
	fi
	if [ "$n" = 0 ]; then
		"$INSMOD" "$DIR/mtlk.ko"; log "insmod mtlk.ko: $?"
	else
		log "mtlk.ko is not tried: mtlkroot.ko did not load"
	fi
	n=0
	while [ $n -lt 150 ]; do
		phy_there && break
		"$SLEEP" 0.2; n=$((n + 1))
	done
	if phy_there; then
		log "a phy is registered; the marker goes in $SETTLE s"
		( "$SLEEP" "$SETTLE"; [ "$(cat "$MARK" 2>/dev/null)" = "$token" ] && rm -f "$MARK" && log "marker removed: this load is taken as good" ) > /dev/null 2>&1 &
	else
		rm -f "$MARK"
		log "no phy after the load (the kernel log says why); marker removed, the next start tries again"
	fi
}

case "${1:-}" in
'') ;;
settled)                                     # the init script's stop: the system goes down in order
	if [ -e "$MARK" ]; then
		rm -f "$MARK"
		if phy_there; then
			log "orderly stop with a phy up: the marker is removed, this load is taken as good"
		else
			log "orderly stop while a load had not got to a phy: the marker is removed (the system was alive at its stop), the next start may try again"
		fi
	fi
	exit 0
	;;
*) echo "usage: load.sh [settled]" >&2; exit 2 ;;
esac

load
