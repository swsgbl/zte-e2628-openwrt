#!/bin/bash
# (2026-12-26 17:49) restart the router over SSH and wait until it answers again from ANOTHER boot (the wait helper
# checks the boot id and the uptime). After it, one line: uptime, the boot, the version the system reports, the
# Wi-Fi toggle, the driver modules, the phys. No serial port needed: the installed image starts by itself.
# usage (Git Bash): bash board-reboot-20261226.sh <name of the step> [minimum uptime in seconds, 30]
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
N=${1:?name of the step}; U=${2:-30}
old=$("$S/ssh-e2628-20261224.sh" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r\n')
[ -n "$old" ] || { echo "STOP: the router does not answer over SSH - not restarted"; exit 2; }
echo "$(date '+%T') $N: restart given (the boot that ends: ${old:0:8}...)"
"$S/ssh-e2628-20261224.sh" 'sync; (sleep 1; reboot) >/dev/null 2>&1 &' 2>/dev/null
OLD_BOOTID=$old "$S/ssh-e2628-wait-20261224.sh" "$U" "$N"; wrc=$?
echo "$(date '+%T') wait rc=$wrc"
[ $wrc = 0 ] || { echo "STOP: the router did not answer over SSH within 5 minutes - look at it by hand"; exit 4; }
"$S/ssh-e2628-20261224.sh" 'echo "up: $(cut -d" " -f1 /proc/uptime) s  boot: $(cut -c1-8 /proc/sys/kernel/random/boot_id)...  version: $(cut -c1-40 /etc/openwrt_version)  iwlwav.boot.enabled=$(uci -q get iwlwav.boot.enabled)  driver modules: $(grep -a -c -E "^(mtlk|mtlkroot) " /proc/modules)  phys: $(ls /sys/class/ieee80211 2>/dev/null | tr "\n" " ")"' 2>&1 | tr -d '\r'
