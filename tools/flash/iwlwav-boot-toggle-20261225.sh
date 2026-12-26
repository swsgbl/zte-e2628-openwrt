#!/usr/bin/env bash
# (2026-12-25 20:40) Switch the kept writable layer's "load the Wi-Fi driver at boot" off (0) or on (1) again:
# iwlwav.boot.enabled in /etc/config/iwlwav. For image 20261225ao: OFF before the flash, so that its first start
# (the trial start of Part B, the version header still blank) does not depend on the driver that was never run
# on this board under the new kernel - the image ships with 0 for exactly that reason (audit-system.py) - and ON
# again after the driver was loaded by hand and checked (wifi-load-20261223.sh). Changes nothing before the next
# boot. Prints the option's values only.
# usage (Git Bash): bash iwlwav-boot-toggle-20261225.sh 0|1 --yes
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
O=$S/out/compare-an-ao
v=${1:-}; [ "$v" = 0 ] || [ "$v" = 1 ] || { echo "usage: $0 0|1 --yes"; exit 2; }
[ "${2:-}" = "--yes" ] || { echo "not changed: --yes is missing"; exit 2; }
T=$(date +%Y%m%d-%H%M%S)
{
	# (2026-12-26 18:19) a command for the board, which echoes it into the record; until now the bare text was the
	# board's first line and it answered "sh: line 1: iwlwav.boot.enabled: not found"
	echo "echo 'iwlwav.boot.enabled -> $v  $(date '+%Y-%m-%d %H:%M:%S') (the clock of this PC)'"
	printf '%s\n' 'echo "before: $(uci -q get iwlwav.boot.enabled)"' "uci set iwlwav.boot.enabled=$v && uci commit iwlwav && echo \"set and committed: \$(uci -q get iwlwav.boot.enabled)\"" 'echo "the driver in the running system: $(lsmod | awk "/^mtlk/ {print \$1}" | tr "\n" " ")"' 'echo "the file in the kept layer: $(ls -la /overlay/upper/etc/config/iwlwav 2>&1 | awk "{print \$1, \$5, \$6, \$7, \$8}")"'
} | tr -d '\r' | bash "$S/ssh-e2628-20261224.sh" sh -s > "$O/iwlwav-boot-toggle-$T.txt" 2>&1
rc=$?
cat "$O/iwlwav-boot-toggle-$T.txt" | cut -c1-200
echo "rc=$rc  record: $O/iwlwav-boot-toggle-$T.txt"
exit $rc
