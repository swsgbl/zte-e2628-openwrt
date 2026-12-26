#!/usr/bin/env bash
# Part A of an install, or of an upgrade over an image that is already in slot B (E2628-R11; gated after
# review 12, 2026-12-23; reworked after review 13). In this order, stopping at the first check that fails:
#   1. this PC, before anything is written: the port, the firewall rule, a TFTP listener on
#      192.168.5.2:69, and the two files of the TFTP root - size and sha256 as the install scripts state them;
#   2. triage (script 00) and its verdict: analyze-triage-20261223.py must say that all checks hold
#      (with --installed-header: the version header in slot B is the one of the image named, or blank);
#   2b. wait for the Ethernet link: a read-only ping (script 32p) until U-Boot reaches the TFTP server
#       (a ping sent at once after a restart of the image fails; the PHY reports its link seconds later);
#   3. erase slot B's version header, and prove from the log that the page is erased;
#   4. write slot B (the tool reads every byte back and compares);
#   5. erase the data partition and prove that it is blank - unless --keep-overlay.
# --keep-overlay leaves the data partition alone, so settings and SSH host keys stay. The overlay keeps
# the files it has and the new image supplies everything else; a package of the old image that the new
# one does not have leaves its files in the overlay (nothing removes them), and the files of a package
# the new one adds are there (review 13 looked at the upgrade x -> z this way). Part B with --keep
# checks against an earlier log that the settings and keys really survived.
# --installed-header names an upgrade over an installed image: then the data partition - the settings -
# is erased only with --erase-overlay said as well (a missed --keep-overlay must not cost them).
# (2026-12-26, review 37) From the erase of the version header on, a start of the board runs the VENDOR firmware of
# slot A, and about 30 s after its start that firmware copies its own slot over the other one - 0x2500000 to
# 0x4300000, the data partition included: the kept layer (with --keep-overlay: all the household's settings) would
# be overwritten. So the board is not restarted from here until the version header is written (Part B's last
# flash step); the copies of the kept layer on this PC (scripts\out\insystem) are the way back if it happened.
# The tool itself stops on any answer of U-Boot that is not the expected one.
# Part B - the trial start, the version header and the reset - is flash-part-b-20261223.sh.
# Run in Git Bash while U-Boot waits at its prompt, the TFTP server is up and the firewall rule exists.
# The state of this run goes to <logs>/run2-<time>-part-a.txt; Part B reads the newest of them.
# usage: flash-part-a-20261223.sh [COMx] [--keep-overlay] [--installed-header <version-header-block.bin> [--erase-overlay]]
U="${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart"
PORT=
PY="$U/.venv/Scripts/python.exe"
O="$U/../out/serial-20261221"
ANALYZE="${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}/analyze-triage-20261223.py"
KEEP=0
HDR=
ERASE=0
args=("$@")
i=0
while [ $i -lt ${#args[@]} ]; do
	a="${args[$i]}"
	case "$a" in
	COM*) PORT="$a" ;;
	--keep-overlay) KEEP=1 ;;
	--installed-header) i=$((i + 1)); HDR="${args[$i]}" ;;
	--erase-overlay) ERASE=1 ;;
	*) echo "usage: $0 [COMx] [--keep-overlay] [--installed-header <version-header-block.bin> [--erase-overlay]]" >&2; exit 2 ;;
	esac
	i=$((i + 1))
done
PORT=${PORT:?the serial port of the USB-TTL adapter (its COMn name on Windows, /dev/ttyUSB0 elsewhere)}
[ -z "$HDR" ] || [ -s "$HDR" ] || { echo "--installed-header: no file $HDR" >&2; exit 2; }
if [ "$KEEP" = 1 ] && [ "$ERASE" = 1 ]; then
	echo "--keep-overlay and --erase-overlay contradict each other" >&2; exit 2
fi
if [ -n "$HDR" ] && [ "$KEEP" != 1 ] && [ "$ERASE" != 1 ]; then
	echo "with --installed-header the data partition (the settings and SSH host keys of the installed image) is erased only with --erase-overlay; kept with --keep-overlay" >&2; exit 2
fi
cd "$U" || exit 1
T=$(date +%H%M%S)
STATE="$O/run2-$T-part-a.txt"
MASK='s/([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}/<MAC>/g'
MODE=fresh
[ "$KEEP" = 1 ] && MODE=keep

ps() { powershell -NoProfile -Command "$1" 2>/dev/null | tr -d '\r'; }
stop() {                                       # stop <why>: nothing more is sent to the router
	echo "STATE=STOPPED  $*" >> "$STATE"
	echo "STOPPED: $*"
	echo "   (state file $STATE)"
	exit 1
}
{
	echo "part A  $T  port $PORT  mode $MODE  installed-header ${HDR:-none}"
} > "$STATE"

echo "$(date '+%H:%M:%S')  1. checks on this PC (nothing is written yet)"
ports=$(ps '[System.IO.Ports.SerialPort]::GetPortNames()' | tr '\n' ' ')
case " $ports " in *" $PORT "*) ;; *) stop "the serial port $PORT is not there (found: ${ports:-none})" ;; esac
[ "$(ps "if (Get-NetFirewallRule -DisplayName 'e2628-tftp-temp' -ErrorAction SilentlyContinue) {'rule'} else {'none'}")" = rule ] \
	|| stop "no firewall rule e2628-tftp-temp (fw-tftp-rule-add.ps1 makes it)"
[ "$(ps "if (Get-NetUDPEndpoint -LocalPort 69 -ErrorAction SilentlyContinue | Where-Object LocalAddress -eq '192.168.5.2') {'listener'} else {'none'}")" = listener ] \
	|| stop "nothing listens on UDP 69 at 192.168.5.2 (the TFTP server of the tool has to be running)"
# the two files the install scripts serve: their line 'File served: <name>, <n> bytes (0x..), sha256 <hex>'
for pair in "slot-body.bin 30-write-slotb-body.txt" "version-header-block.bin 32-write-header.txt"; do
	set -- $pair
	f="$U/tftp-root/$1"
	want=$(grep -a -E "^# File served: $1, [0-9]+ bytes \(0x[0-9a-f]+\), sha256 [0-9a-f]{64}\$" "$U/scripts/$2" | head -n 1)
	[ -n "$want" ] || stop "scripts/$2 does not state the size and sha256 of $1"
	wsize=$(echo "$want" | sed -E 's/^# File served: [^,]+, ([0-9]+) bytes.*/\1/')
	wsha=$(echo "$want" | sed -E 's/.*sha256 ([0-9a-f]{64})$/\1/')
	[ -s "$f" ] || stop "$1 is not in the TFTP root"
	have=$(sha256sum "$f" | cut -c1-64)
	[ "$(stat -c %s "$f")" = "$wsize" ] || stop "$1 is $(stat -c %s "$f") bytes, scripts/$2 expects $wsize"
	[ "$have" = "$wsha" ] || stop "$1 has sha256 ${have:0:16}..., scripts/$2 expects ${wsha:0:16}... (restamp with stamp-install-scripts.py)"
	echo "   $1: $wsize bytes, sha256 as scripts/$2 states"
done
echo "PASS 1" >> "$STATE"

step() {                                       # step <script> <flags...>
	local name="$1"; shift
	local log="$O/run2-$T-$name.txt"
	# what a stop after this step leaves (review 13: it is not 'as the tool found it' from the erase on)
	local after="the router was left as the tool found it"
	case "$name" in
	10-*) after="the version header of slot B may be erased in part; a start would run the vendor firmware in slot A, which about 30 s later copies its own slot over slot B AND over the data partition (the kept layer) - the board must not be restarted; flash-aq-rollback-20261226.sh (without --from-uboot: the kept layer is still there; --from-uboot is the first flash's form and erases the data partition) puts a valid header back" ;;
	30-write-*) after="slot B may hold a part of the image; the version header is still blank, so a start would run the vendor firmware in slot A, which overwrites slot B and the data partition (the kept layer) - the board must not be restarted" ;;
	30[bc]-*) after="slot B is written and compared, the version header is still blank; the data partition may be erased in part (settings gone)" ;;
	esac
	echo "$(date '+%H:%M:%S')  $name $*"
	"$PY" -I -u e2628uart.py run --port "$PORT" --script "scripts/$name" "$@" > "$log" 2>&1
	local rc=$?
	echo "rc=$rc" >> "$log"
	grep -a -E "Bytes transferred|bytes written|bytes read: OK|were the same|compared all|NOT SENT|stopped|Traceback|Error" "$log" | grep -a -v '"autostart" not defined' | cut -c1-150
	echo "$(date '+%H:%M:%S')  rc=$rc  (log $log)"
	if [ "$rc" != 0 ]; then echo "step $name rc=$rc" >> "$STATE"; stop "step $name ended with rc $rc - $after; see $log"; fi
	echo "step $name rc=0" >> "$STATE"
}

echo "$(date '+%H:%M:%S')  2. triage and its verdict"
step 00-triage-install.txt --timeout 120
hdrarg=()
[ -n "$HDR" ] && hdrarg=(--installed-header "$HDR")
py -3.14 -I "$ANALYZE" "$O/run2-$T-00-triage-install.txt.txt" "${hdrarg[@]}" > "$O/run2-$T-triage-analysis.txt" 2>&1
rc=$?
cat "$O/run2-$T-triage-analysis.txt"
[ "$rc" = 0 ] || { grep -a "  FAIL" "$O/run2-$T-triage-analysis.txt" >> "$STATE"; stop "triage: not every check holds (rc $rc) - nothing was written; analysis in $O/run2-$T-triage-analysis.txt"; }

echo "$(date '+%H:%M:%S')  2b. wait for the Ethernet link: U-Boot has to reach the TFTP server before anything is erased (a ping sent at once after a restart of the image fails: 2026-12-23 14:42, the PHY reports its link only seconds later)"
log="$O/run2-$T-32p-ping.txt.txt"
n=0
while :; do
	n=$((n + 1))
	"$PY" -I -u e2628uart.py run --port "$PORT" --script scripts/32p-ping.txt --timeout 60 > "$log" 2>&1
	rc=$?; echo "rc=$rc" >> "$log"
	if [ "$rc" = 0 ] && grep -a -q "host 192.168.5.2 is alive" "$log"; then
		echo "   U-Boot reaches 192.168.5.2 (attempt $n)"
		break
	fi
	[ "$n" -lt 12 ] || { echo "ping rc=$rc" >> "$STATE"; stop "U-Boot does not reach 192.168.5.2 after $n tries - nothing was written; check the cable, this PC's address and the TFTP server, then run this script again (see $log)"; }
	echo "   not yet (attempt $n, rc $rc); 5 s"
	sleep 5
done
echo "PASS 2b" >> "$STATE"

echo "$(date '+%H:%M:%S')  3. erase the version header of slot B, and prove it"
step 10-erase-slotb-header-uboot.txt --allow-erase
py -3.14 -I "$ANALYZE" "$O/run2-$T-10-erase-slotb-header-uboot.txt.txt" --erased 0x3a20000 || stop "the version header page is not proven erased - slot B is not written"

echo "$(date '+%H:%M:%S')  4. write slot B"
BODY=$(stat -c %s "$U/tftp-root/slot-body.bin")
step 30-write-slotb-body.txt --allow-flash --expect-tftp-size "$BODY" --timeout 1800
grep -a -q -E "compared all $BODY bytes: the same" "$O/run2-$T-30-write-slotb-body.txt.txt" || stop "the log does not show that U-Boot compared all $BODY bytes of slot B"

if [ "$KEEP" = 1 ]; then
	echo "$(date '+%H:%M:%S')  5. the data partition is left as it is (--keep-overlay): settings and SSH host keys stay"
else
	echo "$(date '+%H:%M:%S')  5. erase the data partition and prove that it is blank"
	step 30c-erase-rootfs-data.txt --allow-overlay --timeout 1800
	step 30b-check-rootfs-data.txt --expect-tftp-size 9175040 --timeout 1800
fi
{
	echo "T=$T"
	echo "MODE=$MODE"
	echo "STATE=PART A DONE $(date '+%H:%M:%S')"
} >> "$STATE"
if [ "$KEEP" = 1 ]; then
	echo "PART A DONE $(date '+%H:%M:%S') - U-Boot is at its prompt; slot B holds the new image; the version header is blank; the data partition was not touched"
else
	echo "PART A DONE $(date '+%H:%M:%S') - U-Boot is at its prompt; slot B holds the image, header and data partition are blank"
fi
