#!/usr/bin/env bash
# Part B of an install or an upgrade (E2628-R11; gated after review 12, 2026-12-23; reworked after review 13).
# Stages; every gate stops the script with STOPPED and exit 1, and PART B DONE with exit 0 needs all of them:
#   0.  before anything is written: Part A of this run ended with PART A DONE (its newest state file),
#       its erase log shows the version header page erased, its write log ends with rc=0 (and, unless
#       Part A kept the overlay, the data-partition logs too); this PC has the port, the firewall
#       rule, the TFTP listener and the two files with the size and sha256 the install scripts state,
#       and the version header in the TFTP root is the one of --image. With --keep, Part A kept the overlay.
#   0b. the router, read-only (script 30e): the version header of slot B is blank NOW, and the first page
#       of slot B is the first page of the image about to be booted. (Rebuilding slot B is what the vendor
#       firmware does about 30 s after its start, if it ran since Part A: then Part A comes first again.)
#   1.  a trial start of what Part A wrote, from flash, by hand (script 31; the version header is still
#       blank), the in-image checks in the same process (script 21), then the checks from this PC and
#       the analysis of the log. (2026-12-26, corrected after review 37) Until the version header is written
#       NO restart may land in the vendor firmware of slot A: about 30 s after its start it copies its own
#       slot over the other one, 0x2500000 to 0x4300000 - the range that holds rootfs_data (mtd9), the kept
#       layer with the household's settings. A power cut in this phase costs the kept layer (the copies of it
#       on this PC are the way back), not just the write. So nothing risky is done while the header is blank.
#   2.  back to U-Boot from the running image (reboot-enter, which catches the 3 s window itself).
#   2b. wait for the Ethernet link: a read-only ping (script 32p) until U-Boot reaches the TFTP server
#       (a ping sent at once after the restart fails - the PHY reports its link seconds later).
#   3.  the version header of slot B (rc 0, and 'were the same').
#   4.  reset: the bootloader selects and checks slot B itself ('select = 1', 'verify kernel success',
#       'verify fs success') and starts the image; script 21 runs again; the checks from this PC (the web
#       UI answers its Chinese login page - LuCI's is HTTP 403 with x-luci-login-required: yes for a
#       visitor who is not logged in - and SSH a dropbear banner; ping is printed, not judged)
#       and the analysis ('all checks hold' for the image named with --image; with --keep also: the SSH
#       host key files, the ULA prefix and the data partition are those of the earlier log).
# Run in Git Bash after flash-part-a-20261223.sh printed PART A DONE (U-Boot at its prompt, TFTP up).
# usage: flash-part-b-20261223.sh [COMx] --image <collected out dir of the image written> --keep <an earlier script-21 log>
#        (without --keep only when Part A did not keep the overlay either)
#        [--stop-after-trial] [--from-stage 2 | 3 [--at-uboot]]
# (2026-12-26, review 36's suggestion 3) A pause between the trial start and the version header: with
# --stop-after-trial the script ends after stage 1 passed (rc 0, 'TRIAL PASSED, STOPPED BEFORE THE VERSION
# HEADER' in its state file): the image runs on trial, its version header is still blank. In that pause the
# checks the chain has no room for are made by hand - read-only, over SSH (trial-check-20261226.sh). NOT the
# Wi-Fi driver's load: an oops while a module loads restarts the board, and with a blank header that start is
# the vendor firmware's (see stage 1) - the driver is loaded after the version header is written.
# Then --from-stage 2 runs stages
# 0, 2, 2b, 2c, 3 and 4; it is allowed only when an earlier state file of Part B holds the line above, is
# younger than Part A's state file and was the trial of this image, so a trial start cannot be skipped.
# 2c reads slot B again (read-only) before the version header: still blank, still the image's first page.
# (2026-12-26 03:07) --from-stage 3: the same, after the version header was WRITTEN FROM THE RUNNING IMAGE
# (write-header-20261226.sh, over SSH: the partition slot1-header, found by name and size, must be blank; the
# block is written and read back). Why: stage 2 is a restart of the board, and with a blank header a restart that
# misses U-Boot's 3 s window starts the vendor firmware, which overwrites the kept layer. With the header in
# place that restart can only start this image (should U-Boot not accept a block written by Linux, it starts the
# vendor firmware - the same way back as below). Stage 3 then lets U-Boot erase and write the same block itself
# and read it back, stage 4 proves by the reset that the bootloader selects slot B: after that nothing depends
# on what Linux wrote. 2c expects the image's header page instead of a blank one.
# (2026-12-26 03:55, review 38) --at-uboot, with --from-stage 2 or 3: the router is at U-Boot's prompt ALREADY -
# a run of this script stopped in its stage 2b, 2c or 3, or the window catcher (catch-window-20261226.sh) caught a
# restart of the board. Stage 2 (reboot-enter) speaks to a RUNNING image: since 2026-12-26 04:12 the tool sends
# one empty line first, and at U-Boot's prompt it stops there - "U-Boot's prompt answered the empty line ... nothing
# was sent", rc 1 (before that its echo probe WAS answered there: this U-Boot has an 'echo' command, and 'reboot'
# was typed into U-Boot - an unknown command there, so harmless, but not a way on). So stage 2 is left out and
# the run goes on with 2b.
# While the trial image runs and the header is blank, the way back is the one that worked on
# 2026-12-25 22:41: flash-an-rollback-20261225.sh.
U="${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart"
PORT=
PY="$U/.venv/Scripts/python.exe"
O="$U/../out/serial-20261221"
ANALYZE="${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}/analyze-triage-20261223.py"
ANALYZE3="${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}/analyze-step3-20261223.py"
COMPARE="${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}/compare-nand-dump.py"
IMAGE=
KEEPLOG=
STOPAFTERTRIAL=0
FROM=1
ATUBOOT=0
usage() { echo "usage: $0 [COMx] --image <collected out dir of the image written> [--keep <an earlier script-21 log>]" >&2
          echo "       [--stop-after-trial] [--from-stage 2 | 3 [--at-uboot]]   (a pause between the trial start and the version header)" >&2; }
args=("$@")
i=0
while [ $i -lt ${#args[@]} ]; do
	a="${args[$i]}"
	case "$a" in
	COM*) PORT="$a" ;;
	--image) i=$((i + 1)); IMAGE="${args[$i]}" ;;
	--keep) i=$((i + 1)); KEEPLOG="${args[$i]}" ;;
	--stop-after-trial) STOPAFTERTRIAL=1 ;;
	--from-stage) i=$((i + 1)); FROM="${args[$i]}" ;;
	--at-uboot) ATUBOOT=1 ;;
	*) usage; exit 2 ;;
	esac
	i=$((i + 1))
done
PORT=${PORT:?the serial port of the USB-TTL adapter (its COMn name on Windows, /dev/ttyUSB0 elsewhere)}
[ -n "$IMAGE" ] || { usage; exit 2; }
case "$FROM" in 1 | 2 | 3) ;; *) usage; exit 2 ;; esac
[ "$FROM" = 1 ] || [ "$STOPAFTERTRIAL" = 0 ] || { usage; exit 2; }       # from stage 2 on there is no trial to stop after
[ "$ATUBOOT" = 0 ] || [ "$FROM" -ge 2 ] || { usage; exit 2; }            # --at-uboot continues a run: stage 2 is the one left out
# (2026-12-26 04:39, review 39's interim note) how a STOPPED run is continued, for the stop texts from stage 2 on
# (the router is at U-Boot's prompt then): a run continued from stage 2 or 3 goes on the same way; a run that
# began at stage 0 or 1 is run again the same way - without --from-stage, whose gate wants a state file that
# only --stop-after-trial writes (the trial start is repeated, about 3 minutes). CONT2: after the version
# header block was erased again, so the continuation starts at stage 2.
CONT="this script again the same way (without --from-stage: the trial start is repeated from U-Boot's prompt)"
CONT2="$CONT"
if [ "$FROM" -ge 2 ]; then
	CONT="this script again with --from-stage $FROM --at-uboot"
	CONT2="this script again with --from-stage 2 --at-uboot"
fi
# (2026-12-26 04:54, review 39's must-fix 2) stage 2c's verdict on the version header page once the first page of
# slot B has proved unchanged: three ways, not two - the image's, blank, or anything else. Prints "go <line>" or
# "stop <text>"; the test _test-partb-hdrway-20261226.sh takes this function from the file.
hdr_way() {                                    # hdr_way <header is the image's: 0|1> <header is blank: 0|1> <FROM>
	case "$1:$2:$3" in
	1:*:3) echo "go the first page of the version header is the image's (written from the running image)" ;;
	1:*:*) echo "stop the version header of slot B is already THIS image's block (first page compared with the image's file; see $O/run2-$T-30e-again-header.txt): step 4a wrote it from the running image and a restart was caught since - nothing to erase. Continue with: this script again with --from-stage 3 --at-uboot (stage 2c then expects the image's header, stage 3 lets U-Boot rewrite and read back the same block)" ;;
	0:1:2) echo "go version header still blank" ;;
	0:1:*) echo "stop the version header of slot B is BLANK, not the image's block that --from-stage 3 expects (see $O/run2-$T-30e-again-header-blank.txt): nothing was written from the running image, or it was erased. Continue with: $CONT2" ;;
	*) echo "stop the version header of slot B is neither blank nor this image's block, while the first page of slot B is still the image's (so the vendor firmware did not rebuild the slot; see $O/run2-$T-30e-again-header.txt): a half-written block or another image's header - U-Boot is at its prompt: erase it (e2628uart.py run --port $PORT --script scripts/10-erase-slotb-header-uboot.txt --allow-erase), then $CONT2" ;;
	esac
}
IMAGE=${IMAGE%/}
for f in kernel-area.bin rootfs-area.bin version-header-block.bin; do
	[ -s "$IMAGE/$f" ] || { echo "--image: $IMAGE has no $f" >&2; exit 2; }
done
[ -z "$KEEPLOG" ] || [ -s "$KEEPLOG" ] || { echo "--keep: no file $KEEPLOG" >&2; exit 2; }
cd "$U" || exit 1
T=$(date +%H%M%S)
STATE="$O/run2-$T-part-b.txt"
MASK='s/([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}/<MAC>/g'
keeparg=()
[ -n "$KEEPLOG" ] && keeparg=(--keep "$(cygpath -m "$KEEPLOG")")

ps() { powershell -NoProfile -Command "$1" 2>/dev/null | tr -d '\r'; }
stop() {                                       # stop <why>: nothing more is sent to the router
	echo "STATE=STOPPED  $*" >> "$STATE"
	echo "STOPPED: $*"
	echo "   (state file $STATE)"
	exit 1
}
{ echo "part B  $T  port $PORT  image $IMAGE  keep ${KEEPLOG:-none}"; } > "$STATE"
show() {                                       # the lines of a run log that matter
	grep -a -E "Bytes transferred|bytes written|bytes read: OK|were the same|compared all|NOT SENT|stopped|Traceback|Error" "$1" | grep -a -v '"autostart" not defined' | cut -c1-150
}
boot_lines() {                                 # what the bootloader and the kernel said (masked)
	grep -a -n -i -E "U-Boot 20|NAND:|totalImgNum|validImgNum|select|verify|crc|Booting|Starting kernel|Linux version|Please press Enter|mount_root|### " "$1" \
		| grep -a -v -i -E "macaddr|ethaddr" | sed -E "$MASK" | cut -c1-190 | head -n 60
}
pc_checks() {                                  # web UI and SSH from this PC (stop on any mismatch)
	local html="$O/run2-$T-luci-$1.html" hdr="$O/run2-$T-luci-$1.headers" code banner where
	# what a stop here leaves: on the trial start nothing is written yet; after the reset the image is installed
	# (2026-12-26: while the version header is blank no restart may land in the vendor firmware - its slot sync
	# overwrites the kept layer, rootfs_data included; see the note on stage 1)
	where="the image runs on trial and the version header is still blank: do NOT power-cycle it (a start of the vendor firmware would overwrite the kept layer); after the cause is fixed, reboot-enter (the image runs), then this script again the same way, without --from-stage; or back to the image before while the trial image runs: flash-aq-rollback-20261226.sh"
	[ "$1" != final ] || where="the image is installed (the version header is written) and running; repeat these checks by hand after the cause is fixed"
	code=$(curl -s -m 10 -D "$hdr" -o "$html" -w "%{http_code}" http://192.168.5.1/cgi-bin/luci/)
	# LuCI answers a visitor who is not logged in with 403 and 'x-luci-login-required: yes' (seen on this
	# board 12-23 06:45 and 13:12); the vendor's own web server answers 200 with another page
	case "$code" in
	200 | 403) ;;
	*) stop "the web UI answers HTTP '$code' on /cgi-bin/luci/, neither 200 nor 403 ($1) - check the cable and this PC's address 192.168.5.2; $where" ;;
	esac
	grep -a -q -E '<html lang="zh-cn"' "$html" || stop "the web UI's page is not the Chinese login page (HTTP $code) ($1); $where"
	grep -a -q -E '<title>[^<]+</title>' "$html" || stop "the web UI's page has no title (HTTP $code) ($1); $where"
	[ "$code" = 200 ] || grep -a -q -i -E '^x-luci-login-required: *yes' "$hdr" || stop "HTTP $code without LuCI's login header ($1); $where"
	echo "   web UI: HTTP $code, $(grep -a -o -E '<html lang="[^"]+"' "$html" | head -n 1), $(grep -a -o -E '<title>[^<]*</title>' "$html" | head -n 1)"
	banner=$(curl -s -m 5 telnet://192.168.5.1:22 2>/dev/null < /dev/null | head -c 60 | tr -d '\r' | head -n 1)
	case "$banner" in
	SSH-2.0-dropbear*) echo "   SSH: $banner" ;;
	*) stop "SSH answers '${banner:0:40}', not a dropbear banner ($1); $where" ;;
	esac
	ping -n 3 192.168.5.1 | iconv -f GBK -t UTF-8 2>/dev/null | grep -a -E "丢失|TTL" | head -n 2 | sed 's/^/   ping (not judged): /'
}
earlier_trial() {                              # (2026-12-26) --from-stage 2: the newest Part B state file, by modification time, that says a trial start passed
	earlier=
	# anchored at the line start (review 37, interim finding): the stop text of the branch below quotes the line, and
	# stop() writes its text into the state file - a stopped lookup must not make the evidence it looked for
	while IFS= read -r f; do
		/usr/bin/grep -a -q -E '^STATE=TRIAL PASSED, STOPPED BEFORE THE VERSION HEADER( |$)' "$f" && { earlier="$f"; return 0; }
	done < <(ls -t "$O"/run2-*-part-b.txt 2>/dev/null | /usr/bin/grep -a -v -F -- "$(basename "$STATE")")
	return 1
}
analyze() {                                    # analyze <log> <output> [more options of the analyzer]
	py -3.14 -I "$ANALYZE3" "$1" "$tri" --image "$(cygpath -m "$IMAGE")" "${keeparg[@]}" "${@:3}" > "$2" 2>&1
	local rc=$?
	echo "--- analysis of the in-image checks ($(basename "$2"))"
	cat "$2"
	[ "$rc" = 0 ] || { grep -a -E "DIFFER|: NO$|NOT " "$2" | head -n 5 >> "$STATE"; stop "the in-image checks do not all hold (rc $rc) - see $2. $3"; }
}

echo "$(date '+%H:%M:%S')  0. what Part A left, and this PC (nothing is written yet)"
pa=$(ls -t "$O"/run2-*-part-a.txt 2>/dev/null | head -n 1)
[ -n "$pa" ] || stop "no state file of a Part A run"
grep -a -q "^STATE=PART A DONE" "$pa" || stop "Part A ($pa) did not end with PART A DONE"
TA=$(sed -n 's/^T=//p' "$pa" | tail -n 1)
MODEA=$(sed -n 's/^MODE=//p' "$pa" | tail -n 1)
[ -n "$TA" ] && [ -n "$MODEA" ] || stop "$pa names neither run nor mode"
tri="$O/run2-$TA-00-triage-install.txt.txt"
echo "   Part A: run $TA, mode $MODEA ($pa)"
for f in 10-erase-slotb-header-uboot 30-write-slotb-body 00-triage-install; do
	[ -f "$O/run2-$TA-$f.txt.txt" ] || stop "the log of Part A's step $f is not there"
done
py -3.14 -I "$ANALYZE" "$O/run2-$TA-10-erase-slotb-header-uboot.txt.txt" --erased 0x3a20000 > /dev/null 2>&1 || stop "Part A's erase log does not show the version header page erased"
tail -n 1 "$O/run2-$TA-30-write-slotb-body.txt.txt" | grep -a -q '^rc=0$' || stop "Part A's write log does not end with rc=0"
if [ "$MODEA" = keep ]; then
	[ -n "$KEEPLOG" ] || stop "Part A kept the overlay, but no --keep log is named: the kept settings and SSH host keys would not be verified against an earlier start - name one (the newest script-21 log before this install)"
else
	for f in 30c-erase-rootfs-data 30b-check-rootfs-data; do
		{ [ -f "$O/run2-$TA-$f.txt.txt" ] && tail -n 1 "$O/run2-$TA-$f.txt.txt" | grep -a -q '^rc=0$'; } || stop "Part A's log $f does not end with rc=0"
	done
	[ -z "$KEEPLOG" ] || stop "--keep is named, but Part A erased the data partition: there are no settings left to compare"
fi
ports=$(ps '[System.IO.Ports.SerialPort]::GetPortNames()' | tr '\n' ' ')
case " $ports " in *" $PORT "*) ;; *) stop "the serial port $PORT is not there (found: ${ports:-none})" ;; esac
[ "$(ps "if (Get-NetFirewallRule -DisplayName 'e2628-tftp-temp' -ErrorAction SilentlyContinue) {'rule'} else {'none'}")" = rule ] \
	|| stop "no firewall rule e2628-tftp-temp"
[ "$(ps "if (Get-NetUDPEndpoint -LocalPort 69 -ErrorAction SilentlyContinue | Where-Object LocalAddress -eq '192.168.5.2') {'listener'} else {'none'}")" = listener ] \
	|| stop "nothing listens on UDP 69 at 192.168.5.2"
for pair in "slot-body.bin 30-write-slotb-body.txt" "version-header-block.bin 32-write-header.txt"; do
	set -- $pair
	f="$U/tftp-root/$1"
	want=$(grep -a -E "^# File served: $1, [0-9]+ bytes \(0x[0-9a-f]+\), sha256 [0-9a-f]{64}\$" "$U/scripts/$2" | head -n 1)
	[ -n "$want" ] || stop "scripts/$2 does not state the size and sha256 of $1"
	wsize=$(echo "$want" | sed -E 's/^# File served: [^,]+, ([0-9]+) bytes.*/\1/')
	wsha=$(echo "$want" | sed -E 's/.*sha256 ([0-9a-f]{64})$/\1/')
	[ "$(stat -c %s "$f")" = "$wsize" ] || stop "$1 is $(stat -c %s "$f") bytes, scripts/$2 expects $wsize"
	[ "$(sha256sum "$f" | cut -c1-64)" = "$wsha" ] || stop "$1 does not have the sha256 scripts/$2 states"
done
cmp -s "$U/tftp-root/version-header-block.bin" "$IMAGE/version-header-block.bin" \
	|| stop "the version-header-block.bin in the TFTP root is not the one of --image $IMAGE"
cmp -s "$U/tftp-root/slot-body.bin" "$IMAGE/slot-body.bin" \
	|| stop "the slot-body.bin in the TFTP root is not the one of --image $IMAGE"
echo "   port, rule, listener, both files and the two pieces of --image: as they should be"
echo "PASS 0" >> "$STATE"

if [ "$FROM" -le 1 ]; then                       # (2026-12-26) with --from-stage 2 or 3 these two stages ran earlier: see the check below
	echo "$(date '+%H:%M:%S')  0b. the router, read-only: the version header of slot B is blank now, and slot B starts as written"
	log="$O/run2-$T-30e-check-slotb.txt.txt"
	"$PY" -I -u e2628uart.py run --port "$PORT" --script scripts/30e-check-slotb.txt --timeout 120 > "$log" 2>&1
	rc=$?; echo "rc=$rc" >> "$log"
	echo "$(date '+%H:%M:%S')  rc=$rc"
	[ "$rc" = 0 ] || { echo "30e rc=$rc" >> "$STATE"; stop "reading the two pages of slot B ended with rc $rc - nothing more is sent; U-Boot is at its prompt (see $log): when the console answers again, this script again the same way (without --from-stage)"; }
	py -3.14 -I "$ANALYZE" "$log" --erased 0x3a20000 > "$O/run2-$T-30e-header.txt" 2>&1 \
		|| { head -n 1 "$O/run2-$T-30e-header.txt"; stop "the version header of slot B is not blank now (see $O/run2-$T-30e-header.txt): if the vendor firmware ran since Part A, it wrote its own - run Part A again first"; }
	py -3.14 -I "$COMPARE" "$log" "$U/tftp-root/slot-body.bin" 0x2500000 --only 0x2500000 > "$O/run2-$T-30e-firstpage.txt" 2>&1 \
		|| { head -n 2 "$O/run2-$T-30e-firstpage.txt"; stop "the first page of slot B is not that of the image to be booted (see $O/run2-$T-30e-firstpage.txt): slot B was changed or rebuilt since Part A (the vendor firmware does that about 30 s after its start) - run Part A again first"; }
	echo "   version header blank; the first page of slot B is the image's"
	echo "PASS 0b" >> "$STATE"

	echo "$(date '+%H:%M:%S')  1. trial start of what Part A wrote, from flash (the version header stays blank); about 2.5 minutes"
	log="$O/run2-$T-31-trial-then-21.txt"
	"$PY" -I -u e2628uart.py run --port "$PORT" --script scripts/31-trial-boot-slotb.txt --allow-boot \
		--then-script scripts/21-linux-system-readonly.txt --selfcheck-wait 0 --after-seconds 0 --timeout 120 > "$log" 2>&1
	rc=$?; echo "rc=$rc" >> "$log"
	echo "$(date '+%H:%M:%S')  rc=$rc"
	boot_lines "$log"
	[ "$rc" = 0 ] || {
		echo "trial start rc=$rc" >> "$STATE"
		stop "the trial start ended with rc $rc - nothing more is sent (see $log). The version header is still blank: do NOT power-cycle - a start of the vendor firmware makes it overwrite slot B AND the kept layer (rootfs_data) about 30 s later; the copies of the kept layer on this PC would be needed (then Part A again). The router is at U-Boot's prompt (bootm answered with an error) or the image runs and its console still answers (then reboot-enter brings U-Boot back): in both cases this script again the same way, without --from-stage (the trial start is repeated; a new image: Part A first)"
	}
	grep -a -q -F "Linux version" "$log" || stop "the log of the trial start does not contain 'Linux version' (see $log)"
	pc_checks trial
	analyze "$log" "$O/run2-$T-analysis-trial.txt" "The image runs and the version header is still blank: do NOT power-cycle it (a start of the vendor firmware would overwrite the kept layer). After the cause is fixed: reboot-enter (the image runs), then this script again the same way, without --from-stage (the trial start is repeated; a new image: Part A first)"
	echo "PASS 1" >> "$STATE"
if [ "$STOPAFTERTRIAL" = 1 ]; then
	echo "STATE=TRIAL PASSED, STOPPED BEFORE THE VERSION HEADER $(date '+%H:%M:%S')" >> "$STATE"
	echo "TRIAL PASSED, STOPPED HERE $(date '+%H:%M:%S') (option --stop-after-trial): the image runs on trial and its version header is still blank - while it is, no restart may land in the vendor firmware (its slot sync would overwrite the kept layer)"
	echo "   (the pause: read-only checks from this PC over SSH - trial-check-20261226.sh --no-wan; NOT the Wi-Fi driver's load: an oops now would restart into the vendor firmware;"
	echo "    then write-header-20261226.sh --yes (the version header from the running image - no restart while it is blank) and this script again with --from-stage 3;"
	echo "    or this script again with --from-stage 2 (U-Boot writes the header after a restart). The way back while the trial image runs: flash-aq-rollback-20261226.sh)"
	exit 0
fi
else
	# --from-stage 2 or 3: the trial start of this image passed earlier - an earlier state file of Part B has to say so
	earlier_trial || stop "--from-stage $FROM, but no earlier state file of Part B says that a trial start passed (looked for 'STATE=TRIAL PASSED, STOPPED BEFORE THE VERSION HEADER' in $O/run2-*-part-b.txt): the trial start cannot be skipped - run this script without --from-stage"
	# and that trial must be younger than Part A's state file: otherwise slot B was written again after it
	# (by modification time - the names hold only the time of day; runs of 2026-12-23 share names with later days)
	[ "$earlier" -nt "$pa" ] || stop "--from-stage $FROM: the trial start that passed ($earlier, $(date -r "$earlier" '+%m-%d %H:%M:%S')) is not younger than Part A's run $TA ($(date -r "$pa" '+%m-%d %H:%M:%S')) - slot B was written again since then: run this script without --from-stage"
	# and it has to be the trial of THIS image (the state file's first line names it)
	head -n 1 "$earlier" | /usr/bin/grep -a -q -F " image $IMAGE " || stop "--from-stage $FROM: the trial start that passed ($(basename "$earlier")) was of another image - its first line: '$(head -n 1 "$earlier" | cut -c1-120)'; this run names $IMAGE: run this script without --from-stage"
	echo "continued from stage $FROM: the trial start passed earlier ($(basename "$earlier"), $(date -r "$earlier" '+%m-%d %H:%M:%S')), after Part A's run $TA"
fi

echo "$(date '+%H:%M:%S')  2. back to U-Boot from the running image"
log="$O/run2-$T-31b-reboot-enter.txt"
if [ "$ATUBOOT" = 1 ]; then
	# (2026-12-26 04:55, review 39) --at-uboot given while an image runs would only show in 2b's twelve failed tries:
	# one look at the SSH port says it at once (nothing answers there while the board is at U-Boot's prompt)
	banner=$(curl -s -m 5 telnet://192.168.5.1:22 2>/dev/null < /dev/null | head -c 60 | tr -d '\r' | head -n 1)
	case "$banner" in
	"") echo "   stage 2 left out (--at-uboot): nothing answers on 192.168.5.1:22 - the router is at U-Boot's prompt, as --at-uboot says" ;;
	*) stop "--at-uboot is given, but something answers on 192.168.5.1:22 ('${banner:0:40}'): the router is NOT at U-Boot's prompt - an image runs. Run this script again without --at-uboot (stage 2 then brings U-Boot back by reboot-enter); nothing was done in this run" ;;
	esac
else
	"$PY" -I -u e2628uart.py reboot-enter --port "$PORT" --allow-boot > "$log" 2>&1
	rc=$?; echo "rc=$rc" >> "$log"
	echo "$(date '+%H:%M:%S')  rc=$rc"
	[ "$rc" = 0 ] || {
		echo "reboot-enter rc=$rc" >> "$STATE"
		stop "U-Boot's window was not caught (rc $rc; see $log). Five cases: (a) the console did not answer, 'reboot' was not sent - the image still runs, nothing changed: run this script again the same way; (b) the vendor firmware started - about 30 s after its boot it copies its own slot over slot B and over the data partition, so the kept layer is overwritten and the copies on this PC are needed: on this PC start 'e2628uart.py enter --port <port> --wait 240', power-cycle the router (the tool sends '1' and the password; there is no other way into the window from the vendor firmware), then flash-aq-rollback-20261226.sh --from-uboot (the first flash's form), then the kept layer from the copies (restore-overlay-20261226.sh); (c) the boot-mode password was refused: 'e2628uart.py enter --port $PORT --resume' brings U-Boot to its prompt, then $CONT (it is at the prompt then - no reboot-enter); (d) the log says \"U-Boot's prompt answered the empty line - the router is at U-Boot's prompt already\" - the router was at U-Boot's prompt already (a run that stopped in 2b, 2c or 3, or the window catcher caught a restart): run $CONT; (e) the log shows 'echo (sync)' and 'reboot' sent and no window afterwards - the router was at U-Boot's prompt and the guard did not recognise it (U-Boot answered the echo and called 'reboot' an unknown command: nothing happened): run $CONT as well"
	}
fi
echo "PASS 2" >> "$STATE"

echo "$(date '+%H:%M:%S')  2b. wait for the Ethernet link: U-Boot has to reach the TFTP server (a ping sent at once after a restart of the image fails: 2026-12-23 14:42, the PHY reports its link only seconds later)"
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
	[ "$n" -lt 12 ] || { echo "ping rc=$rc" >> "$STATE"; stop "U-Boot does not reach 192.168.5.2 after $n tries - nothing was written in this stage; check the cable, this PC's address and the TFTP server. Slot B is written, its version header is $([ "$FROM" = 3 ] && echo 'the image’s' || echo blank); U-Boot is at its prompt (see $log): once it reaches this PC again, $CONT"; }
	echo "   not yet (attempt $n, rc $rc); 5 s"
	sleep 5
done
echo "PASS 2b" >> "$STATE"
if [ "$FROM" -ge 2 ]; then
	# (2026-12-26) with --from-stage 2 or 3 the image ran longer since the trial start: read slot B again before
	# anything is written - any restart while the header is blank starts the vendor firmware, which rebuilds slot B
	# and its version header about 30 s after its start (and, in the same copy, the data partition); the header
	# written onto that would not match slot B's content. The check reads the header page and the first page: a
	# rebuild that has begun rewrites the first page first (review 37 asked for a comparison of the whole slot; a
	# rebuild caught half-way needs a restart during the vendor's copy - and has cost the kept layer anyway)
	echo "$(date '+%H:%M:%S')  2c. (continued from stage $FROM) slot B again, read-only: the version header is as this continuation expects ($([ "$FROM" = 3 ] && echo 'the image’s - written from the running image' || echo blank)), and slot B is still what Part A wrote"
	log="$O/run2-$T-30e-again-check-slotb.txt.txt"
	"$PY" -I -u e2628uart.py run --port "$PORT" --script scripts/30e-check-slotb.txt --timeout 120 > "$log" 2>&1
	rc=$?; echo "rc=$rc" >> "$log"
	echo "$(date '+%H:%M:%S')  rc=$rc"
	[ "$rc" = 0 ] || { echo "30e again rc=$rc" >> "$STATE"; stop "reading the two pages of slot B ended with rc $rc - nothing more is sent; U-Boot is at its prompt (see $log): when the console answers again, $CONT"; }
	# (2026-12-26 04:54, review 39's must-fix 2) three ways, not two: the first page of slot B first (a rebuild by
	# the vendor firmware rewrites it), then the header page - the image's, blank, or anything else
	py -3.14 -I "$COMPARE" "$log" "$U/tftp-root/slot-body.bin" 0x2500000 --only 0x2500000 > "$O/run2-$T-30e-again-firstpage.txt" 2>&1 \
		|| { head -n 2 "$O/run2-$T-30e-again-firstpage.txt"; stop "the first page of slot B is not that of the image any more (see $O/run2-$T-30e-again-firstpage.txt): slot B was changed or rebuilt since the trial start (the vendor firmware does that about 30 s after its start) - run Part A again first (the router is at U-Boot's prompt: Part A, then this script with --stop-after-trial)"; }
	hdr_img=0
	py -3.14 -I "$COMPARE" "$log" "$U/tftp-root/version-header-block.bin" 0x3a20000 --only 0x3a20000 > "$O/run2-$T-30e-again-header.txt" 2>&1 && hdr_img=1
	hdr_blank=0
	py -3.14 -I "$ANALYZE" "$log" --erased 0x3a20000 > "$O/run2-$T-30e-again-header-blank.txt" 2>&1 && hdr_blank=1
	way=$(hdr_way "$hdr_img" "$hdr_blank" "$FROM")
	case "$way" in
	go\ *) echo "   ${way#go }" ;;
	*) stop "${way#stop }" ;;
	esac
	echo "   the first page of slot B is still the image's"
	echo "PASS 2c" >> "$STATE"
fi

echo "$(date '+%H:%M:%S')  3. the version header of slot B"
log="$O/run2-$T-32-write-header.txt.txt"
"$PY" -I -u e2628uart.py run --port "$PORT" --script scripts/32-write-header.txt --allow-header --allow-erase \
	--expect-tftp-size "$(stat -c %s "$U/tftp-root/version-header-block.bin")" --timeout 600 > "$log" 2>&1
rc=$?; echo "rc=$rc" >> "$log"
show "$log"
[ "$rc" = 0 ] || { echo "step 32 rc=$rc" >> "$STATE"; stop "the version header step ended with rc $rc - slot B is written; its version header is blank, or was written without the read-back proving it; U-Boot is at its prompt (see $log) - then $CONT; after a partial block (the erase ran, the write did not finish) erase it first - e2628uart.py run --port $PORT --script scripts/10-erase-slotb-header-uboot.txt --allow-erase - and $CONT2"; }
grep -a -q "were the same" "$log" || stop "the log does not show the version header read back as written (see $log) - U-Boot is at its prompt: $CONT"
echo "step 32 rc=0" >> "$STATE"

echo "$(date '+%H:%M:%S')  4. reset; the bootloader selects and checks slot B; the image runs the in-image checks (about 2.5 minutes)"
log="$O/run2-$T-33-reset-then-21.txt"
"$PY" -I -u e2628uart.py run --port "$PORT" --script scripts/33-reset.txt --allow-boot \
	--then-script scripts/21-linux-system-readonly.txt --selfcheck-wait 0 --after-seconds 0 --timeout 120 > "$log" 2>&1
rc=$?; echo "rc=$rc" >> "$log"
echo "$(date '+%H:%M:%S')  rc=$rc"
boot_lines "$log"
[ "$rc" = 0 ] || { echo "step 33+21 rc=$rc" >> "$STATE"; stop "the reset step ended with rc $rc - nothing more is sent; the router is on its own (see $log; 'select = 0' or a CRC error in the bootloader's lines means it went back to slot A and the vendor firmware is running). The version header is written: the image counts as installed - if it runs and answers, trial-check-20261226.sh --wifi --name installed makes the checks by hand; if not, the way back is flash-aq-rollback-20261226.sh --installed-header <this image's version-header-block.bin> by the serial console"; }
for s in "select = 1" "verify kernel success" "verify fs success"; do
	grep -a -q -F "$s" "$log" || stop "the bootloader's log does not say '$s' - slot B was not selected and checked as it should be; the vendor firmware in slot A is probably running (see $log)"
done
pc_checks final
analyze "$log" "$O/run2-$T-analysis.txt" --header-written "The image is installed (the version header is written) and runs; the checks from this PC passed"
echo "STATE=PART B DONE $(date '+%H:%M:%S')" >> "$STATE"
echo "PART B DONE $(date '+%H:%M:%S') - the trial start and the bootloader's own start of slot B both passed every check"
