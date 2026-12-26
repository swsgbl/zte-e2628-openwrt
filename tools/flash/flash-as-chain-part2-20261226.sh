#!/usr/bin/env bash
# (2026-12-26 15:39) THE FORM FOR IMAGE 20261226as (20261226aq plus the wireless update): made by text substitution from
# flash-aq-chain-part2-20261226.sh - the tag of the image written, that of the installed image (20261226aq), the keep
# record's name, the names of the companion scripts, the baseline ruleset's record, the first header sentences and this
# note differ (the diff: out\compare-aq-as\chain-forms.diff). The rule for the pause: the firewall files of as are
# aq's, so the trial's ruleset must be THE SAME as the baseline's (aq's record with its WAN on line,
# trial-check-20261226-152453-baseline.ruleset.txt; 0 lines) - not 4 lines, as it was for aq against an. A difference stops here;
# --accept-ruleset-diff only for lines that were read and explained.
# (2026-12-26 01:35; 02:35 after review 37; 03:17 the header from the running image; 03:57 after review 38) The
# second half of flash-as-chain-20261226.sh (review 36's suggestion 3: a pause between the trial start and the
# version header). Run when the first half ended with CHAIN PAUSED AFTER THE TRIAL START and the read-only check of
# the pause was made: trial-check-20261226.sh --no-wan --name trial (the WAN cable is unplugged for the trial) and
# trial-ruleset-compare-20261226.sh. No Wi-Fi driver load in the pause: with a blank version header a restart lands
# in the vendor firmware, whose slot sync overwrites the kept layer. Steps:
#   0. this PC, as before the chain: preflight-as-20261226.sh --need-fallback (from here on the router leaves its
#      running system until the bootloader starts slot B itself: this PC has to stay reachable without the router),
#      the gate: the newest trial check is younger than the trial start that passed and ended with 0 failed; and
#      (review 38) the firewall's ruleset of the trial against the baseline of the image before (aq, its WAN on line, 15:24): a
#      difference stops here, before anything more is written - read the lines (masked), and continue with
#      --accept-ruleset-diff only when they are explained (e.g. sets that the router fills from DNS while its WAN is
#      unplugged);
#   4a. the version header written FROM THE RUNNING IMAGE (write-header-20261226.sh --yes): the partition found by
#      name and size, blank (or holding this image's header already: then nothing is written), writable; the image's
#      block written and read back. This takes the restart out of the time in which the header is blank - a restart
#      with a blank header that misses U-Boot's 3 s window starts the vendor firmware. (The vendor firmware's own
#      slot sync writes the other slot's header from Linux too.)
#   4a2. the window catcher (catch-window-20261226.sh, started by the first half) is stopped: it held the serial
#      port through the pause and would have caught a restart of the board into U-Boot's prompt;
#   4b. Part B continued (--from-stage 3): back into U-Boot - now a missed window would start this image, not the
#      vendor firmware -, slot B read again (stage 2c: the header page is the image's, the first page still the
#      image's), U-Boot erases and writes the same header block itself and reads it back, reset with the in-image
#      checks, the checks from this PC and the analysis. PART B DONE means installed.
#   --uboot-writes: the first form, without 4a: Part B --from-stage 2 writes the header after the restart (the
#      restart then happens with the header blank). For when write-header-20261226.sh did not succeed and the
#      partition is still blank.
# If this chain stops in 4b, the router is at U-Boot's prompt (Part B stopped in 2b, 2c or 3) or on its own
# (stage 4): to continue by hand, Part B is run again with --from-stage <2 or 3> --at-uboot (its log says where
# it stopped); after a partial header block: erase it first (scripts/10-erase-slotb-header-uboot.txt), then
# --from-stage 2 --at-uboot.
# The TFTP server, the firewall rule and the fixed address 192.168.5.2 have to be as the first half left them
# (Part B's stage 0 checks them again). Until Part B says DONE the way back is flash-aq-rollback-20261226.sh (with
# --installed-header <as's version-header-block.bin> once 4a wrote the header).
# After CHAIN DONE, by hand: the Wi-Fi driver's load (wifi-load-20261223.sh <port> - the image is installed now, an
# oops comes back into it), trial-check-20261226.sh --wifi --no-wan --name trial-wifi, then the user plugs the WAN
# cable back in, trial-check-20261226.sh --wifi --name installed, trial-ruleset-compare; then iwlwav.boot.enabled=1
# and a reboot check; the PC's temporary settings are undone last.
# usage (Git Bash, in the background): bash flash-as-chain-part2-20261226.sh [--uboot-writes] [--accept-ruleset-diff]
#        (PORT=COMx to override)
set -u
U=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
R=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}
O=$U/../out/serial-20261221
T=$(date +%H%M%S)
L=$O/chain2-$T.log
PORT=${PORT:?the serial port of the USB-TTL adapter (its COMn name on Windows, /dev/ttyUSB0 elsewhere)}
UBOOTWRITES=0; ACCEPTDIFF=0
while [ $# -gt 0 ]; do
	case "$1" in
	--uboot-writes) UBOOTWRITES=1 ;;
	--accept-ruleset-diff) ACCEPTDIFF=1 ;;
	*) echo "usage: $0 [--uboot-writes] [--accept-ruleset-diff]" >&2; exit 2 ;;
	esac
	shift
done
FROM=3
[ "$UBOOTWRITES" = 0 ] || FROM=2
KEEP="$R/out/serial-20261221/rehearsal-step3-152415-20261226aq.txt"
HDRAP="$R/out/20261226as/version-header-block.bin"
# (2026-12-26 05:31, review 40) what the window catcher's status means for step 0. Three facts decide, in this order:
# does it run (status line 1); its state (status line 2 - written by the loop itself and reset by every start, so
# never an earlier catcher's: waiting / WINDOW CAUGHT / ALARM); does the board answer over SSH (an image that
# answers is not sitting at U-Boot's prompt - so a CAUGHT state with SSH answering is an old one, e.g. a rehearsal's).
# Prints "ok <line>", "warn <line>" or "stop <text>"; the test _test-part2-catcherway-20261226.sh takes this
# function from the file.
catcher_way() {                                 # catcher_way <status line 1> <state: waiting|caught|alarm|none> <ssh answers: 1|0>
	case "$1" in
	"the window catcher runs"*)
		if [ "$2" = waiting ]; then echo "ok the window catcher is waiting (a restart of the board in the pause would be caught into U-Boot's prompt)"
		else echo "stop step 0 (the window catcher runs but its state is not 'waiting' ('$2'): read its last lines above before going on)"; fi ;;
	"no window catcher runs")
		if [ "$3" = 1 ]; then
			echo "warn the window catcher does not run (its state: '$2' - an old one, the board answers over SSH): the board is not guarded against a restart"
		elif [ "$2" = caught ]; then
			echo "stop step 0 (the window catcher caught a restart of the board: it sits at U-Boot's prompt and does not answer over SSH. The trial image restarted by itself, or the power blinked: think about which before going on. On: bash $S/flash-part-b-20261223.sh $PORT --image $R/out/20261226as --keep $KEEP --from-stage 2 --at-uboot while the version header is still blank (no 4a wrote it yet), or --from-stage 3 --at-uboot when an earlier 4a of this chain already wrote it (stage 2c tells which). Back: bash $S/flash-aq-rollback-20261226.sh (the router is at U-Boot's prompt: its step 1 sees so and goes on; with --installed-header $HDRAP once the header was written)"
		elif [ "$2" = alarm ]; then
			echo "stop step 0 (the window catcher ended with ALARM: it stopped without a catch and the board does not answer over SSH - read its last lines above and the tool's own log under uart\logs. Board at U-Boot's prompt: on with Part B --from-stage 2 --at-uboot (--from-stage 3 --at-uboot once the header was written), or back with flash-aq-rollback-20261226.sh; vendor firmware running: the kept layer is being overwritten - the way back is flash-aq-rollback-20261226.sh --from-uboot after a power cycle with 'e2628uart.py enter --port <port> --wait 240', then the restore)"
		else
			echo "stop step 0 (the window catcher does not run (its state: '$2') and the board does not answer over SSH: read the catcher's last lines above and look at the board - ping, the serial console. Board at U-Boot's prompt: Part B --from-stage 2 --at-uboot (--from-stage 3 --at-uboot once the header was written), or flash-aq-rollback-20261226.sh; vendor firmware running: flash-aq-rollback-20261226.sh --from-uboot after a power cycle with 'e2628uart.py enter --port <port> --wait 240', then the restore)"
		fi ;;
	*) echo "stop step 0 (the window catcher's status is not understood: '$1' / '$2' - run bash $S/catch-window-20261226.sh status by hand)" ;;
	esac
}
cd "$U" || exit 2
{
	echo "chain part 2 $T  port $PORT  $(date '+%Y-%m-%d %H:%M:%S')  form: $([ "$UBOOTWRITES" = 1 ] && echo 'U-Boot writes the version header after the restart' || echo 'the version header from the running image, then U-Boot writes it again')"
	step() { echo "--- $1  $(date '+%H:%M:%S')"; }
	stop() { echo "CHAIN STOPPED after $1  $(date '+%H:%M:%S')"; exit 1; }
	step "0. this PC: the preflight with --need-fallback, the gate on the trial check of the pause, and the ruleset against the baseline"
	bash "$S/preflight-as-20261226.sh" --need-fallback || stop "step 0 (the checks on this PC - its FAIL line(s) above say which)"
	# (2026-12-26 04:57, review 39; 05:31, review 40) what became of the window catcher during the pause: runs? state?
	# does the board answer over SSH? - the three lines of catch-window's status and one probe decide (catcher_way)
	st=$(bash "$S/catch-window-20261226.sh" status 2>&1)
	echo "$st" | cut -c1-200
	l1=$(printf '%s\n' "$st" | head -n 1)
	l2=$(printf '%s\n' "$st" | sed -n '2p')
	cstate=none
	case "$l2" in "state: waiting"*) cstate=waiting ;; "state: WINDOW CAUGHT"*) cstate=caught ;; "state: ALARM"*) cstate=alarm ;; esac
	sshx=0; bash "$S/ssh-e2628-20261224.sh" true > /dev/null 2>&1 && sshx=1
	way=$(catcher_way "$l1" "$cstate" "$sshx")
	case "$way" in
	ok\ *) echo "   ${way#ok }" ;;
	warn\ *) echo "   WARNING: ${way#warn }" ;;
	*) stop "${way#stop }" ;;
	esac
	bash "$S/trial-check-20261226.sh" --gate || stop "step 0 (the gate on the trial check - run trial-check-20261226.sh --no-wan --name trial again, look at its FAIL line(s))"
	rec=$(ls -t "$O"/trial-check-*-trial.txt "$O"/trial-check-*-trial-*.txt 2>/dev/null | /usr/bin/grep -a -v -E '\.ruleset\.txt$' | head -n 1)
	rs=${rec%.txt}.ruleset.txt
	base=$O/trial-check-20261226-152453-baseline.ruleset.txt
	[ -s "$rs" ] && [ -s "$base" ] || stop "step 0 (no ruleset record of the trial or no baseline: $(basename "$rs" 2>/dev/null) / $(basename "$base"))"
	bash "$S/trial-ruleset-compare-20261226.sh" "$base" "$rs" > "$O/chain2-$T-ruleset-compare.txt" 2>&1
	tail -n 3 "$O/chain2-$T-ruleset-compare.txt" | cut -c1-200
	if /usr/bin/grep -a -q '^RESULT: the same ruleset' "$O/chain2-$T-ruleset-compare.txt"; then
		echo "   the trial's ruleset is the baseline's"
	elif [ "$ACCEPTDIFF" = 1 ]; then
		echo "   the trial's ruleset DIFFERS from the baseline's - accepted by --accept-ruleset-diff (the lines are in $O/chain2-$T-ruleset-compare.txt)"
	else
		stop "step 0 (the trial's ruleset differs from the baseline's - the masked lines are in $O/chain2-$T-ruleset-compare.txt; read them: sets the router fills from DNS cannot be filled while its WAN is unplugged - if that is all, run this script again with --accept-ruleset-diff)"
	fi
	if [ "$UBOOTWRITES" = 0 ]; then
		step "4a. the version header written from the running image (about half a minute; no restart)"
		# (2026-12-26 06:31) write-header-20261226.sh names ap's folder unless IMAGE does (its default): with the TFTP
		# root stamped for aq it would stop here, before writing, on "is not ...'s - stamp it first"
		IMAGE="$R/out/20261226as" bash "$S/write-header-20261226.sh" --yes > "$O/chain2-$T-4a-write-header.txt" 2>&1
		rc=$?
		grep -a -E 'partition|RESULT|rc=' "$O/chain2-$T-4a-write-header.txt" | tail -n 6 | cut -c1-220
		[ $rc = 0 ] || stop "step 4a (the version header was not written from the running image - the lines above and $O/chain2-$T-4a-write-header.txt say why; the image runs on and nothing is installed). The partition blank again (the board script erases a block the write left and reads it back): run this script again (step 4a once more, no restart), or with --uboot-writes, or roll back with flash-aq-rollback-20261226.sh. A half-written block left even after that erase: do NOT restart by habit - the way on is reboot-enter (the image runs; the 3 s window has to be caught), at U-Boot's prompt erase the block (e2628uart.py run --script scripts/10-erase-slotb-header-uboot.txt --allow-erase), then Part B --from-stage 2 --at-uboot; the window catcher is still running after a failed 4a (it guards the blank header): stop it before anything else opens the serial port - bash $S/catch-window-20261226.sh --stop (it refuses while the board does not answer over SSH: a catch may be in progress). If the catcher's state says WINDOW CAUGHT (bash $S/catch-window-20261226.sh status; the board restarted since the pause began and sits at U-Boot's prompt, so SSH cannot work): Part B goes on directly with --from-stage 2 --at-uboot while the header is still blank, or back with flash-aq-rollback-20261226.sh"
		echo "   the version header is in its partition (the image is NOT installed before Part B is done; the way back from here: flash-aq-rollback-20261226.sh --installed-header $HDRAP)"
	fi
	step "4a2. the window catcher is stopped (it held the serial port through the pause; it stops only while the board answers over SSH)"
	out=$(bash "$S/catch-window-20261226.sh" --stop 2>&1)
	echo "$out" | cut -c1-200
	case "$out" in *"; the port is free") ;; *) stop "step 4a2 (the window catcher was not stopped: $out - Part B needs the serial port. The catcher refuses while the board does not answer over SSH: the board may be restarting and the catcher catching the window right now - wait a minute, then bash $S/catch-window-20261226.sh status: state WINDOW CAUGHT means the board sits at U-Boot's prompt and the version header is written (4a ran) - Part B goes on with --from-stage 3 --at-uboot; when the board answers over SSH again, run this script again (4a is idempotent: the header is there, nothing else has to be repeated)" ;; esac
	step "4b. part B, continued from stage $FROM: back into U-Boot, the link, slot B read again, the version header by U-Boot, reset with the in-image checks (about 7 minutes)"
	bash "$S/flash-part-b-20261223.sh" "$PORT" --image "$R/out/20261226as" --keep "$KEEP" --from-stage "$FROM" > "$O/chain2-$T-4b-part-b.txt" 2>&1
	rc=$?
	echo "rc=$rc"
	grep -a -E 'PASS|STOPPED|DONE|continued|still|image.s \(written|left out|step |web UI|SSH:|RESULT' "$O/chain2-$T-4b-part-b.txt" | tail -n 28 | cut -c1-220
	[ $rc = 0 ] || stop "step 4b (the Part B log $O/chain2-$T-4b-part-b.txt says where it stopped. The router is at U-Boot's prompt (2b, 2c, 3) - continue by hand: bash $S/flash-part-b-20261223.sh $PORT --image $R/out/20261226as --keep $KEEP --from-stage $FROM --at-uboot; after a partial header block: erase it first (e2628uart.py run --script scripts/10-erase-slotb-header-uboot.txt --allow-erase), then --from-stage 2 --at-uboot$([ "$UBOOTWRITES" = 0 ] && echo "; the way back now: flash-aq-rollback-20261226.sh --installed-header $HDRAP" || echo "; before the restart: the window catcher can be started again (catch-window-20261226.sh start)")"
	echo "CHAIN DONE  $(date '+%H:%M:%S') - image 20261226as is installed (U-Boot wrote its version header, read it back and selected slot B by it) and runs"
	echo "   now, by hand (Git Bash):"
	echo "      bash $S/wifi-load-20261223.sh $PORT                                   the Wi-Fi driver's load by the console (the image is installed: an oops comes back into it)"
	echo "      bash $S/trial-check-20261226.sh --wifi --no-wan --name trial-wifi      the checks with the driver loaded (the WAN cable is still unplugged)"
	echo "      then the user plugs the WAN cable back in:  bash $S/trial-check-20261226.sh --wifi --name installed"
	echo "      bash $S/iwlwav-boot-toggle-20261225.sh 1 --yes, a reboot check; then the PC's temporary settings are undone"
	echo "   the way back now (the image is installed): flash-aq-rollback-20261226.sh --installed-header $HDRAP by the serial console"
} > "$L" 2>&1
exit $?
