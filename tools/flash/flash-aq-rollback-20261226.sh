#!/usr/bin/env bash
# (2026-12-26 15:47) THE ROLLBACK FORM: back from image 20261226as (on trial, or installed) to 20261226aq. Made by text
# substitution from flash-an-rollback-20261225.sh, whose form without options worked on 2026-12-25 22:41-22:47 (its
# text is kept below, from "Two forms"). Changed: the tag of the image rolled back TO, the names of the scripts, the
# keep log, the default of --installed-header (as's block: as is the image expected in slot B), the kernel named in one
# line, step 4 and this note.
# When: the trial start of as, its checks in the pause or its checks with the Wi-Fi driver failed, or its first boot
# misbehaved - put back the image that ran until the chain. The kept layer is kept by Part A (--keep-overlay): the
# household's settings stay. One background command, because this PC's wired adapter is the only way to the router:
#   0. this PC: the pieces of 20261226aq into the TFTP root (stamp-install-scripts.py), the two install scripts
#      stamped with their numbers, the files compared with the collected folder, the TFTP listener, the port;
#   1. reboot-enter: out of as into U-Boot's prompt;
#   2. Part A: slot B written with 20261226aq (its version header is blank, or as's - which the triage accepts with
#      --installed-header), read back; the writable layer is kept;
#   3. Part B: the trial start, the version header, the reset with the in-image checks, the checks from this PC
#      and the analysis, against the collected folder of 20261226aq and its script-21 log of 15:24;
#   4. the console scripts stamped for 20261226aq again (they were stamped for as: wifi-load compares the modules
#      with the stamped image's list), the Wi-Fi driver's load by the console, trial-check with the driver loaded.
#      Before the chain iwlwav.boot.enabled was set to 0: after this rollback the driver is loaded by step 4, and
#      iwlwav-boot-toggle-20261225.sh 1 --yes puts the load at boot back (by hand, with a reboot check).
# (2026-12-26, after review 37) Two forms.
#  Without options - the trial image runs and its version header is blank (this is the only moment: while the
#      header is blank NO restart may land in the vendor firmware). The an form ran so on 2026-12-25 22:41-22:47; this form has not run yet. After CHAIN DONE of as the same
# form serves as it is (the default of --installed-header is as's block: a missed boot window then starts as,
# which is installed). (2026-12-26 04:22) If the window catcher caught a restart, the router is at U-Boot's prompt already: reboot-enter then sends one empty line and says so (rc 1; e2628uart.py since 04:12) - step 1 goes on.
#  --from-uboot - the board restarted into the VENDOR firmware while the header was blank. About 30 s after its
#      start the vendor firmware copies its own slot over the other one, 0x2500000 to 0x4300000, and that range
#      holds the data partition (mtd9): the kept layer - all of the household's settings - is overwritten. The way
#      back is then the first flash's form:
#        a. this PC, in the foreground:  e2628uart.py enter --port <port> --wait 240   (it waits for the power-on
#           banner), then the router OFF and ON - the tool sends '1' into the 3 s window and the password, and
#           leaves U-Boot at its prompt (from the vendor firmware there is no 'reboot' into that window);
#        b. this script with --from-uboot: step 1 is left out; Part A without --installed-header and without
#           --keep-overlay (the triage of a first flash; the data partition erased and proven blank); Part B
#           without --keep. 20261226aq then runs with DEFAULT settings and NEW SSH host keys;
#        b2. (2026-12-26 05:04, correcting the 03:58 note) NO KEY IS NEEDED: a fresh install lets root in over SSH
#           while its password is empty - dropbear accepts the 'none' request for root (the built tree's patch
#           600-allow-blank-root-password: svr-auth.c 124-128), and rpcd, through which LuCI logs in, accepts an
#           empty password hash (session.c 832-836). The image seeds neither a key nor a root password, and the
#           PC's key lived in the kept layer - but the ssh helper's first 'none' attempt is simply accepted once
#           the new host key is in known_hosts. Read in the built tree's sources, not yet seen on a board.
#           Fallback: the PC's public key pasted in LuCI (http://192.168.5.1, root, EMPTY password, System ->
#           Administration -> SSH-Keys; pubkey-to-clipboard-20261226.sh puts it on the clipboard).
#        c. the host keys into known_hosts (hostkeys-to-known-hosts-20261226.sh --write), then
#           'ssh-e2628-20261224.sh uptime' answers, then the kept layer from
#           the copies on this PC (scripts\out\insystem\overlay-upper-pre-ao-*.tar, made while 20261226aq ran - the newest copy, made before the chain for 20261226as):
#           restore-overlay-20261226.sh, which restarts the board; step 4 is left out - the copy holds
#           20261226aq's own settings, and the Wi-Fi driver loads at boot again. The copy also holds the ORIGINAL host keys: after that restart they
#           are the board's again and known_hosts has to be renewed once more (review 38).
#      NOT REHEARSED as a whole (a rehearsal means the vendor firmware on the real board): a, b and the
#      read-only half of c were (the write half only against a copy in WSL and, in RAM, on the board).
#  --installed-header <file> - what slot B's version header is, when it is neither as's block (the default of this
#      form: as installed, or as on trial after write-header-20261226.sh wrote its header) nor blank - e.g. after a
#      half-written header block was erased (Part A's triage accepts the header of the image named, or a blank one;
#      with the wrong file it stops before anything is written).
# usage (Git Bash, in the background): bash flash-aq-rollback-20261226.sh [--from-uboot] [--installed-header <file>]
#        (PORT=COMx to override)
set -u
U=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
R=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}
O=$U/../out/serial-20261221
T=$(date +%H%M%S)
L=$O/rollback-$T.log
PORT=${PORT:?the serial port of the USB-TTL adapter (its COMn name on Windows, /dev/ttyUSB0 elsewhere)}
IMG=$R/out/20261226aq
FROMUBOOT=0
HDR="$R/out/20261226as/version-header-block.bin"
while [ $# -gt 0 ]; do
	case "$1" in
	--from-uboot) FROMUBOOT=1 ;;
	--installed-header) shift; HDR=${1:-} ;;
	*) echo "usage: $0 [--from-uboot] [--installed-header <version-header-block.bin>]" >&2; exit 2 ;;
	esac
	shift
done
[ -n "$HDR" ] && [ -s "$HDR" ] || { echo "--installed-header: no file '${HDR}'" >&2; exit 2; }
[ "$FROMUBOOT" = 0 ] || HDR=none
cd "$U" || exit 2
{
	echo "rollback to 20261226aq $T  port $PORT  $(date '+%Y-%m-%d %H:%M:%S')  from-uboot $FROMUBOOT"
	step() { echo "--- $1  $(date '+%H:%M:%S')"; }
	stop() { echo "ROLLBACK STOPPED after $1  $(date '+%H:%M:%S')"; exit 1; }
	step "0. this PC: the pieces of 20261226aq into the TFTP root, the install scripts stamped, the files compared, the listener, the port"
	py -3.14 -I "$S/stamp-install-scripts.py" "$R\out\20261226aq" 20261226aq || stop "step 0 (stamping the pieces of 20261226aq)"
	cmp -s "$U/tftp-root/slot-body.bin" "$IMG/slot-body.bin" || stop "step 0 (the TFTP root's slot-body.bin is not 20261226aq's)"
	cmp -s "$U/tftp-root/version-header-block.bin" "$IMG/version-header-block.bin" || stop "step 0 (the TFTP root's version-header-block.bin is not 20261226aq's)"
	/usr/bin/grep -a -q -F "sha256 $(sha256sum "$IMG/slot-body.bin" | cut -c1-64)" "$U/scripts/30-write-slotb-body.txt" || stop "step 0 (script 30 does not name 20261226aq's slot-body.bin)"
	/usr/bin/grep -a -q -F "sha256 $(sha256sum "$IMG/version-header-block.bin" | cut -c1-64)" "$U/scripts/32-write-header.txt" || stop "step 0 (script 32 does not name 20261226aq's version-header-block.bin)"
	listener=$(powershell -NoProfile -Command "if (Get-NetUDPEndpoint -LocalPort 69 -ErrorAction SilentlyContinue | Where-Object LocalAddress -eq '192.168.5.2') {'listener'} else {'none'}" | tr -d '\r')
	[ "$listener" = listener ] || stop "step 0 (no TFTP listener on 192.168.5.2:69)"
	ports=$(powershell -NoProfile -Command '[System.IO.Ports.SerialPort]::GetPortNames()' | tr -d '\r' | tr '\n' ' ')
	case " $ports " in *" $PORT "*) echo "   the port $PORT is there";; *) stop "step 0 (the port $PORT is not there)";; esac
	# (2026-12-26, review 45's suggestion 4) the window catcher of the chain's pause holds the serial port: it guards the
	# trial image against a restart into the vendor firmware while the version header is blank. Read its last lines first,
	# then stop it by hand - reboot-enter needs the port.
	st=$(bash "$S/catch-window-20261226.sh" status 2>&1 | head -n 1)
	case "$st" in "the window catcher runs"*) stop "step 0 (the window catcher runs and holds the serial port. It guards the trial image while its version header is blank: read its last lines (bash $S/catch-window-20261226.sh status), then bash $S/catch-window-20261226.sh --stop, then this script again)" ;; esac
	echo "   step 0 passed"
	if [ "$FROMUBOOT" = 1 ]; then
		step "1. left out (--from-uboot): U-Boot is at its prompt already (e2628uart.py enter after the power cycle)"
		echo "ROLLBACK START  $T  port $PORT  form: the first flash's (the vendor firmware ran with a blank version header: the kept layer is gone)"
		step "2. part A in the form of a first flash: 20261226aq into slot B, the data partition erased and proven blank"
		bash "$S/flash-part-a-20261223.sh" "$PORT" > "$O/rollback-$T-2-part-a.txt" 2>&1
		rc=$?
		echo "rc=$rc"
		/usr/bin/grep -a -E 'PASS|FAIL|STOPPED|DONE|step ' "$O/rollback-$T-2-part-a.txt" | tail -n 8
		[ $rc = 0 ] || stop "step 2"
		step "3. part B in the form of a first flash: the trial start, the version header, the reset, the checks"
		bash "$S/flash-part-b-20261223.sh" "$PORT" --image "$IMG" > "$O/rollback-$T-3-part-b.txt" 2>&1
		rc=$?
		echo "rc=$rc"
		/usr/bin/grep -a -E 'PASS|FAIL|STOPPED|DONE|step |web UI|SSH:|RESULT|all checks' "$O/rollback-$T-3-part-b.txt" | tail -n 18
		[ $rc = 0 ] || stop "step 3"
		echo "ROLLBACK DONE  $(date '+%H:%M:%S') - 20261226aq runs with DEFAULT settings (new SSH host keys, no Wi-Fi names)"
		echo "   step 4 is left out. Now, one after the other:"
		echo "      bash $S/hostkeys-to-known-hosts-20261226.sh --write       the new public host keys into known_hosts (the console, read-only, and ssh-keyscan - both must agree) - nothing over SSH works before this"
		echo "      bash $S/ssh-e2628-20261224.sh uptime                        must answer although NO public key was pasted: a fresh install lets root in while its password is empty (dropbear accepts the 'none' request for root; the ssh client sends it first)"
		echo "                                                                      (if it does not answer: in a browser on this PC open http://192.168.5.1, log in as root with NO password, System -> Administration -> SSH-Keys, paste the PC's public key - pubkey-to-clipboard-20261226.sh puts it on the clipboard - Add key, Save & Apply; then it answers)"
		echo "      bash $S/restore-overlay-20261226.sh                 dry run: is the copy on this PC whole, does the board take the stream"
		echo "      bash $S/restore-overlay-20261226.sh --yes          the kept layer back from the copy (it restarts the board)"
		echo "      bash $S/hostkeys-to-known-hosts-20261226.sh --write       AGAIN: the copy holds the ORIGINAL host keys, so after that restart the board shows them (review 38)"
		echo "      py -3.14 -I $S/patch-scripts-for-next-20261223.py 20261226as 20261226aq   the console scripts back to aq's stamping (step 4 is left out here, so they are still stamped for as)"
		echo "      then: bash $S/trial-check-20261226.sh --kernel 6.18.68 --wifi --name restored   (aq's kernel; after restore the Wi-Fi driver loads at boot again)"
	else
		step "1. out of the trial image, into U-Boot"
		"$U/.venv/Scripts/python.exe" -I e2628uart.py reboot-enter --port "$PORT" --allow-boot > "$O/rollback-$T-1-reboot-enter.txt" 2>&1
		rc=$?
		echo "rc=$rc"
		[ "$rc" = 0 ] || /usr/bin/grep -a -q "U-Boot's prompt answered the empty line" "$O/rollback-$T-1-reboot-enter.txt" \
			|| stop "step 1 (the router is not at U-Boot's prompt)"
		[ "$rc" = 0 ] || echo "   the router was at U-Boot's prompt already (the window catcher caught a restart; reboot-enter sent nothing)"
		echo "ROLLBACK START  $T  port $PORT  installed-header $(basename "$HDR")"
		step "2. part A: 20261226aq into slot B, the writable layer kept"
		bash "$S/flash-part-a-20261223.sh" "$PORT" --installed-header "$HDR" --keep-overlay > "$O/rollback-$T-2-part-a.txt" 2>&1
		rc=$?
		echo "rc=$rc"
		/usr/bin/grep -a -E 'PASS|FAIL|STOPPED|DONE|step ' "$O/rollback-$T-2-part-a.txt" | tail -n 8
		[ $rc = 0 ] || stop "step 2"
		step "3. part B: the trial start, the version header, the reset, the checks"
		bash "$S/flash-part-b-20261223.sh" "$PORT" --image "$IMG" --keep "$R/out/serial-20261221/rehearsal-step3-152415-20261226aq.txt" > "$O/rollback-$T-3-part-b.txt" 2>&1
		rc=$?
		echo "rc=$rc"
		/usr/bin/grep -a -E 'PASS|FAIL|STOPPED|DONE|step |web UI|SSH:|RESULT|all checks' "$O/rollback-$T-3-part-b.txt" | tail -n 18
		[ $rc = 0 ] || stop "step 3"
		step "4. the console scripts stamped for 20261226aq again, the Wi-Fi driver's load by the console, the checks with it"
		# (2026-12-26 15:39) the an form restored dhcp.odhcpd here, which ao's first boot had moved. as's first boot changes
		# nothing that aq needs undone. The console scripts were stamped for as by the chain: wifi-load compares the loaded
		# modules with the stamped image's list and stops on a mismatch, so they are stamped for aq first.
		py -3.14 -I "$S/patch-scripts-for-next-20261223.py" 20261226as 20261226aq > "$O/rollback-$T-4-stamp.txt" 2>&1
		rc=$?
		echo "   stamping rc $rc: $(tail -n 1 "$O/rollback-$T-4-stamp.txt" | cut -c1-160)"
		[ $rc = 0 ] || echo "   LOOK: the console scripts are not stamped for 20261226aq - wifi-load stops on a module it does not expect (stamp by hand before it)"
		bash "$S/wifi-load-20261223.sh" "$PORT" > "$O/rollback-$T-4-wifi-load.txt" 2>&1
		rc=$?
		/usr/bin/grep -a -E '^STOPPED|^WIFI LOADED|^LOADED, NO RADIO|^STATE=' "$O/rollback-$T-4-wifi-load.txt" | tail -n 6 | cut -c1-200
		[ $rc = 0 ] || stop "step 4 (the Wi-Fi driver's load ended with rc $rc - 20261226aq runs; see $O/rollback-$T-4-wifi-load.txt)"
		bash "$S/trial-check-20261226.sh" --wifi --no-wan --name rollback > "$O/rollback-$T-4-trial-check.txt" 2>&1
		rc=$?
		tail -n 3 "$O/rollback-$T-4-trial-check.txt" | cut -c1-200
		[ $rc = 0 ] || stop "step 4 (20261226aq runs again with its Wi-Fi driver loaded; trial-check rc $rc - see $O/rollback-$T-4-trial-check.txt; with the WAN cable plugged in its two WAN lines are expected to fail. Then by hand: bash $S/iwlwav-boot-toggle-20261225.sh 1 --yes and a reboot check)"
		echo "ROLLBACK DONE  $(date '+%H:%M:%S') - 20261226aq runs again, the kept layer was never exposed to the vendor firmware's slot sync"
		echo "   now, by hand: bash $S/set-version-20261226.sh snapshot-20261226aq --yes   the readable version string again (its kept-layer copies were taken away before the chain for as); then bash $S/iwlwav-boot-toggle-20261225.sh 1 --yes and a reboot check"
	fi
} > "$L" 2>&1
exit $?
