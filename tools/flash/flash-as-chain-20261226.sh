#!/usr/bin/env bash
# (2026-12-26 15:39) THE FORM FOR IMAGE 20261226as (20261226aq plus the wireless update -
# hostapd, wifi-scripts and mac80211 of upstream's head): made by text substitution from flash-aq-chain-20261226.sh -
# only the tag of the image written, that of the installed image (20261226aq), the keep record's name, the names of
# the companion scripts, the first header sentences and this note differ (the diff: out\compare-aq-as\chain-forms.diff).
# One flash for this image and for the wireless update: the trial start of this chain runs WITHOUT the Wi-Fi
# driver (iwlwav.boot.enabled is set to 0 before the chain), so the checks in the pause judge what is aq's plus the
# changes of this image that are not wireless; the wireless part is judged after CHAIN DONE (wifi-load, trial-check --wifi) -
# a failure there costs the rollback to aq (flash-aq-rollback-20261226.sh), nothing else.
# (2026-12-25 23:58) the form for 20261225an (installed) and 20261225ap of flash-ao-chain-20261225.sh, made by text
# substitution: the image written is 20261226aq - 20261225ap plus firewall4, ubox, nftables, ppp and iw; 20261225ap is
# 20261225ao plus upstream's fix (5bd4fc4c) of netifd's ucode helper,
# the reason ao's trial boot failed at 22:32 (netifd spinning, no LAN) and was rolled back; the installed image and
# the earlier script-21 log (15:32) are as before. Nothing else differs: preflight-as-20261226.sh in step 0.
# (2026-12-25 00:20) The whole flash of image 20261226as as ONE background command, because this PC's own
# internet runs through the router that is being flashed: from the moment the router leaves its running
# system until it runs the new image nobody can reach me. Each step is stopped at when the one before it
# failed; logs and state files stay in out\serial-20261221.
#   0. (review 33) this PC, before the router is touched: the collected folder against its SHA256SUMS, and
#      the TFTP root's slot-body.bin and version-header-block.bin byte for byte against the folder (Part A
#      checks only the install scripts' own numbers; Part B compares with --image after the slot is written);
#   1. the serial console of the running image: a sync line and the uptime (read-only script 2e) - this
#      leaves a shell on the console for step 2;
#   2. reboot-enter: 'reboot' in the running image and the key presses into U-Boot's 3 s window;
#   3. Part A (flash-part-a-20261223.sh): this PC's checks, the read-only triage, the version header
#      erased, slot B written and read back; the writable layer is kept;
#   4. Part B (flash-part-b-20261223.sh) UP TO THE PAUSE: the read-only check, the trial start with script 21,
#      the checks from this PC and the analysis - then this chain ends with CHAIN PAUSED AFTER THE TRIAL START.
# (2026-12-26, review 36's suggestion 3; changed after review 37) The version header is NOT written by this
# chain. In the pause the image runs on trial with a blank version header. WHILE IT IS BLANK NO RESTART MAY LAND IN
# THE VENDOR FIRMWARE of slot A: about 30 s after its start it copies its own slot over the other one,
# 0x2500000 to 0x4300000, and that range holds rootfs_data (mtd9) - the kept layer, the household's settings
# (the copies of it on this PC are the way back). So in the pause nothing risky is done: by hand only
# trial-check-20261226.sh --no-wan (read-only, over SSH: netifd idle, LAN up, DNS, the firewall's rules against
# the image before's, the daemons, no ucode error, no kernel warning) and trial-ruleset-compare; the
# Wi-Fi driver is NOT loaded here (an oops would restart the board) but after the version header is written.
# The WAN cable is unplugged for the trial (the user): without the firewall's rules the LAN side would be
# exposed while the WAN is on the ONT's network. Then flash-as-chain-part2-20261226.sh: the preflight, the
# gate on that trial check, the version header written from the running image (write-header-20261226.sh - no
# restart while the header is blank), then Part B --from-stage 3 (U-Boot writes the same block again, reads it
# back, and the reset proves slot B is selected).
# The way back as long as the header is blank: flash-aq-rollback-20261226.sh (the form of flash-an-rollback-20261225.sh, which worked on 2026-12-25 22:41;
# this form has not run yet).
# Before it: the firewall rule e2628-tftp-temp and the TFTP server on 192.168.5.2 must be running, and
# this PC's wired adapter must carry 192.168.5.2 as a FIXED address (New-NetIPAddress, ActiveStore is
# enough) - a lease is not enough: step 2 flaps the Ethernet link, Windows renews DHCP at once and,
# with no server while the router is in U-Boot, drops the leased address; the TFTP server bound to it
# dies (WinError 10049) and the chain stops in the middle of the slot-body transfer (that is how the
# first run of this chain stopped; the static address was under the user's 方案 A). The fixed address
# goes again once the router's DHCP hands 192.168.5.2 out (reserved for this adapter).
# usage (Git Bash, in the background): bash flash-as-chain-20261226.sh        (PORT=COMx to override)
set -u
U=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
R=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}
O=$U/../out/serial-20261221
T=$(date +%H%M%S)
L=$O/chain-$T.log
PORT=${PORT:?the serial port of the USB-TTL adapter (its COMn name on Windows, /dev/ttyUSB0 elsewhere)}
cd "$U" || exit 2
{
	echo "chain $T  port $PORT  $(date '+%Y-%m-%d %H:%M:%S')"
	step() { echo "--- $1  $(date '+%H:%M:%S')"; }
	stop() { echo "CHAIN STOPPED after $1  $(date '+%H:%M:%S')"; exit 1; }
	step "0. this PC, before the router is touched: the checksum list, the TFTP root against the image folder, the port, the rule, the listener, the fixed address"
	bash "$S/preflight-as-20261226.sh" || stop "step 0 (the checks on this PC - its FAIL line(s) above say which)"
	step "1. the console of the running image (read-only)"
	"$U/.venv/Scripts/python.exe" -I e2628uart.py linux-run --port "$PORT" --script scripts/2e-console-alive.txt --timeout 60 > "$O/chain-$T-1-alive.txt" 2>&1
	rc=$?
	echo "rc=$rc"
	[ $rc = 0 ] || stop "step 1"
	step "2. restart into U-Boot"
	"$U/.venv/Scripts/python.exe" -I e2628uart.py reboot-enter --port "$PORT" --allow-boot > "$O/chain-$T-2-reboot-enter.txt" 2>&1
	rc=$?
	echo "rc=$rc"
	[ $rc = 0 ] || stop "step 2 (the router is not at U-Boot's prompt)"
	step "3. part A"
	bash "$S/flash-part-a-20261223.sh" "$PORT" --installed-header "$R/out/20261226aq/version-header-block.bin" --keep-overlay > "$O/chain-$T-3-part-a.txt" 2>&1
	rc=$?
	echo "rc=$rc"
	grep -a -E 'PASS|STOPPED|DONE|step ' "$O/chain-$T-3-part-a.txt" | tail -n 8
	[ $rc = 0 ] || stop "step 3"
	step "4. part B up to the pause: the trial start with the in-image checks, the checks from this PC and the analysis (about 3 minutes)"
	bash "$S/flash-part-b-20261223.sh" "$PORT" --image "$R/out/20261226as" --keep "$R/out/serial-20261221/rehearsal-step3-152415-20261226aq.txt" --stop-after-trial > "$O/chain-$T-4-part-b.txt" 2>&1
	rc=$?
	echo "rc=$rc"
	grep -a -E 'PASS|STOPPED|DONE|TRIAL PASSED|step |web UI|SSH:|RESULT|netifd|fw4.state|ucode error' "$O/chain-$T-4-part-b.txt" | tail -n 26
	[ $rc = 0 ] || stop "step 4"
	echo "CHAIN PAUSED AFTER THE TRIAL START  $(date '+%H:%M:%S') - 20261226as runs on trial; its version header is still blank: no power cut, no restart into the vendor firmware (its slot sync would overwrite the kept layer)"
	# (2026-12-26 03:56, review 38) the window catcher takes the serial port at once: should the board restart in
	# the pause (a panic of the trial image, a blink of the power), it catches U-Boot's 3 s window and the board
	# stops at U-Boot's prompt instead of starting the vendor firmware. The second half stops it before Part B.
	bash "$S/catch-window-20261226.sh" start | cut -c1-200
	echo "   now, by hand (Git Bash):"
	echo "      bash $S/trial-check-20261226.sh --no-wan --name trial   read-only, over SSH: does the image work (the record ends with RESULT; the WAN cable is unplugged)"
	echo "      bash $S/trial-ruleset-compare-20261226.sh <the baseline ruleset record> <the trial's>   the firewall's rules against the image before's (the second half compares again and stops on a difference)"
	echo "      bash $S/flash-as-chain-part2-20261226.sh                in the background: the gates, the version header from the running image, back into U-Boot, U-Boot writes the header again, the final checks"
	echo "      bash $S/catch-window-20261226.sh status                 is the window catcher still waiting, or did it catch a restart (then the board is at U-Boot's prompt: Part B --from-stage 2 --at-uboot)"
	echo "   NOT here: the Wi-Fi driver's load (an oops would restart the board into the vendor firmware) - it comes after CHAIN DONE"
	echo "   the way back while the trial image runs: bash $S/catch-window-20261226.sh --stop, then bash $S/flash-aq-rollback-20261226.sh (once the version header is written: --installed-header <as's version-header-block.bin>); if the board restarted into the vendor firmware: 'e2628uart.py enter --port <port> --wait 240' on this PC, the router OFF and ON, then bash $S/flash-aq-rollback-20261226.sh --from-uboot (the first flash's form), then hostkeys-to-known-hosts-20261226.sh --write, restore-overlay-20261226.sh, and hostkeys-to-known-hosts-20261226.sh --write again"
} > "$L" 2>&1
exit $?
