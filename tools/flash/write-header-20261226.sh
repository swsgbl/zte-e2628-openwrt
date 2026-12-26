#!/usr/bin/env bash
# (2026-12-26 03:10) The version header of image 20261225ap written FROM THE RUNNING IMAGE, in the pause after the
# trial start (the image runs on trial; its version header is blank; the WAN cable is unplugged).
# Why: U-Boot's way to the header is a restart of the board first (reboot-enter), and with a blank header a restart
# that misses U-Boot's 3 s window starts the vendor firmware - which copies its own slot over slot B and over the
# data partition about 30 s later (the kept layer: all the household's settings). Writing the header from the running
# image takes the restart out of the time in which the header is blank. The vendor firmware does the same thing
# itself (its slot sync runs in Linux and writes the other slot's header), and afterwards
# flash-part-b-20261223.sh --from-stage 3 has U-Boot read, erase, write and read back the same block and prove by
# the reset that slot B is selected: from then on nothing depends on what Linux wrote.
#   0. this PC: the image's version-header-block.bin is the one in the TFTP root and the one script 32 names (size
#      and sha256 of its 'File served' line) - what is written here is what U-Boot would write;
#   1. the file to the board's /tmp (RAM): ssh 'cat > /tmp/e2628-header.bin' < the file;
#   2. board-write-header-20261226.sh with sh -s: without --yes the checks only (the partition found by name and
#      size, writable, BLANK - or already the image's; the file whole); with --yes the write and the read-back of
#      the whole partition. If the write leaves neither the file nor a blank block, the board script erases the
#      block once more and reads it again: blank again - the step can simply be run again; not blank - the last
#      lines say what to do and what not (2026-12-26 04:41, review 38's half-written block).
# The record goes to out\serial-20261221\header-write-<time>.txt (results and counts only).
# The image is NOT installed by this alone: 'RESULT: HEADER WRITTEN' is followed by flash-part-b-20261223.sh
# --from-stage 3; only its PART B DONE means installed.
# usage (Git Bash): bash write-header-20261226.sh [--yes]        (IMAGE=<collected out dir> to override)
set -u
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
R=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}
U=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart
O=$U/../out/serial-20261221
IMG=${IMAGE:-$R/out/20261225ap}
YES=0
case "${1:-}" in "") YES=0 ;; --yes) YES=1 ;; *) echo "usage: $0 [--yes]" >&2; exit 2 ;; esac
[ $# -le 1 ] || { echo "usage: $0 [--yes]" >&2; exit 2; }
f="$IMG/version-header-block.bin"
[ -s "$f" ] || { echo "RESULT: no version-header-block.bin under $IMG"; exit 2; }
want=$(sha256sum "$f" | cut -c1-64)
# what script 32 would serve and write
cmp -s "$f" "$U/tftp-root/version-header-block.bin" || { echo "RESULT: the TFTP root's version-header-block.bin is not $IMG's - stamp it first (stamp-install-scripts.py)"; exit 1; }
/usr/bin/grep -a -q -F "sha256 $want" "$U/scripts/32-write-header.txt" || { echo "RESULT: script 32 does not name this version-header-block.bin's sha256 - stamp it first (stamp-install-scripts.py)"; exit 1; }
T=$(date +%Y%m%d-%H%M%S)
rec=$O/header-write-$T.txt
{
	echo "the version header from the running image  $T  $(date '+%Y-%m-%d %H:%M:%S')  yes $YES  image $(basename "$IMG")"
	echo "0. the file: $(stat -c %s "$f") bytes, sha256 ${want:0:16}... - the TFTP root's and script 32's"
	echo "1. the file to the board's /tmp"
	bash "$S/ssh-e2628-20261224.sh" "cat > /tmp/e2628-header.bin" < "$f"
	echo "   rc $?"
	what="the checks only (dry run)"
	[ "$YES" = 1 ] && what="the checks, the write, the read-back"
	echo "2. the board: $what"
	{ printf 'HDRFILE=/tmp/e2628-header.bin\nWANT=%s\nYES=%s\n' "$want" "$YES"; tr -d '\r' < "$S/board-write-header-20261226.sh"; } | bash "$S/ssh-e2628-20261224.sh" sh -s
	echo "rc=$?"
} > "$rec" 2>&1
rc=$(sed -n 's/^rc=//p' "$rec" | tail -n 1)
cat "$rec"
if /usr/bin/grep -a -q '^RESULT: DRY RUN PASSED' "$rec" && [ "$YES" = 0 ] && [ "$rc" = 0 ]; then
	echo "RESULT: dry run passed - with --yes the version header is written from the running image"
	exit 0
fi
if /usr/bin/grep -a -q -E '^RESULT: HEADER (WRITTEN|ALREADY THERE)' "$rec" && [ "$rc" = 0 ]; then
	echo "RESULT: the version header is in its partition and reads back as the image's$(/usr/bin/grep -a -q '^RESULT: HEADER ALREADY THERE' "$rec" && echo ' (it was there already - nothing was written this time)') - now: bash $S/catch-window-20261226.sh --stop (the serial port has to be free), then bash $S/flash-part-b-20261223.sh <port> --image $IMG --keep <rehearsal-step3-152415-20261226aq.txt, the script-21 record of the image that was installed before> --from-stage 3"
	exit 0
fi
echo "RESULT: NOT done - the lines above say why (record $rec)"
exit 1
