#!/usr/bin/env bash
# (2026-12-26 15:39) THE FORM FOR IMAGE 20261226as (20261226aq plus the wireless update -
# hostapd, wifi-scripts and mac80211 of upstream's head): made by text substitution from preflight-aq-20261226.sh -
# only the tag of the image written, that of the installed image (20261226aq), the keep record's name, the names of
# the companion scripts, the first header sentences and this note differ (the diff: out\compare-aq-as\chain-forms.diff).
# (2026-12-25 23:58) the form for image 20261226aq of preflight-ap-20261225.sh, made by text substitution: the tag of the
# image written and the usage line. The installed image is 20261225an, as before.
# (2026-12-25 21:00) Review 34, suggestion 3: every check the flash makes on THIS PC, run BEFORE the router is
# touched. In the chain, Part A's step 1 and Part B's step 0 do these only after the router has left its running
# system - a failure then leaves the household without its network. The same conditions as there (the serial port,
# the firewall rule, the TFTP listener, the two files of the TFTP root against the lines of scripts 30 and 32 and
# against --image), plus what the chain names (--installed-header, --keep) and its own step 0 (SHA256SUMS), and the
# FIXED address the TFTP server binds to. With --need-fallback: a default route of this PC that does not go through
# the router being flashed has to exist, and a request to the model provider's host has to go out through it.
# Prints PASS/FAIL lines and sends nothing to the router. rc 0 only when every check passes.
# usage (Git Bash): bash preflight-as-20261226.sh [--need-fallback]        (PORT=COMx to override)
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
U=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart
R=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}
O="$U/../out/serial-20261221"
PORT=${PORT:?the serial port of the USB-TTL adapter (its COMn name on Windows, /dev/ttyUSB0 elsewhere)}
TAG=20261226as; PREV=20261226aq
IMAGE="$R/out/$TAG"; HDR="$R/out/$PREV/version-header-block.bin"; KEEP="$R/out/serial-20261221/rehearsal-step3-152415-20261226aq.txt"
NEEDFB=0; [ "${1:-}" = "--need-fallback" ] && NEEDFB=1
ps() { powershell -NoProfile -Command "$1" 2>/dev/null | tr -d '\r'; }
pass=0; fail=0
ok() { if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "PASS $1"; else fail=$((fail + 1)); echo "FAIL $1 (got '$3', want '$2')"; fi; }
echo "preflight for image $TAG (installed: $PREV), port $PORT  $(date '+%Y-%m-%d %H:%M:%S')"
ports=$(ps '[System.IO.Ports.SerialPort]::GetPortNames()' | tr '\n' ' ')
case " $ports " in *" $PORT "*) ok "the serial port $PORT is there" 1 1 ;; *) ok "the serial port $PORT is there (found: ${ports:-none})" 1 0 ;; esac
ok "the firewall rule e2628-tftp-temp" rule "$(ps "if (Get-NetFirewallRule -DisplayName 'e2628-tftp-temp' -ErrorAction SilentlyContinue) {'rule'} else {'none'}")"
ok "the FIXED address 192.168.5.2 on an adapter (one entry with PrefixOrigin Manual)" 1 "$(ps "(Get-NetIPAddress -IPAddress 192.168.5.2 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual' | Measure-Object).Count")"	# (22:30: the expected value was the word 'manual' - a slip of the pen; the count is 1)
ok "the adapter that has it (its alias is printed by the next line only when exactly one)" 1 "$(ps "(Get-NetIPAddress -IPAddress 192.168.5.2 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual' | Select-Object -ExpandProperty InterfaceAlias -Unique | Measure-Object).Count")"
echo "     on: $(ps "Get-NetIPAddress -IPAddress 192.168.5.2 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual' | Select-Object -ExpandProperty InterfaceAlias -Unique" | tr '\n' ' ')"
ok "a TFTP listener on UDP 69 at 192.168.5.2" listener "$(ps "if (Get-NetUDPEndpoint -LocalPort 69 -ErrorAction SilentlyContinue | Where-Object LocalAddress -eq '192.168.5.2') {'listener'} else {'none'}")"
for pair in "slot-body.bin 30-write-slotb-body.txt" "version-header-block.bin 32-write-header.txt"; do
	set -- $pair
	f="$U/tftp-root/$1"
	want=$(grep -a -E "^# File served: $1, [0-9]+ bytes \(0x[0-9a-f]+\), sha256 [0-9a-f]{64}\$" "$U/scripts/$2" | head -n 1)
	[ -n "$want" ] || { ok "scripts/$2 states the size and sha256 of $1" 1 0; continue; }
	wsize=$(echo "$want" | sed -E 's/^# File served: [^,]+, ([0-9]+) bytes.*/\1/'); wsha=$(echo "$want" | sed -E 's/.*sha256 ([0-9a-f]{64})$/\1/')
	[ -s "$f" ] || { ok "$1 is in the TFTP root" 1 0; continue; }
	ok "$1 has the size and sha256 scripts/$2 states" yes "$([ "$(stat -c %s "$f")" = "$wsize" ] && [ "$(sha256sum "$f" | cut -c1-64)" = "$wsha" ] && echo yes || echo NO)"
done
for f in kernel-area.bin rootfs-area.bin version-header-block.bin slot-body.bin split.txt SHA256SUMS; do [ -s "$IMAGE/$f" ] && r=yes || r=NO; ok "--image $TAG has $f" yes "$r"; done
ok "the collected folder matches its SHA256SUMS" 0 "$(cd "$IMAGE" && sha256sum -c SHA256SUMS --quiet >/dev/null 2>&1; echo $?)"
cmp -s "$U/tftp-root/slot-body.bin" "$IMAGE/slot-body.bin" && r=yes || r=NO; ok "the TFTP root's slot-body.bin is --image's" yes "$r"
cmp -s "$U/tftp-root/version-header-block.bin" "$IMAGE/version-header-block.bin" && r=yes || r=NO; ok "the TFTP root's version-header-block.bin is --image's" yes "$r"
[ -s "$HDR" ] && r=yes || r=NO; ok "--installed-header (the installed image's version header file) exists" yes "$r"
[ -s "$HDR" ] && { h=$(sha256sum "$HDR" | cut -c1-64); grep -q -F "$h" "$R/out/$PREV/split.txt" && r=yes || r=NO; } || r=NO; ok "--installed-header is the version header block of $PREV's split.txt" yes "$r"
[ -s "$KEEP" ] && r=yes || r=NO; ok "--keep (the newest script-21 log of $PREV) exists" yes "$r"
echo "== the default routes of this PC (alias, next hop, route metric + interface metric):"
ps "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, NextHop, RouteMetric, InterfaceMetric | Format-Table -HideTableHeaders | Out-String -Width 120" | grep -a -v '^\s*$' | sed 's/^/     /'
other=$(ps "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object NextHop -ne '192.168.5.1' | Select-Object -ExpandProperty InterfaceAlias -Unique" | tr -d '\r' | head -n 1)
if [ "$NEEDFB" = 1 ]; then
	ok "a default route that does not go through the router being flashed" yes "$([ -n "$other" ] && echo yes || echo NO)"
	if [ -n "$other" ]; then
		src=$(ps "(Get-NetIPAddress -InterfaceAlias '$other' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -ne 'WellKnown' | Select-Object -First 1).IPAddress" | tr -d '\r')
		code=$(curl --noproxy '*' -s -o /dev/null -m 12 -w '%{http_code}' --interface "$src" https://open.bigmodel.cn/ 2>/dev/null)
		ok "a request to the model provider's host goes out through '$other' (source $src; any HTTP answer counts)" yes "$([ -n "$code" ] && [ "$code" != 000 ] && echo yes || echo NO)"
		echo "     HTTP answer from https://open.bigmodel.cn/ through '$other': ${code:-none}"
	fi
fi
echo "RESULT: $((pass + fail)) checks, $fail failed"
[ $fail = 0 ]
