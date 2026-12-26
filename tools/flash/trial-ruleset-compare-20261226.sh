#!/usr/bin/env bash
# (2026-12-26 01:25) The firewall's ruleset of the image before against the one on trial (review 36, suggestion 3):
# both records come from board-trial-check-20261226.sh (WITH_RULESET=1) - masked on the router (every address is
# <ip4>, <ip6> or <MAC>) - so that what is compared holds no address. Here the counters are taken out too (a
# counter's packets and bytes differ from boot to boot). Prints the number of lines of each, the number of lines
# that differ, and up to 60 of those lines (cut to 200 characters). rc 0 when the two are the same after that.
# usage (Git Bash): bash trial-ruleset-compare-20261226.sh <baseline ruleset file> <trial ruleset file>
[ -s "$1" ] && [ -s "$2" ] || { echo "usage: $0 <baseline ruleset file> <trial ruleset file>" >&2; exit 2; }
W=/tmp/e2628-ruleset-compare; mkdir -p "$W"
norm() { sed -E 's/(counter|packets|bytes) [0-9]+/\1 N/g' "$1" | sed -E 's/[[:space:]]+$//' > "$W/$(basename "$1" .txt)"; }
norm "$1"; norm "$2"
a="$W/$(basename "$1" .txt)"; b="$W/$(basename "$2" .txt)"
echo "baseline: $(basename "$1"), $(wc -l < "$a") lines; trial: $(basename "$2"), $(wc -l < "$b") lines (counters taken out of both)"
n=$(/usr/bin/diff "$a" "$b" | /usr/bin/grep -a -c -E '^[<>]')
echo "lines that differ: $n"
[ "$n" = 0 ] || { /usr/bin/diff "$a" "$b" | /usr/bin/grep -a -E '^[<>]' | head -n 60 | cut -c1-200; }
echo "RESULT: $([ "$n" = 0 ] && echo the same ruleset || echo DIFFERENT)"
[ "$n" = 0 ]
