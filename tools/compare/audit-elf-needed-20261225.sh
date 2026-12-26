#!/bin/bash
# (2026-12-25 19:09) Read-only: every ELF file of a system image and the shared libraries it needs (inside WSL).
# Why: the security update of 2026-12-25 changed the dated names of libubox, libubus and libucode;
# a binary that was not relinked would look for a library the new image does not carry. For each tag given:
#   - the ELF files and their NEEDED names (readelf -d);
#   - the library names the image carries under lib and usr/lib (symlinks under their own name);
#   - NEEDED names that are not carried (must be none);
#   - library files whose name is one of the old dated names (must be none in the new image);
#   - the interpreter of every ELF and whether it exists;
#   - the checksum of libc.so (the musl fix must have reached it);
#   - the version magic of the kernel modules (.ko).
# The unpacked trees are removed at the end. Nothing is printed but counts, names and checksums.
# usage (WSL): bash audit-elf-needed-20261225.sh <tag> [<tag> ...]
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
C="${E2628_WORK_WSL:?set E2628_WORK_WSL to the working folder that holds out/, in WSL form (/mnt and the drive letter)}/out"
S="${E2628_SCRIPTS_WSL:?set E2628_SCRIPTS_WSL to the folder that holds the helper scripts, in WSL form (/mnt and the drive letter)}"
T=/tmp/e2628-elf-needed
# the dated sonames of the an image (the date follows '.so.'): the security update changes libubox's, libubus's and
# libucode's; libuci's and libuclient's stay - and so does libiwinfo's (20230701 is still its name in 20261225ao and
# 20261225ap, see out\compare-an-ap\audit-elf-needed-an-ap.txt). Until 2026-12-26 this list named libiwinfo.so.20230701
# as an old one, so that line was never empty for the new images although nothing was wrong (review 36, suggestion 7).
OLD='lib(ubox\.so\.20260721|blobmsg_json\.so\.20260721|json_script\.so\.20260721|ubus\.so\.20260925|ucode\.so\.20230711)'
mkdir -p "$T"
for tag in "$@"; do
	rm -rf "$T/$tag"
	X="$T/$tag/x"
	mkdir -p "$T/$tag"
	unsquashfs -q -no-progress -no-xattrs -d "$X" "$C/$tag/e2628-system-$tag.squashfs" > "$T/$tag.log" 2>&1
	urc=$?
	echo "== $tag: unpacked rc=$urc; regular files $(find "$X" -type f | wc -l); symlinks $(find "$X" -type l | wc -l); the unpack log ($(wc -l < "$T/$tag.log") lines):"
	cut -c1-160 "$T/$tag.log" | head -n 6 | sed 's|^|      |'
	( cd "$X" && find lib usr/lib -name '*.so*' -printf '%f\n' 2>/dev/null | sort -u ) > "$T/$tag.libs"
	: > "$T/$tag.needed"
	: > "$T/$tag.interp"
	n=0
	while IFS= read -r -d '' f; do
		[ "$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')" = "7f454c46" ] || continue
		n=$((n + 1))
		rel=${f#$X/}
		readelf -d "$f" 2>/dev/null | awk -v f="$rel" '/Shared library:/{gsub(/[\[\]]/, "", $NF); print f, $NF}' >> "$T/$tag.needed"
		readelf -l "$f" 2>/dev/null | awk -v f="$rel" '/Requesting program interpreter/{gsub(/[\[\]]/, "", $NF); print $NF}' | sort | uniq -c | awk -v f="$rel" '{print f, $2}' >> "$T/$tag.interp"
		interp=$(readelf -l "$f" 2>/dev/null | awk '/Requesting program interpreter/{gsub(/[\[\]]/, "", $NF); print $NF; exit}')
		if [ -n "$interp" ] && [ ! -e "$X$interp" ]; then
			echo "   INTERPRETER MISSING: $rel wants $interp"
		fi
	done < <(find "$X" -type f -print0)
	echo "   ELF files: $n; NEEDED entries: $(wc -l < "$T/$tag.needed"); distinct names: $(awk '{print $2}' "$T/$tag.needed" | sort -u | wc -l)"
	echo "   interpreters: $(awk '{print $2}' "$T/$tag.interp" | sort | uniq -c | awk '{print $2" ("$1")"}' | tr '\n' ' ')"
	awk '{print $2}' "$T/$tag.needed" | sort -u > "$T/$tag.names"
	echo "   library names carried under lib and usr/lib: $(wc -l < "$T/$tag.libs"); the NEEDED names ($(wc -l < "$T/$tag.names")): $(tr '\n' ' ' < "$T/$tag.names" | cut -c1-700)"
	echo "   NEEDED names not carried by the image (must be empty): [$(comm -23 "$T/$tag.names" "$T/$tag.libs" | tr '\n' ' ')]"
	echo "   library files with an old dated name (must be empty): [$(grep -E "^${OLD}" "$T/$tag.libs" | tr '\n' ' ')]"
	echo "   dated library names carried: $(grep -o -E '^lib(ubox|ubus|ucode|iwinfo|blobmsg_json|json_script|ustream-mbedtls|uci|uclient)\.so\.[0-9]+' "$T/$tag.libs" | sort -u | tr '\n' ' ')"
	echo "   libc.so: $(sha256sum "$X/lib/libc.so" | cut -c1-16) ($(stat -c %s "$X/lib/libc.so") bytes); ld-musl: $(ls "$X/lib/" | grep -E '^ld-musl' | tr '\n' ' ')"
	echo "   the binaries that need libubox / libubus / libucode / libiwinfo: $(awk '$2 ~ /^lib(ubox|ubus|ucode|iwinfo)/{print $1}' "$T/$tag.needed" | sort -u | wc -l)"
	echo "   .ko files: $(find "$X" -name '*.ko' | wc -l); vermagic values: $(find "$X" -name '*.ko' -print0 | xargs -0 -r strings 2>/dev/null | grep -E '^vermagic=' | sort | uniq -c | awk '{print $2" ("$1")"}' | tr '\n' ' ')"
	echo "   Wi-Fi modules: $(find "$X" -name 'iwlwav*.ko' -o -name 'mac80211*.ko' -o -name 'cfg80211*.ko' | sed "s|$X/||" | tr '\n' ' ')"
	rm -rf "$T/$tag"
done
echo "date now: $(date '+%H:%M:%S')"
