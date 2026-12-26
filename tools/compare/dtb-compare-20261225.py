#!/usr/bin/env python3
"""(2026-12-25 00:53) Read-only: the kernel files of two images compared in three parts - the 96 bytes of slot
marker and uImage header, the zImage behind them, and the appended device tree (the audit's rule for finding
it: the last occurrence of the FDT magic, whose size reaches the end of the file) - and the two device trees
as text (dtc) against each other, so that a difference is named and not only counted.
usage (WSL): python3 _dtb-compare-20261225.py <tag a> <tag b> <record file>"""
import difflib
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

C = Path(os.environ["E2628_WORK_WSL"]) / "out"


def digest(data):
	return hashlib.sha256(data).hexdigest()


def parts(tag):
	image = (C / tag / ("e2628-system-%s.uImage" % tag)).read_bytes()
	at = image.rfind(b"\xd0\x0d\xfe\xed")
	assert at >= 0, "no device tree magic in the kernel file of %s" % tag
	total = struct.unpack(">I", image[at + 4:at + 8])[0]
	assert at + total == len(image), "the appended device tree of %s does not reach the end of the file" % tag
	name = image[32 + 32:32 + 64].rstrip(b"\0").decode("ascii", "replace")
	return image[:96], image[96:at], image[at:], name


def as_text(dtb, folder, tag):
	f = Path(folder) / ("%s.dtb" % tag)
	f.write_bytes(dtb)
	r = subprocess.run(["dtc", "-q", "-I", "dtb", "-O", "dts", str(f)], capture_output=True, text=True)
	assert r.returncode == 0, "dtc on %s: %s" % (tag, r.stderr[:200])
	return r.stdout


def main():
	if len(sys.argv) != 4:
		sys.exit(__doc__)
	ta, tb, record = sys.argv[1:4]
	lines = []
	say = lines.append
	ha, za, da, na = parts(ta)
	hb, zb, db, nb = parts(tb)
	say("the kernel files of images %s and %s (each: 32 bytes slot marker, 64 bytes uImage header, the zImage, the appended device tree)" % (ta, tb))
	say("  sizes: %d and %d bytes" % (len(ha) + len(za) + len(da), len(hb) + len(zb) + len(db)))
	say("1. marker and header (%d bytes each): %s" % (len(ha), "identical" if ha == hb else "different (the slot marker names the image)"))
	say("   image names in the header: %r and %r" % (na, nb))
	say("2. the zImage (%d and %d bytes): %s" % (len(za), len(zb), "IDENTICAL - the kernel code is the same" if za == zb else "DIFFERENT"))
	say("   sha256 %s" % digest(za))
	say("   sha256 %s" % digest(zb))
	say("3. the appended device tree (%d and %d bytes): %s" % (len(da), len(db), "identical" if da == db else "different"))
	say("   sha256 %s" % digest(da))
	say("   sha256 %s" % digest(db))
	with tempfile.TemporaryDirectory() as folder:
		txa, txb = as_text(da, folder, ta), as_text(db, folder, tb)
	la, lb = txa.splitlines(), txb.splitlines()
	say("   as text: %d and %d lines; partitions with 'read-only;' in %s: %d, in %s: %d" % (
		len(la), len(lb), ta, txa.count("read-only;"), tb, txb.count("read-only;")))
	diff = [l for l in difflib.unified_diff(la, lb, ta, tb, lineterm="", n=2)]
	say("4. the device trees as text, differences only (%d lines of diff):" % len(diff))
	lines.extend("   " + l if l else l for l in diff)
	Path(record).write_text("\n".join(lines) + "\n", encoding="utf-8")
	print("\n".join(lines[:14]))
	print("... the whole record: %s (%d lines)" % (record, len(lines)))
	return 0 if za == zb else 1


if __name__ == "__main__":
	sys.exit(main())
