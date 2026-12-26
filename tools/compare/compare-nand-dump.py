"""Compare pages read with U-Boot's 'nand dump <offset>' (the console record of 05-slot-a-pages.txt)
with a whole-chip image. Prints the page offset, how many bytes were read, the first differing byte
and MATCH / MISMATCH per page, nothing else.

Usage: compare-nand-dump.py <console record> <image file> [base offset of the file on the chip] [--only 0x<page offset>]
The image file is the whole chip (base 0), or one region of it with the offset it belongs to - the
version header block or slot-body.bin, for example, with base 0x3a20000 or 0x2500000.
With --only just the page at that offset is compared; pages of the record that lie elsewhere are not
judged (2026-12-23, for a record that holds the dumps of two different regions).
A page's data part ends at the line "OOB:"; the data lines carry a tab and 16 bytes in two groups."""
import re
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
base = int(sys.argv[3], 0) if len(sys.argv) > 3 and not sys.argv[3].startswith("--") else 0
only = None
if len(sys.argv) > 4 and sys.argv[4] == "--only":
    only = int(sys.argv[5], 0)
elif len(sys.argv) > 4 or (len(sys.argv) > 3 and sys.argv[3].startswith("--")):
    sys.exit(__doc__)
text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
chip = Path(sys.argv[2]).read_bytes()
STAMP = re.compile(r"^\[ *\d+\.\d+\] ?(.*)$")


def hex_bytes(part):
    """The bytes of one data line after its tab, or None when the text is not a row of hex bytes."""
    toks = part.split()
    if not toks or not all(len(t) == 2 and all(c in "0123456789abcdef" for c in t) for t in toks):
        return None
    return bytes(int(t, 16) for t in toks)


pages, cur = [], None
for raw in text.splitlines():
    m = STAMP.match(raw)
    body = m.group(1) if m else raw
    line = body.strip()
    if line.startswith(">>> sent: nand dump "):
        cur = [int(line.split("nand dump ")[1], 16), b""]
        pages.append(cur)
        continue
    if line == "OOB:":
        cur = None
        continue
    if cur is None or "\t" not in body:
        continue
    got = hex_bytes(body.split("\t", 1)[1])
    if got is not None:
        cur[1] += got

if only is not None:
    pages = [p for p in pages if p[0] == only]
    if not pages:
        print("no 'nand dump 0x%x' in the record" % only)
        sys.exit(1)

ok = bool(pages)
for off, got in pages:
    if off < base:
        print("page 0x%08x: lies before the file's place on the chip (base 0x%x) - MISMATCH" % (off, base))
        ok = False
        continue
    want = chip[off - base:off - base + len(got)]
    diff = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), None)
    same = len(got) == 2048 and len(want) == len(got) and diff is None
    ok = ok and same
    print("page 0x%08x: %d bytes read from the record, image has %d there: %s%s" % (
        off, len(got), len(want), "MATCH" if same else "MISMATCH",
        "" if diff is None else " (first difference at byte %d: record %02x, image %02x)" % (
            diff, got[diff], want[diff])))
    ff = sum(1 for b in got if b == 0xff)
    print("    first 16 bytes %s, all 0xff: %d of %d" % (got[:16].hex(" ", 1) if got else "-", ff, len(got)))
print("RESULT:", "ALL MATCH" if ok and pages else "NOT ALL MATCH" if pages else "no nand dump found in the record")
sys.exit(0 if ok else 1)
