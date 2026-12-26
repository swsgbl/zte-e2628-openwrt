#!/usr/bin/env python3
"""The kernel binaries inside two E2628 system uImages, uncompressed and compared (2026-12-24).
Written for 20261224al -> 20261224am: the new uImage is 1,000 bytes smaller although the kernel gained two
lookup wrappers - this shows how long the two compressed streams and the two uncompressed binaries are, and
where the uncompressed binaries differ (runs of differing bytes, merged when closer than 64 bytes).
The zImage = decompressor + the xz stream of the raw kernel binary + the appended device tree.
Reads the files only. usage: uimage-kernels-20261224.py <uImage a> <uImage b> [runs to show]"""
import lzma
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
XZ = b"\xfd7zXZ\x00"
FDT = b"\xd0\x0d\xfe\xed"


def kernel(path):
    b = open(path, "rb").read()
    off = 32 if b[32:36] == b"\x27\x05\x19\x56" else 0          # the 32-byte slot marker of the collected file
    z = b[off + 64:]
    z = z[:z.rfind(FDT)]                                        # the device tree is appended last
    s = z.find(XZ)
    while s >= 0:                                               # the first magic may be a chance hit (20261224am: 24568 is, 24991 is the stream)
        d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        try:
            raw = d.decompress(z[s:])
        except lzma.LZMAError:
            raw = None
        if raw is not None and d.eof:
            return dict(z=len(z), stream=s, stream_len=len(z) - s - len(d.unused_data), tail=len(d.unused_data), raw=raw)
        s = z.find(XZ, s + 1)
    sys.exit("no complete xz stream in %s" % path)


a, c = kernel(sys.argv[1]), kernel(sys.argv[2])
show = int(sys.argv[3]) if len(sys.argv) > 3 else 12
for n, k in (("a", a), ("b", c)):
    print("%s: zImage %d bytes = %d before the xz stream + %d xz stream + %d after it; uncompressed kernel binary %d bytes" % (n, k["z"], k["stream"], k["stream_len"], k["tail"], len(k["raw"])))
ra, rb = a["raw"], c["raw"]
n = min(len(ra), len(rb))
diff = [i for i in range(n) if ra[i] != rb[i]]
runs = []
for i in diff:
    if runs and i - runs[-1][1] <= 64:
        runs[-1][1] = i
    else:
        runs.append([i, i])
print("uncompressed: a %d bytes, b %d bytes (%+d); %d differing bytes within the common %d bytes, in %d runs" % (len(ra), len(rb), len(rb) - len(ra), len(diff), n, len(runs)))
for s, e in runs[:show]:
    print("   run at %d (0x%x) to %d: %d bytes; a: %s  b: %s" % (s, s, e, e - s + 1, ra[s:min(e + 1, s + 12)].hex(), rb[s:min(e + 1, s + 12)].hex()))
if len(runs) > show:
    print("   ... %d more runs" % (len(runs) - show))
