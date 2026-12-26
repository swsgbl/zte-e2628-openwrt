#!/usr/bin/env python3
"""Extract the appended FDT from an E2628 uImage and report its bounds (read-only)."""
import hashlib
import struct
import sys

FDT_MAGIC = b"\xd0\x0d\xfe\xed"


def main(src, dst):
    data = open(src, "rb").read()
    print("file bytes", len(data), "sha256", hashlib.sha256(data).hexdigest())
    # legacy uImage header: 7 big-endian u32, then os/arch/type/comp as u8, then a 32-byte name
    (magic, _hcrc, _time, size, load, ep, _dcrc,
     _os, _arch, _typ, comp) = struct.unpack(">7I4B", data[:32])
    print("uImage magic %#x payload size %#x load %#x ep %#x comp %d" % (magic, size, load, ep, comp))
    payload = data[64:64 + size]
    print("bytes after payload:", len(data) - 64 - size)
    offsets = []
    i = payload.find(FDT_MAGIC)
    while i != -1:
        offsets.append(i)
        i = payload.find(FDT_MAGIC, i + 1)
    print("fdt magics at file offsets:", [hex(64 + x) for x in offsets])
    if not offsets:
        sys.exit("no FDT magic found")
    off = offsets[-1]
    totalsize = struct.unpack(">I", payload[off + 4:off + 8])[0]
    dtb = payload[off:off + totalsize]
    print("dtb file offset %#x totalsize %#x aligned4=%s" % (64 + off, totalsize, (64 + off) % 4 == 0))
    print("bytes between dtb start and payload end:", len(payload) - off)
    open(dst, "wb").write(dtb)
    print("dtb sha256", hashlib.sha256(dtb).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
