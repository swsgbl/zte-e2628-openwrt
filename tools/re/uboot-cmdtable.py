#!/usr/bin/env python3
"""List the U-Boot command table straight from the image: every cmd_tbl_t from the first entry
until the name pointer stops pointing into the image. Read-only.

usage: py -3.14 -I uboot-cmdtable.py <uboot-proper.bin> <base_hex>
"""
import struct
import sys

ENTRY = 0x1c   # sizeof(cmd_tbl_t): name, maxargs, repeatable, cmd, complete, help, usage


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    img = open(sys.argv[1], "rb").read()
    base = int(sys.argv[2], 16)

    def u32(addr):
        return struct.unpack_from("<I", img, addr - base)[0]

    def cstr(addr):
        if not base <= addr < base + len(img):
            return None
        end = img.index(b"\0", addr - base)
        return img[addr - base:end].decode("latin-1")

    known = None
    out = []
    a = None
    # start at the first entry that is known to be one: the lowest address whose name is "base"
    for off in range(0, len(img) - ENTRY, 4):
        name = cstr(u32(base + off)) if base <= u32(base + off) < base + len(img) else None
        if name == "base":
            a = base + off
            break
    if a is None:
        sys.exit("start of the command table not found")
    i = 0
    while True:
        try:
            name, maxargs, rep, cmd, complete, _help, usage = struct.unpack_from("<IiiIIII", img, a - base)
            text = cstr(name)
        except (struct.error, ValueError):
            break
        sane = (text is not None and text and all(c.isalnum() or c in "?_-" for c in text)
                and 1 <= maxargs <= 255 and rep in (0, 1)
                and all(base <= v < base + len(img) for v in (cmd, complete)))
        if not sane:          # the default environment follows the table; its first word is "baudrate"
            break
        u = cstr(usage)
        out.append("%2d  @0x%08x  %-12s maxargs=%d rep=%d cmd=0x%08x complete=0x%08x\n      usage: %s" % (
            i, a, text, maxargs, rep, cmd, complete, (u or "").replace("\n", "\n").rstrip()))
        i += 1
        a += ENTRY
    print("\n".join(out))
    print("\n%d commands; the table runs to 0x%08x" % (i, a))


if __name__ == "__main__":
    main()
