#!/usr/bin/env python3
"""Read-only dump of an ARM U-Boot image: string literals at given addresses and the command table.

Usage:
  uboot-tables.py <image> <base_hex> lits <addr>[,<addr>...]
  uboot-tables.py <image> <base_hex> cmdtbl <addr_hex> <count>
"""
import struct
import sys


class Image:
    def __init__(self, path, base):
        self.data = open(path, "rb").read()
        self.base = base

    def u32(self, addr):
        off = addr - self.base
        if off < 0 or off + 4 > len(self.data):
            return None
        return struct.unpack_from("<I", self.data, off)[0]

    def cstr(self, addr, limit=400):
        off = addr - self.base
        if off is None or off < 0 or off >= len(self.data):
            return None
        end = self.data.find(b"\0", off, off + limit)
        raw = self.data[off:end if end != -1 else off + limit]
        return raw.decode("latin-1")


def dump_lits(img, addrs):
    for a in addrs:
        p = img.u32(a)
        s = img.cstr(p) if p is not None else None
        shown = repr(s) if s is not None else "(not a string in this image)"
        print("0x%08x -> 0x%08x  %s" % (a, p if p is not None else 0, shown))


def dump_cmdtbl(img, addr, count):
    # This U-Boot's 32-bit cmd_tbl_s has seven words per entry:
    # name, maxargs, repeatable, cmd, usage, complete (auto-complete), help
    for i in range(count):
        e = addr + i * 28
        name_p, maxargs, rep, cmd, usage_p, complete_p, help_p = struct.unpack_from("<IIIIIII", img.data, e - img.base)
        name = img.cstr(name_p, 40) or "?"
        usage = img.cstr(usage_p, 200) if usage_p else None
        help_ = img.cstr(help_p, 700) if help_p else None
        print("%2d  @0x%08x  %-12s maxargs=%d rep=%d cmd=0x%08x complete=0x%08x" % (i, e, name, maxargs, rep, cmd, complete_p))
        if usage:
            print("      usage: %s" % usage.replace("\n", "\\n"))
        if help_:
            print("      help : %s" % help_.replace("\n", "\\n"))


def main():
    # console-safe output on Chinese Windows (GBK): never fail on odd bytes from the image
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    img = Image(sys.argv[1], int(sys.argv[2], 16))
    if sys.argv[3] == "lits":
        dump_lits(img, [int(x, 16) for x in sys.argv[4].split(",")])
    elif sys.argv[3] == "cmdtbl":
        dump_cmdtbl(img, int(sys.argv[4], 16), int(sys.argv[5]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
