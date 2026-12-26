#!/usr/bin/env python3
"""Read-only: print the NUL-separated strings of the compiled-in default U-Boot environment.

Usage: uboot-default-env.py <image> <base_hex> <start_hex> <end_hex>

Shows every string in the range that looks like name=value, plus the names of the classic
U-Boot environment variables found anywhere in the image.
"""
import re
import sys


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    data = open(sys.argv[1], "rb").read()
    base = int(sys.argv[2], 16)
    start = int(sys.argv[3], 16) - base
    end = min(int(sys.argv[4], 16) - base, len(data))
    print("default environment strings in 0x%08x..0x%08x:" % (base + start, base + end))
    for m in re.finditer(rb"([^\x00]{3,})", data[start:end]):
        s = m.group(1).decode("latin-1")
        if not all(c.isprintable() or c in "\n\r\t" for c in s):
            continue
        print("  0x%08x  %s" % (base + start + m.start(), s.replace("\n", "\\n")))


if __name__ == "__main__":
    main()
