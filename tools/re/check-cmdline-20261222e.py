#!/usr/bin/env python3
"""Read-only: list every NUL-terminated string in the built kernels of two slot images that
starts with the forced console prefix, and count the token "earlycon" in each of them.
usage: py -3.14 -I check-cmdline-20261222e.py <old-slot.uImage> <new-slot.uImage>"""
import importlib.util
import re
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "compare_kernel_proper", Path(__file__).resolve().parent / "compare-kernel-proper.py")
compare_kernel_proper = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare_kernel_proper)

for path in sys.argv[1:3]:
    image = Path(path).read_bytes()
    kernel = compare_kernel_proper.kernel(image[32:])
    found = [m.group(0)[:-1].decode("ascii", "replace")
             for m in re.finditer(rb"console=ttyAMA0,115200n8[^\x00]{0,160}\x00", kernel)]
    print(Path(path).name)
    for s in found:
        print("   %-80s earlycon tokens: %d" % (s, len([t for t in s.split() if t.startswith("earlycon")])))
    print("   decompressed kernel: %d bytes; occurrences of the word earlycon anywhere: %d" % (
        len(kernel), kernel.count(b"earlycon")))
