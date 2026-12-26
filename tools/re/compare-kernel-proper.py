#!/usr/bin/env python3
"""Read-only: compare two ramboot uImages outside the initramfs (appended DTB, kernel proper).

usage: compare-kernel-proper.py <old-ramboot.uImage> <new-ramboot.uImage>
"""
import hashlib
import importlib.util
import lzma
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "compare_images", Path(__file__).resolve().parent / "compare-images.py")
compare_images = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare_images)
MARKER = b"\xfd7zXZ\x00"


def kernel(image):
    ramboot = image[32:]
    streams = compare_images.load_audit().xz_streams(ramboot)
    return max((out for _, out in streams), key=len)


def inner_stream(blob):
    best = (0, 0)
    i = 0
    while True:
        j = blob.find(MARKER, i)
        if j < 0:
            break
        try:
            out = lzma.LZMADecompressor().decompress(blob[j:])
        except lzma.LZMAError:
            out = b""
        if len(out) > best[1]:
            best = (j, len(out))
        i = j + 1
    # the stream's compressed length is not returned by LZMADecompressor.feed; bound it by the next stream start
    return best


def main():
    old, new = (Path(p).read_bytes() for p in sys.argv[1:3])
    dtb_len = 10196
    print("appended DTB equal: %s (%d bytes each)" % (old[-dtb_len:] == new[-dtb_len:], dtb_len))
    ko, kn = kernel(old), kernel(new)
    so, sn = inner_stream(ko), inner_stream(kn)
    print("kernel image sizes: %d / %d; largest inner xz stream decompresses to %d / %d bytes" % (
        len(ko), len(kn), so[1], sn[1]))
    # compare the kernel outside a window that surely covers the initramfs stream in both
    lo, hi = 0x400000, 0x900000
    a = ko[:lo] + ko[hi:]
    b = kn[:lo] + kn[hi:]
    print("kernel bytes outside window 0x%x-0x%x equal: %s" % (lo, hi, a == b))
    print("kernel sha256 inside window: %s / %s" % (
        hashlib.sha256(ko[lo:hi]).hexdigest()[:16], hashlib.sha256(kn[lo:hi]).hexdigest()[:16]))


main()
