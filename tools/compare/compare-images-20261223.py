#!/usr/bin/env python3
"""Compare two E2628 system images by what they contain (2026-12-23).

Written for the step from image 20261223t to 20261223v: what was added to the root file system, what
left it, which packages came and went. The listings are 'unsquashfs -lls' output (the paths behind the
date and time), the manifests are OpenWrt's <image>.manifest ("name - version").
usage: compare-images-20261223.py <listing a> <manifest a> <listing b> <manifest b>"""
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def paths(listing):
    out = {}
    for line in open(listing, encoding="utf-8", errors="replace"):
        m = re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d (.*)$", line.rstrip("\r\n"))
        if not m:
            continue
        item = m.group(1).replace("squashfs-root/", "", 1) if m.group(1).startswith("squashfs-root/") else m.group(1)
        if item == "squashfs-root" or not item:
            continue
        if " -> " in item:
            p, t = item.split(" -> ", 1)
            out[p] = "-> " + t
        else:
            parts = item.split(None, 1)
            name = parts[1] if len(parts) == 2 else item
            out[name] = parts[0] if parts else ""
    return out


def packages(manifest):
    pkgs = {}
    for line in open(manifest, encoding="utf-8", errors="replace"):
        if " - " in line:
            name, ver = line.strip().split(" - ", 1)
            pkgs[name] = ver
    return pkgs


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    a, b = paths(sys.argv[1]), paths(sys.argv[3])
    pa, pb = packages(sys.argv[2]), packages(sys.argv[4])
    print("files: a %d, b %d; packages: a %d, b %d" % (len(a), len(b), len(pa), len(pb)))
    added = sorted(p for p in b if p not in a)
    removed = sorted(p for p in a if p not in b)
    changed = sorted(p for p in b if p in a and a[p] != b[p] and (a[p].startswith("->") or b[p].startswith("->")))
    print("--- files only in b (%d):" % len(added))
    for p in added:
        print("  %s %s" % (p, b[p]))
    print("--- files only in a (%d):" % len(removed))
    for p in removed:
        print("  %s %s" % (p, a[p]))
    print("--- links that point elsewhere now (%d):" % len(changed))
    for p in changed:
        print("  %s: %s -> %s" % (p, a[p], b[p]))
    print("--- packages added:")
    for name in sorted(pb.keys() - pa.keys()):
        print("  %s - %s" % (name, pb[name]))
    print("--- packages removed:")
    for name in sorted(pa.keys() - pb.keys()):
        print("  %s - %s" % (name, pa[name]))
    print("--- packages with another version:")
    for name in sorted(pa.keys() & pb.keys()):
        if pa[name] != pb[name]:
            print("  %s: %s -> %s" % (name, pa[name], pb[name]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
