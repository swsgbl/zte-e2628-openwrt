#!/usr/bin/env python3
# (2026-12-24 23:22) The content of every file in two extracted trees compared (for the squashfs of images
# 20261224al and 20261224am): files only in one tree, files in both whose bytes differ, links that point
# elsewhere, entries whose type or permissions changed. For a differing text file the differing lines.
# Prints names, sizes, counts and the differing lines; nothing of a binary file.
# usage: compare-squashfs-content-20261224.py <dir a> <dir b> <name a> <name b>   (each dir: files.txt,
#        links.txt, entries.txt as compare-squashfs-content-al-am-20261224.sh made them, and x/ the tree)
import difflib
import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def rel(p):
    """the path without the './' find prints"""
    return p[2:] if p.startswith("./") else p


def read_list(path):
    out = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            h, _, p = line.partition("  ")
            out[rel(p.lstrip("*"))] = h
    return out


def is_text(path):
    try:
        with open(path, "rb") as f:
            return b"\0" not in f.read(8192)
    except OSError:
        return False


def main():
    da, db, na, nb = sys.argv[1:5]
    fa, fb = read_list(os.path.join(da, "files.txt")), read_list(os.path.join(db, "files.txt"))
    la = dict(l.split(" -> ", 1) for l in open(os.path.join(da, "links.txt"), encoding="utf-8", errors="replace").read().splitlines() if " -> " in l)
    lb = dict(l.split(" -> ", 1) for l in open(os.path.join(db, "links.txt"), encoding="utf-8", errors="replace").read().splitlines() if " -> " in l)
    ea = {l.split(" ", 2)[2]: l.split(" ", 2)[0] + " " + l.split(" ", 2)[1]
          for l in open(os.path.join(da, "entries.txt"), encoding="utf-8", errors="replace").read().splitlines() if len(l.split(" ", 2)) == 3}
    eb = {l.split(" ", 2)[2]: l.split(" ", 2)[0] + " " + l.split(" ", 2)[1]
          for l in open(os.path.join(db, "entries.txt"), encoding="utf-8", errors="replace").read().splitlines() if len(l.split(" ", 2)) == 3}
    print("regular files: %s %d, %s %d; links: %d, %d; entries (files, links, directories, others): %d, %d" % (
        na, len(fa), nb, len(fb), len(la), len(lb), len(ea), len(eb)))
    only_b = sorted(set(fb) - set(fa))
    only_a = sorted(set(fa) - set(fb))
    both = sorted(set(fa) & set(fb))
    changed = [p for p in both if fa[p] != fb[p]]
    print("--- files only in %s (%d):" % (nb, len(only_b)))
    for p in only_b:
        print("  %-70s %d bytes" % (p, os.path.getsize(os.path.join(db, "x", p))))
    print("--- files only in %s (%d):" % (na, len(only_a)))
    for p in only_a:
        print("  " + p)
    print("--- files in both whose content differs (%d of %d):" % (len(changed), len(both)))
    for p in changed:
        pa_, pb_ = os.path.join(da, "x", p), os.path.join(db, "x", p)
        sa, sb = os.path.getsize(pa_), os.path.getsize(pb_)
        print("  %-60s %d -> %d bytes" % (p, sa, sb))
        if is_text(pa_) and is_text(pb_):
            with open(pa_, "r", encoding="utf-8", errors="replace") as f:
                ta = f.read().splitlines()
            with open(pb_, "r", encoding="utf-8", errors="replace") as f:
                tb = f.read().splitlines()
            d = [l for l in difflib.unified_diff(ta, tb, na, nb, lineterm="", n=0) if not l.startswith(("---", "+++", "@@"))]
            for l in d[:80]:
                print("      " + l[:170])
            if len(d) > 80:
                print("      ... %d more differing lines" % (len(d) - 80))
    links_changed = [p for p in sorted(set(la) & set(lb)) if la[p] != lb[p]]
    print("--- links only in %s (%d): %s; only in %s (%d): %s; pointing elsewhere now (%d): %s" % (
        nb, len(set(lb) - set(la)), " ".join(sorted(set(lb) - set(la))), na, len(set(la) - set(lb)), " ".join(sorted(set(la) - set(lb))),
        len(links_changed), " ".join(links_changed)))
    e_changed = [p for p in sorted(set(ea) & set(eb)) if ea[p] != eb[p]]
    print("--- entries only in %s: %s; only in %s: %s; type or permissions changed (%d): %s" % (
        nb, " ".join(sorted(set(eb) - set(ea))), na, " ".join(sorted(set(ea) - set(eb))), len(e_changed), " ".join(e_changed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
