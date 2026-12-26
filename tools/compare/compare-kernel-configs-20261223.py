#!/usr/bin/env python3
"""Compare the kernel configuration of two E2628 builds option by option (2026-12-23).

Written to see how the permanent image 20261223t differs from 20261222e, the image that booted on the
router on 2026-12-22: the permanent image's own first boot has not been seen yet.
usage: compare-kernel-configs-20261223.py <dotconfig a> <dotconfig b> [prefix ...]
Options whose names start with one of the prefixes given after the two files are left out of the
detailed lists (they are only counted).
"""
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def load(path):
    opts = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"(CONFIG_[A-Z0-9_]+)=(.*?)\s*$", line)
        if m:
            opts[m.group(1)] = m.group(2)
            continue
        m = re.match(r"# (CONFIG_[A-Z0-9_]+) is not set\s*$", line)
        if m:
            opts[m.group(1)] = None
    return opts


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    a, b = load(sys.argv[1]), load(sys.argv[2])
    skip = tuple(sys.argv[3:])
    names = sorted(set(a) | set(b))
    diff = [(n, a.get(n, "<absent>"), b.get(n, "<absent>")) for n in names if a.get(n, "<absent>") != b.get(n, "<absent>")]
    shown = [d for d in diff if not d[0].startswith(skip)]
    print("a has %d options, b has %d; %d differ (%d shown after the prefixes)" % (len(a), len(b), len(diff), len(shown)))
    built = lambda v: v == "y"                       # noqa: E731
    print("built into a but not into b: %d ; built into b but not into a: %d ; modules added in b: %d" % (
        sum(1 for d in diff if built(d[1]) and not built(d[2])), sum(1 for d in diff if not built(d[1]) and built(d[2])),
        sum(1 for d in diff if d[2] == "m" and d[1] != "m")))
    print("--- built into a, not into b:")
    for n, x, y in shown:
        if built(x) and not built(y):
            print("  %s: %s -> %s" % (n, x, y))
    print("--- built into b, not into a:")
    for n, x, y in shown:
        if not built(x) and built(y):
            print("  %s: %s -> %s" % (n, x, y))
    print("--- values that changed (both set):")
    for n, x, y in shown:
        if x not in ("y", None, "<absent>") and y not in ("y", None, "<absent>", "m"):
            print("  %s: %s -> %s" % (n, x, y))
    return 0


if __name__ == "__main__":
    sys.exit(main())
