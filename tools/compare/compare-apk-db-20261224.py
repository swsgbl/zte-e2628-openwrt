#!/usr/bin/env python3
# (2026-12-24 23:25) The package manager's records of 20261224al against those of 20261224am, record by
# record (the folder compare-apk-db-al-am-20261224.sh filled): lib/apk/db/installed, etc/apk/world and the
# scripts tarball. Prints names, versions, counts and which fields differ - and for every differing field
# whether it is only the kernel's version string (or, for a package that depends on the kernel, the
# package's own checksum and size, which change with a rebuilt package).
# usage: compare-apk-db-20261224.py <changed folder>
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
KVER = re.compile(r"6\.18\.55~[0-9a-f]{32}(-r\d+)?")


def read(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def records(text):
    """package name -> the lines of its record (records are separated by empty lines)"""
    out, cur, name = {}, [], None
    for line in text.split("\n"):
        if not line.strip():
            if cur:
                out[name] = cur
                cur, name = [], None
            continue
        cur.append(line)
        if line.startswith("P:"):
            name = line[2:]
    if cur:
        out[name] = cur
    return out


def fields(rec):
    return dict((l.split(":", 1)[0], l.split(":", 1)[1]) for l in rec if ":" in l)


def main():
    base = sys.argv[1].rstrip("/\\")
    a, b = "20261224al", "20261224am"
    print("== lib/apk/db/installed, record by record")
    ra, rb = records(read("%s/%s/installed" % (base, a))), records(read("%s/%s/installed" % (base, b)))
    print("   packages: %s %d, %s %d; added: %s; removed: %s" % (
        a, len(ra), b, len(rb), " ".join(sorted(set(rb) - set(ra))) or "none", " ".join(sorted(set(ra) - set(rb))) or "none"))
    same, kern_only, other = 0, [], []
    for p in sorted(set(ra) & set(rb)):
        fa, fb = fields(ra[p]), fields(rb[p])
        if fa == fb:
            same += 1
            continue
        has_kern_dep = "kernel=" in fa.get("D", "") or fa.get("V", "").startswith("6.18.55")
        why, ok = [], True
        for k in sorted(set(fa) | set(fb)):
            va, vb = fa.get(k, ""), fb.get(k, "")
            if va == vb:
                continue
            if KVER.sub("<kernel>", va) == KVER.sub("<kernel>", vb):
                why.append("%s (kernel version only)" % k)
            elif k in ("C", "S") and has_kern_dep:
                why.append("%s (%s)" % (k, "the package's own checksum" if k == "C" else "size %+d bytes" % (int(vb) - int(va))))
            else:
                ok = False
                why.append("%s: %s -> %s" % (k, va[:60], vb[:60]))
        if ok and has_kern_dep:
            kern_only.append((p, why))
        else:
            other.append((p, why + ([] if has_kern_dep else ["(the package does not depend on the kernel - a change is not expected)"])))
    print("   packages whose record is identical: %d" % same)
    print("   packages that depend on the kernel and whose record differs only as expected (the kernel's version string; their own checksum and size): %d" % len(kern_only))
    kinds = {}
    for p, why in kern_only:
        for w in why:
            key = w.split(" (")[0].split(":")[0]
            kinds[key] = kinds.get(key, 0) + 1
    print("      fields that differ, how often: %s" % ", ".join("%s x%d" % kv for kv in sorted(kinds.items())))
    vers = sorted(set(re.findall(r"6\.18\.55~[0-9a-f]{32}-r\d+", read("%s/%s/installed" % (base, a)))))
    verb = sorted(set(re.findall(r"6\.18\.55~[0-9a-f]{32}-r\d+", read("%s/%s/installed" % (base, b)))))
    print("      kernel version strings: %s: %s; %s: %s" % (a, " ".join(vers), b, " ".join(verb)))
    for p, why in kern_only[:2]:
        print("      e.g. %s: %s" % (p, "; ".join(why)))
    print("   packages whose record differs in another way, or does not depend on the kernel: %d" % len(other))
    for p, why in other:
        print("      %s: %s" % (p, "; ".join(why)))
    for p in sorted(set(rb) - set(ra)):
        f = fields(rb[p])
        print("   added %s: V %s; D %s; I %s; T %s" % (p, f.get("V"), f.get("D"), f.get("I"), f.get("T", "")[:60]))
    print("== etc/apk/world")
    wa, wb = read("%s/%s/world" % (base, a)).split(), read("%s/%s/world" % (base, b)).split()
    added, removed = sorted(set(wb) - set(wa)), sorted(set(wa) - set(wb))
    print("   entries: %d, %d; added: %s; removed: %s" % (len(wa), len(wb), " ".join(added) or "none", " ".join(removed) or "none"))
    ka = [KVER.sub("<kernel>", w) for w in wa if w not in removed]
    kb = [KVER.sub("<kernel>", w) for w in wb if w not in added]
    print("   the same entries in the same order besides those and the kernel's version string: %s" % ("yes" if ka == kb else "NO"))
    print("== lib/apk/db/scripts.tar.gz (a script's file name ends in the checksum of its package; compared without it)")
    la = dict((l.split()[1], l.split()[0]) for l in read("%s/%s/scripts-files.txt" % (base, a)).splitlines() if l.strip())
    lb = dict((l.split()[1], l.split()[0]) for l in read("%s/%s/scripts-files.txt" % (base, b)).splitlines() if l.strip())
    norm = lambda p: re.sub(r"\.X1[0-9a-f]{40}", "", p)      # '.X1' + the package identity's 40 hex digits
    na_, nb_ = dict((norm(p), h) for p, h in la.items()), dict((norm(p), h) for p, h in lb.items())
    print("   files: %d, %d (names without the checksum: %d, %d); names only in %s: %s; only in %s: %s" % (
        len(la), len(lb), len(na_), len(nb_), b, " ".join(sorted(set(nb_) - set(na_))) or "none", a, " ".join(sorted(set(na_) - set(nb_))) or "none"))
    differ = sorted(p for p in set(na_) & set(nb_) if na_[p] != nb_[p])
    print("   of the %d names in both, the content differs for: %s" % (len(set(na_) & set(nb_)), " ".join(differ) or "none"))
    same_names = [p for p in set(la) & set(lb)]
    print("   file names present in both tarballs (same package checksum): %d; of them with other content: %s" % (
        len(same_names), " ".join(sorted(p for p in same_names if la[p] != lb[p])) or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
