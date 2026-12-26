#!/usr/bin/env python3
"""Two uncompressed E2628 kernel binaries against each other, final form (2026-12-24; kernel-align-20261224.py,
kernel-align2/3/4-20261224.py are the earlier attempts): a complete account of how the new one differs from the
old one. Written for 20261224al -> 20261224am.

1. The shift profile: along the old binary, how far the new kernel has moved the old bytes (landmark blocks of
   64 bytes found in the new binary within -64 .. +512 bytes), in runs.
2. The change points between runs: the old offset up to which the old bytes and the shifted new bytes agree -
   bytes were inserted or removed after it - with the symbols of the new kernel there. They also fix the shift
   inside the gaps between runs (the earlier shift up to the point, the later one from it).
3. Every word that differs between the old and the shifted new bytes, read as ARM - an absolute address, the
   low half of an address (MOVW before MOVT), a B / BL / B<cond> instruction - is explained when its target
   moved by the shift its place has. The words left over are real code or data differences; they are counted
   by symbol and by region (the two changed objects or elsewhere).
4. The kernel's export table of both binaries decoded (entries of three absolute pointers: value, name,
   namespace): which names were added or lost, and whether every common name points to the same function,
   moved as the text moved.
Reads the files only.
usage: kernel-align5-20261224.py <uImage old> <uImage new> <sorted nm of the new kernel>"""
import bisect
import lzma
import struct
import sys
from collections import Counter

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
XZ = b"\xfd7zXZ\x00"
FDT = b"\xd0\x0d\xfe\xed"
BASE = 0xc0008000
B = 64
REGIONS = {"net/ipv4/udp.o (old 0x599600-0x5a2a00)": (0x599600, 0x5a2a00), "net/ipv6/udp.o (old 0x5efd80-0x5f2800)": (0x5efd80, 0x5f2800)}


def kernel(path):
    b = open(path, "rb").read()[96:]
    z = b[:b.rfind(FDT)]
    s = z.find(XZ)
    while s >= 0:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        try:
            raw = d.decompress(z[s:])
        except lzma.LZMAError:
            raw = None
        if raw is not None and d.eof:
            return raw
        s = z.find(XZ, s + 1)
    sys.exit("no complete xz stream in %s" % path)


def symbols(path):
    addrs, names = [], []
    for line in open(path, encoding="ascii", errors="replace"):
        p = line.split()
        if len(p) == 3 and p[1] in "TtDdRrBbWw" and not p[2].startswith("$"):
            addrs.append(int(p[0], 16))
            names.append("%s %s" % (p[1], p[2]))
    return addrs, names


def word(b, o):
    return struct.unpack_from("<I", b, o)[0]


def boff(d):
    o = (d & 0x00ffffff) << 2
    return o - 0x04000000 if o & 0x02000000 else o


def imm16(d):
    return (d & 0xfff) | (((d >> 16) & 0xf) << 12)


a, c = kernel(sys.argv[1]), kernel(sys.argv[2])
addrs, names = symbols(sys.argv[3])
n = min(len(a), len(c))
print("old %d bytes, new %d bytes" % (len(a), len(c)))


def owner(x):
    i = bisect.bisect_right(addrs, BASE + x) - 1
    return names[i] if i >= 0 else "-"


# 1. the profile
profile = []
for i in range(0, n - B, B):
    blk = a[i:i + B]
    if len(set(blk)) < 4:
        profile.append("pad")
        continue
    lo, hi = max(0, i - 64), i + 512 + B
    j = c.find(blk, lo, hi)
    profile.append((j - i) if (j >= 0 and c.find(blk, j + 1, hi) < 0) else None)
runs = []
for k, s in enumerate(profile):
    if not isinstance(s, int):
        continue
    if runs and runs[-1][0] == s:
        runs[-1][2] = k
        continue
    runs.append([s, k, k])
print("1. runs of one shift (old raw offset range, shift, landmark blocks found, blocks not found):")
for s, k0, k1 in runs:
    f = sum(1 for q in profile[k0:k1 + 1] if q == s)
    nf = sum(1 for q in profile[k0:k1 + 1] if q is None)
    print("   0x%06x-0x%06x  shift %+6d   found %6d   not found %5d   new: %s .. %s" % (k0 * B, (k1 + 1) * B, s, f, nf, owner(k0 * B + s), owner((k1 + 1) * B + s - 1)))

# 2. the change points, and the shift inside the gaps
print("2. the change points:")
pieces = []
shift = [None] * (n + 1024)
for s, k0, k1 in runs:
    for x in range(k0 * B, min((k1 + 1) * B, n + 1024)):
        shift[x] = s
for (s0, _, e0), (s1, st1, _) in zip(runs, runs[1:]):
    x0, x1 = (e0 + 1) * B, st1 * B
    k = 0
    while x0 + k < x1 and x0 + k + s0 < len(c) and a[x0 + k] == c[x0 + k + s0]:
        k += 1                                       # the old shift holds up to here
    at = x0 + k
    # a value changed in place may have ended the agreement before the change itself: the new shift has to hold
    # from the change point on, so the point is the first place from which 64 old bytes equal the shifted new ones
    # (64: longer windows are hardly ever free of values changed in place)
    if s1 != s0:
        q = a.find(c[at + s1:at + s1 + 64], at, x1) if at + s1 + 64 <= len(c) else -1
        if q >= 0:
            at = q
        else:
            q = x1
            while q - 64 >= at and a[q - 64:q] != c[q - 64 + s1:q + s1]:
                q -= 1
            at = q
    for x in range(x0, at):
        shift[x] = s0
    for x in range(at, x1):
        shift[x] = s1
    pieces.append([x0, at, s0])
    pieces.append([at, x1, s1])
    if s0 != s1:
        lo, hi = at + s0, at + s1
        inside = [names[q] for q in range(bisect.bisect_left(addrs, BASE + min(lo, hi)), bisect.bisect_left(addrs, BASE + max(lo, hi)))]
        print("   old 0x%06x: %+d -> %+d (%+d bytes); new 0x%06x-0x%06x = after %s, before %s; symbols inside: %s" % (
            at, s0, s1, s1 - s0, lo, hi, owner(lo - 1), owner(hi - 1), ", ".join(inside[:6]) or "-"))


def shift_at(x):
    if 0 <= x < n:
        return shift[x] if shift[x] is not None else 0
    return 0


# 3. the words that differ
print("3. the words that differ between the old and the shifted new bytes")
sym_start = addrs[names.index("R __start___ksymtab")] - BASE
sym_stop = addrs[names.index("R __stop___ksymtab_gpl")] - BASE
kinds = Counter()
left = []
for w0 in range(0, n - 512, 4):
    s = shift_at(w0)
    if a[w0:w0 + 4] == c[w0 + s:w0 + s + 4]:
        continue
    d0, d1 = word(a, w0), word(c, w0 + s)
    done = False
    movt = 4 if (w0 + s + 8 <= len(c) and (word(c, w0 + s + 4) & 0x0ff00000) == 0x03400000) else (-4 if w0 + s >= 4 and (word(c, w0 + s - 4) & 0x0ff00000) == 0x03400000 else 0)
    if movt and (d0 & 0x0ff00000) == 0x03000000 and (d1 & 0x0ff00000) == 0x03000000:
        t_hi = imm16(word(c, w0 + s + movt))
        t_old, t_new = (t_hi << 16) + imm16(d0), (t_hi << 16) + imm16(d1)
        if 0 <= t_old - BASE < n and (t_new - t_old == shift_at(t_old - BASE) or t_new + 0x10000 - t_old == shift_at(t_old - BASE)):
            kinds["the low half of an address (MOVW before MOVT)"] += 1
            done = True
    elif (d0 & 0x0e000000) == 0x0a000000 and (d1 & 0x0e000000) == 0x0a000000:
        t_old = w0 + 8 + boff(d0)
        if 0 <= t_old < n and (w0 + s + 8 + boff(d1)) == t_old + shift_at(t_old):
            kinds["relocated branches"] += 1
            done = True
    elif 0 <= d0 - BASE < n and 0 <= d1 - BASE < n:
        t_old = d0 - BASE
        if (d1 - BASE) - t_old == shift_at(t_old):
            kinds["relocated absolute addresses"] += 1
            done = True
    if not done:
        left.append((w0 + s, w0, s, d0, d1))
# second pass over what is left: relative entries of tables
def x1_of(x):
    """the end of the piece the old offset x lies in"""
    return next((end for start, end, _ in pieces if start <= x < end), x + 4)


rb = [i for i, nm in enumerate(names) if nm.split()[-1] == "kallsyms_relative_base"]
rel_old, rel_new = (word(a, addrs[rb[0]] - BASE), word(c, addrs[rb[0]] - BASE + shift_at(addrs[rb[0]] - BASE))) if rb else (None, None)
more = Counter()
still = []
for w, x, s, d0, d1 in left:
    o0 = x + (((d0 - (1 << 32)) if d0 & 0x80000000 else d0) << 1) // 2
    o1 = x + s + (((d1 - (1 << 32)) if d1 & 0x80000000 else d1) << 1) // 2
    near = {shift_at(o0)} | {shift_at(o0 + q) for q in (-2048, -512, -64, 64, 512, 2048)}
    if o1 - o0 == shift_at(o0):
        more["relative entries of tables (PREL31)"] += 1
    elif a[x:x + 4] == bytes(4) and not any(a[x:x1_of(x)]):
        more["padding of the old image, which absorbed the growth"] += 1
    elif (d1 - BASE) - (d0 - BASE) in near and (d1 - BASE) - (d0 - BASE) != 0:
        more["absolute addresses into the changed objects (moved by one of the shifts there)"] += 1
    elif rel_old is not None and 0 <= rel_old + d0 - BASE < n and (d1 - d0) == shift_at(rel_old + d0 - BASE):
        more["entries of the kernel's own symbol table (kallsyms offsets)"] += 1
    elif sym_start <= w < sym_stop:
        more["export-table entries (moved by the two inserted entries; compared in part 4)"] += 1
    elif owner(w).split()[-1].startswith(("kallsyms_names", "kallsyms_markers", "kallsyms_seqs_of_names", "kallsyms_num_syms", "kallsyms_relative_base", "kallsyms_token_table", "kallsyms_token_index", "kallsyms_addresses")):
        more["kernel symbol tables rebuilt for two more symbols (names, markers, sequences)"] += 1
    else:
        still.append((w, x, s, d0, d1))
left = still
if len(sys.argv) > 4:
    print("   debug: kallsyms_relative_base old 0x%08x new 0x%08x" % (rel_old, rel_new))
    seen = Counter()
    for w, x, s, d0, d1 in left:
        o = owner(w)
        if seen[o] < 4 and o in sys.argv[4].split(","):
            seen[o] += 1
            dd = d1 - d0
            print("      %s: old 0x%06x new 0x%06x shift %+d: 0x%08x -> 0x%08x (%+d); as PREL31: old target 0x%06x new target 0x%06x; relbase+offset: old 0x%06x" % (
                o, x, w, s, d0, d1, dd if dd < 0x80000000 else dd - (1 << 32),
                x + ((d0 << 1) - (1 << 32) >> 1), x + s + ((d1 << 1) - (1 << 32) >> 1), (rel_old + d0 - BASE) if rel_old is not None else -1))
total = sum(kinds.values()) + sum(more.values()) + len(left)
for k, v in sorted(kinds.items()):
    print("   %-64s %6d" % (k, v))
for k, v in sorted(more.items()):
    print("   %-64s %6d" % (k, v))
print("   %-64s %6d   (of %d differing words)" % ("left over: real code differences", len(left), total))
by_func = Counter(owner(w) for w, *_ in left)
print("   left over, by symbol (new kernel's names), the first 30: %s" % "; ".join("%s %d" % (k, v) for k, v in by_func.most_common(30)))
outside = [t for t in left if not any(lo <= t[1] < hi for lo, hi in REGIONS.values())]
print("   left over inside the two changed objects: %d; elsewhere: %d" % (len(left) - len(outside), len(outside)))
elsewhere = Counter(owner(w) for w, *_ in outside)
print("   elsewhere, by symbol (first 30): %s" % "; ".join("%s %d" % (k, v) for k, v in elsewhere.most_common(30)))
for w, x, s, d0, d1 in [t for t in outside if not owner(t[0])[0] in "dDrR"][:24]:
    print("      elsewhere, in code: old 0x%06x (new 0x%06x, %s): 0x%08x -> 0x%08x" % (x, w, owner(w), d0, d1))

# 4. the export tables
print("4. the export tables (entries of three absolute pointers: value, name, namespace):")
sym = {nme: addrs[names.index("R " + nme)] - BASE for nme in ("__start___ksymtab", "__stop___ksymtab", "__start___ksymtab_gpl", "__stop___ksymtab_gpl")}


def entry(b, r):
    v, nm, ns = struct.unpack_from("<III", b, r)
    if not (BASE <= v < BASE + 0x1000000 and BASE <= nm < BASE + 0x1000000):
        return None
    o = nm - BASE
    e = b.find(b"\0", o, o + 256)
    if e <= o:
        return None
    return (b[o:e].decode("ascii", "replace"), v - BASE)


def table(b, start, stop):
    out = []
    for r in range(start, stop, 12):
        e = entry(b, r)
        if e is None:
            break
        out.append(e)
    return out


new_plain = table(c, sym["__start___ksymtab"], sym["__stop___ksymtab"])
new_gpl = table(c, sym["__start___ksymtab_gpl"], sym["__stop___ksymtab_gpl"])
old_plain = table(a, sym["__start___ksymtab"], sym["__stop___ksymtab"])
old_gpl = table(a, sym["__start___ksymtab_gpl"], sym["__stop___ksymtab_gpl"] + 12 * 64)
r = sym["__start___ksymtab_gpl"] + 12 * len(old_gpl)
def sorted_tables(ts):
    return all([e[0] for e in t] == sorted(e[0] for e in t) for t in ts)
print("   every table in sorted order: old %s, new %s" % (sorted_tables((old_plain, old_gpl)), sorted_tables((new_plain, new_gpl))))
print("   plain: old %d names, new %d names; GPL: old %d names, new %d names" % (len(old_plain), len(new_plain), len(old_gpl), len(new_gpl)))
print("   the old GPL table stops decoding at old raw 0x%x (the new one has %d more entries = %d bytes)" % (r, len(new_gpl) - len(old_gpl), 12 * (len(new_gpl) - len(old_gpl))))
old = dict(old_plain + old_gpl)
new = dict(new_plain + new_gpl)
print("   names only in the new kernel: %s" % ("; ".join("%s (at new 0x%06x = %s)" % (nm, v, owner(v)) for nm, v in sorted(new.items()) if nm not in old) or "none"))
print("   names only in the old kernel: %s" % (", ".join(sorted(k for k in old if k not in new)) or "none"))
bad = [(k, old[k], new[k]) for k in old if k in new and new[k] - old[k] != shift_at(old[k])]
print("   common names: %d; whose address did not move as its place moved: %d" % (sum(1 for k in old if k in new), len(bad)))
for k, o, w in sorted(bad)[:12]:
    print("      %s: old 0x%06x -> new 0x%06x (%+d), the place's shift %+d" % (k, o, w, w - o, shift_at(o)))
