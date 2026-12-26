#!/usr/bin/env python3
# (2026-12-24 23:47, final form 23:54) The functions of kernel 20261224al against those of
# kernel 20261224am, paired by their place in the symbol sequence (review 23, 'unverified: the 674 words').
# al's table is the running router's /proc/kallsyms with the loaded modules' lines left out; am's is nm of
# the build tree's vmlinux (addresses, true sizes) and the name-to-object map of its object files. The two
# uncompressed kernels come from the uImages (kernel-align5's reader, copied: that script runs at import).
# 1. The two symbol sequences paired with difflib: the names only one of them has.
# 2. The shift profile: for every pair, am's address minus al's address, in runs; at each change of the
#    shift the two functions around it (the last of the old shift, the first of the new one), their object
#    files, and whether the bytes between the first function's end (true size) and the second one's start
#    grew or shrank (alignment padding) or the first function's own bytes grew or shrank (code).
# 3. Every pair whose own bytes differ: counted for udp.o and udp6.o; for the others each differing word
#    is read as ARM and explained when it is an address or a branch target that moved as the place it
#    names moved.
# usage: kernel-symseq-al-am-20261224.py <kallsyms of al> <nm -n of am> <nm -S -n of am> <objmap of am> <uImage al> <uImage am>
import bisect
import difflib
import lzma
import struct
import sys
from collections import defaultdict

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BASE = 0xc0008000
XZ = b"\xfd7zXZ\x00"
FDT = b"\xd0\x0d\xfe\xed"
NOP = {0xe1a00000, 0xe320f000, 0x00000000}
UDP_OBJECTS = ("net/ipv4/udp.o", "net/ipv6/udp.o")


def kernel(path):
    """the uncompressed kernel inside a uImage"""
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


def table(path, with_size):
    """(address, type, name[, size]) of the text symbols, by address; a line of /proc/kallsyms that ends in
    a loaded module's name has a tab and is left out"""
    rows = []
    for line in open(path, "r", encoding="ascii", errors="replace"):
        if "\t" in line:
            continue
        p = line.split()
        if with_size:
            if len(p) < 4 or p[2] not in "Tt" or p[3].startswith("$"):
                continue
            rows.append((int(p[0], 16), p[2], p[3], int(p[1], 16)))
        else:
            if len(p) < 3 or p[1] not in "Tt" or p[2].startswith("$"):
                continue
            rows.append((int(p[0], 16), p[1], p[2], None))
    rows.sort()
    return rows


def words(b, o, n):
    return [struct.unpack_from("<I", b, o + 4 * i)[0] for i in range(n // 4)]


def branch_target(w, at):
    """the target of a B, BL, B<cond>, BL<cond> instruction word at address `at`, else None"""
    if (w >> 28) != 0xF and (w >> 25) & 7 == 0b101:
        imm = w & 0xFFFFFF
        if imm & (1 << 23):
            imm -= 1 << 24
        return at + 8 + (imm << 2)
    return None


def main():
    al, am, ams, objmap, img_al, img_am = sys.argv[1:7]
    A, B = kernel(img_al), kernel(img_am)
    ta, tb = table(al, False), table(am, False)
    ts = {r[2]: r[3] for r in table(ams, True)}
    objs = defaultdict(set)
    for line in open(objmap, "r", encoding="ascii", errors="replace"):
        p = line.split()
        if len(p) == 2 and p[1] != "vmlinux.o":
            objs[p[0]].add(p[1])
    print("uncompressed kernels: al %d bytes, am %d bytes" % (len(A), len(B)))
    print("text symbols: al %d (kallsyms of the running kernel, modules left out), am %d (nm)" % (len(ta), len(tb)))
    sm = difflib.SequenceMatcher(None, [r[2] for r in ta], [r[2] for r in tb], autojunk=False)
    pairs, only_a, only_b = [], [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            pairs.extend(zip(range(i1, i2), range(j1, j2)))
        else:
            only_a.extend(range(i1, i2))
            only_b.extend(range(j1, j2))
    print("1. pairs in the same place of the sequence: %d; names only in al: %d; only in am: %d" % (len(pairs), len(only_a), len(only_b)))
    before_stext = [k for k in only_b if tb[k][0] < ta[0][0]]
    after_init = [k for k in only_b if tb[k][0] >= 0xc0900000]
    middle = [k for k in only_b if k not in before_stext and k not in after_init]
    print("   only in am, before _stext (the head code, which kallsyms does not list): %d; at or after __init_begin (0xc0900000): %d; between _stext and __init_begin: %d" % (
        len(before_stext), len(after_init), len(middle)))
    for k in middle:
        print("      %s %s at %08x, object %s" % (tb[k][1], tb[k][2], tb[k][0], ",".join(sorted(objs.get(tb[k][2], ())))[:80]))
    # the shift of every pair, and by address
    addrs_a = [ta[i][0] for i, _ in pairs]
    shifts = [tb[j][0] - ta[i][0] for i, j in pairs]
    shift_at = lambda a: (shifts[bisect.bisect_right(addrs_a, a) - 1] if addrs_a[0] <= a <= addrs_a[-1] else None)
    # 2. the shift profile in runs
    runs = []
    for (i, j), s in zip(pairs, shifts):
        if runs and runs[-1][0] == s:
            runs[-1][2] = j
        else:
            runs.append([s, j, j])
    print("2. the shift (am's address minus al's address): %d runs" % len(runs))
    extent_a = {i: (ta[i + 1][0] - ta[i][0] if i + 1 < len(ta) else 0) for i, _ in pairs}
    extent_b = {j: (tb[j + 1][0] - tb[j][0] if j + 1 < len(tb) else 0) for _, j in pairs}
    for k, (s, j1, j2) in enumerate(runs):
        print("   %+5d: %s .. %s (%d symbols)" % (s, tb[j1][2][:34], tb[j2][2][:34], j2 - j1 + 1))
        if k + 1 >= len(runs):
            continue
        j_last, j_next = j2, runs[k + 1][1]                   # the last pair of the old shift, the first of the new one
        i_last = [i for i, j in pairs if j == j_last][0]
        i_next = [i for i, j in pairs if j == j_next][0]
        la, lb_ = ta[i_last], tb[j_next]
        true = ts.get(la[2])
        own_a, own_b = extent_a[i_last], extent_b[j_last]
        inserted = [tb[q] for q in only_b if j_last < q < j_next]     # functions only am has, between the two
        gone = [ta[q] for q in only_a if i_last < q < i_next]
        if true:
            wa, wb = words(A, la[0] - BASE, true), words(B, lb_[0] - BASE + (s - runs[k + 1][0]) if False else tb[j_last][0] - BASE, true)
            left = 0
            for q, (x, y) in enumerate(zip(wa, wb)):
                if x == y:
                    continue
                tx, ty = branch_target(x, la[0] + 4 * q), branch_target(y, tb[j_last][0] + 4 * q)
                st = shift_at(tx) if tx is not None else None
                if not (tx is not None and ty is not None and st is not None and tx + st == ty):
                    left += 1
            body = "the same" if wa == wb else ("the same up to %d branches to places that moved" % sum(1 for x, y in zip(wa, wb) if x != y) if not left else "DIFFERENT in %d words" % left)
        else:
            body = "no size of its own"
        if inserted or gone:
            what = "between them am has %d more function(s): %s (%d bytes in all)%s; %s's own %s bytes: %s" % (
                len(inserted), ", ".join("%s (%d bytes, %s)" % (r[2][:30], ts.get(r[2], 0), ",".join(sorted(objs.get(r[2], ("-"))))[-18:]) for r in inserted),
                sum(ts.get(r[2], 0) for r in inserted), "; al has %d more: %s" % (len(gone), " ".join(r[2] for r in gone)) if gone else "",
                la[2][:24], true, body)
        elif true and body != "DIFFERENT in 0 words":
            between_a = ta[i_next][0] - (la[0] + true)
            between_b = tb[j_next][0] - (tb[j_last][0] + true)
            longer = max(between_a, between_b)
            gap = words(A if between_a >= between_b else B, ((la[0] if between_a >= between_b else tb[j_last][0]) - BASE) + true + min(between_a, between_b),
                        abs(between_a - between_b))                # the bytes the longer gap has at its end
            algn = max([g for g in (4, 8, 16, 32, 64) if ta[i_next][0] % g == 0 and tb[j_next][0] % g == 0] or [0])
            what = "%s's own %d bytes: %s; after them al %d / am %d bytes before %s, whose address is a multiple of %d on both sides: %s padding (%s)" % (
                la[2][:24], true, body, between_a, between_b, lb_[2][:24], algn,
                "alignment" if algn >= 8 and all(w in NOP for w in gap) else "NOT proven",
                "the %d extra bytes of the longer one are all zero or NOP" % (4 * len(gap)) if gap else "no extra bytes")
        else:
            what = "%s's own extent al %d -> am %d (%+d), its own %s bytes: %s: its code changed" % (la[2][:24], own_a, own_b, own_b - own_a, true, body)
        print("        change to %+d between %s (%s) and %s (%s): %s" % (
            runs[k + 1][0], la[2][:24], ",".join(sorted(objs.get(la[2], ("-"))))[:22], lb_[2][:24], ",".join(sorted(objs.get(lb_[2], ("-"))))[:22], what))
    # 3. every pair whose own bytes differ. A differing word is explained when it is
    #    a branch whose target moved as the place it names moved (the shift profile above),
    #    an address in a literal whose target moved as its place moved - in the text by the shift
    #    profile, elsewhere when the bytes around the target are the same in both kernels,
    #    or MOVW / MOVT, the half of such an address (its immediate changed by one of the shifts
    #    this kernel has, or by one for MOVT).
    text_shifts = sorted(set(shifts))
    same, diff_udp, diff_other = 0, [], []
    kinds = defaultdict(int)
    shown = 0
    left_all = []
    low = lambda x: shift_at(x) if 0xc0100000 <= x < 0xc0685000 else None
    def around_equal(x, y):
        """the bytes at the place itself are the same in both kernels (before it or from it on: its
        neighbours may have moved by another amount)"""
        o1, o2 = x - BASE, y - BASE
        if o1 < 12 or o2 < 12 or o2 + 32 > len(B):
            return False
        n = next((k for k in range(32) if A[o1 + k] != B[o2 + k]), 32)      # the bytes the two places share, from the place on
        return n >= 8 or A[o1 - 12:o1] == B[o2 - 12:o2]
    def place_equal(x, y, depth=2, window=32):
        """the bytes at the place are the same, or differ only inside words that are kernel addresses
        (at any byte alignment) whose own place moved: in the text by the shift profile; in the data by
        one of the read-only data's two shifts, or by 0..512 bytes onto a place that passes this test
        itself. A word that is not wholly inside the first `window` - 4 bytes is not looked at"""
        o1, o2 = x - BASE, y - BASE
        if o1 < 0 or o2 < 0 or o2 + window > len(B):
            return False
        if A[o1:o1 + window] == B[o2:o2 + window]:
            return True
        covered = [False] * window
        for a in range(4):
            for k in range((window - 4 - a) // 4 + 1):
                q = a + 4 * k
                u, v = struct.unpack_from("<I", A, o1 + q)[0], struct.unpack_from("<I", B, o2 + q)[0]
                if u == v or not (0xc0100000 <= u < 0xc9000000 and 0xc0100000 <= v < 0xc9000000):
                    continue
                if u < 0xc0685000 and shift_at(u) is not None and u + shift_at(u) == v:
                    moved = True
                elif (v - u) in rodata_shifts:                 # one of the two shifts the read-only data has
                    moved = True
                else:
                    moved = depth > 0 and 0 <= v - u <= 512 and place_equal(u, v, depth - 1)
                if moved:
                    for i in range(q, q + 4):
                        covered[i] = True
        return all(covered[i] or A[o1 + i] == B[o2 + i] for i in range(window - 4))

    def half(x, y):
        """MOVW / MOVT: the same instruction with another immediate, changed as an address would"""
        if (x >> 20) & 0xFF in (0x30, 0x34) and (y >> 20) & 0xFF in (0x30, 0x34) and (x & ~0xF0FFF) == (y & ~0xF0FFF):
            ix = ((x >> 4) & 0xF000) | (x & 0xFFF)
            iy = ((y >> 4) & 0xF000) | (y & 0xFFF)
            if (x >> 22) & 1:                                      # MOVT: the high half
                return iy - ix in (-1, 0, 1)
            return any((iy - ix - sh) % 0x10000 == 0 for sh in text_shifts + rodata_shifts)
        return False
    # the shifts the read-only data after the text has (counted from all literal-looking differing words)
    cnt = defaultdict(int)
    for (i, j) in pairs:
        na, nb = ta[i], tb[j]
        true = ts.get(nb[2])
        if not true:
            continue
        for x, y in zip(words(A, na[0] - BASE, true), words(B, nb[0] - BASE, true)):
            if x != y and 0xc0685000 <= x < 0xc8000000 and 0xc0685000 <= y < 0xc8000000:
                cnt[y - x] += 1
    rodata_shifts = sorted(d for d, c in cnt.items() if c >= 20)
    print("   shifts seen between literal addresses into the data after the text: %s" % ", ".join("%+d x%d" % kv for kv in sorted(cnt.items(), key=lambda kv: -kv[1])[:10]))
    for (i, j), s in zip(pairs, shifts):
        na, nb = ta[i], tb[j]
        true = ts.get(nb[2])
        if not true:
            continue
        wa, wb = words(A, na[0] - BASE, true), words(B, nb[0] - BASE, true)
        if wa == wb:
            same += 1
            continue
        o = objs.get(na[2], set())
        if any(x.endswith(UDP_OBJECTS) for x in o):
            diff_udp.append((na[2], sorted(x for x in o if x.endswith(UDP_OBJECTS)), sum(1 for x, y in zip(wa, wb) if x != y), true // 4))
            continue
        left = []
        for k_, (x, y) in enumerate(zip(wa, wb)):
            if x == y:
                continue
            tx, ty = branch_target(x, na[0] + 4 * k_), branch_target(y, nb[0] + 4 * k_)
            st = shift_at(tx) if tx is not None else None
            if tx is not None and ty is not None and st is not None and tx + st == ty:
                kinds["a branch to a place in the text that moved as its place moved"] += 1
                continue
            st = low(x)
            if st is not None and x + st == y:
                kinds["an address in the text that moved as its place moved"] += 1
                continue
            if 0xc0685000 <= x < 0xc8000000 and 0 <= y - x <= 512 and around_equal(x, y):
                kinds["an address in the data after the text: moved on by 0..512 bytes to a place with the same bytes"] += 1
                continue
            if 0xc0685000 <= x < 0xc8000000 and (y - x) in rodata_shifts and place_equal(x, y):
                kinds["an address in the data after the text: moved by one of that data's two shifts to a place whose own words are the same or are themselves addresses that moved"] += 1
                continue
            if half(x, y):
                kinds["MOVW / MOVT: the half of an address, changed as an address would"] += 1
                continue
            t = na[0] + 4 * k_ + (x - (1 << 32) if x & (1 << 31) else x)      # read as an offset from the word's own place
            if 0xc0100000 <= t < 0xc0685000 and shift_at(t) is not None and nb[0] + 4 * k_ + (y - (1 << 32) if y & (1 << 31) else y) == t + shift_at(t):
                kinds["an offset from the word's own place to a function in the text: the same target once both places' shifts are applied"] += 1
                continue
            left.append((4 * k_, x, y))
        kinds["not explained"] += len(left)
        diff_other.append((na[2], sorted(o), sum(1 for x, y in zip(wa, wb) if x != y), true // 4, len(left)))
        left_all.extend((na[2], ",".join(sorted(o)), u[0], u[1], u[2]) for u in left)
        if left and shown < 14:
            shown += 1
            print("   %s (%s): %d words not explained: %s" % (na[2], ",".join(sorted(o))[:40], len(left), " ".join("+%d:%08x->%08x" % u for u in left[:6])))
    print("3. pairs with a true size: %d; own bytes the same: %d; different in udp.o / udp6.o: %d; different elsewhere: %d (of them with a word not explained: %d)" % (
        same + len(diff_udp) + len(diff_other), same, len(diff_udp), len(diff_other), sum(1 for d in diff_other if d[4])))
    print("   in udp.o / udp6.o: %d functions, %d differing words" % (len(diff_udp), sum(d[2] for d in diff_udp)))
    for n, o, nd, tot in diff_udp[:8]:
        print("      %-30s %-18s %4d of %4d words differ" % (n, ",".join(o)[:18], nd, tot))
    for n, o, nd, tot, lft in [d for d in diff_other if d[4]][:30]:
        print("   %-30s %-40s %4d of %4d words differ, %d not explained" % (n, ",".join(o)[:40], nd, tot, lft))
    for k, v in sorted(kinds.items(), key=lambda kv: -kv[1]):
        print("   %6d words: %s" % (v, k))
    print("--- the words not explained, all %d (function, object, offset, al word -> am word; how they differ):" % len(left_all))
    for n, o, off, x, y in left_all:
        same_hi = (x >> 20) == (y >> 20)
        rot = None
        if (x >> 25) == 0b00000010 and (y >> 25) == 0b00000010:      # data processing immediate: bits 11:8 rotate, 7:0 imm
            rot = "imm8 %02x rot %d -> imm8 %02x rot %d" % (x & 0xFF, (x >> 8) & 0xF, y & 0xFF, (y >> 8) & 0xF)
        print("   %-34s %-34s +%4d  %08x -> %08x  %+d  %s%s" % (n[:34], o[:34], off, x, y, y - x, "bits 31:20 equal; " if same_hi else "", rot or ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
