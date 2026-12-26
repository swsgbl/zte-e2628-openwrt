#!/usr/bin/env python3
"""Do the held iwlwav modules get every symbol they need? (review 14, suggestion 10, 2026-12-23)
usage: check-undef-20261223.py <nm> <objdump> <vmlinux.debug> <module loaded before the driver>... -- <module to check>...
Prints, per module to check, how many symbols it needs and how many of them nobody exports, with their
names; exit 1 when any is missing. An export is the kernel's __ksymtab_* label or a name in a module's
section __ksymtab_strings (the tree has no MODVERSIONS). A module's own exports do not count for itself.
Reads the files only. --selftest checks the reading of an objdump listing (2026-12-24)."""
import re
import subprocess
import sys


def run(*cmd):
    return subprocess.run(list(cmd), capture_output=True, text=True, check=True).stdout


def kernel_exports(nm, vmlinux):
    out = set()
    for line in run(nm, vmlinux).splitlines():
        m = re.match(r"^[0-9a-f]*\s+[rRaA]\s+__ksymtab_(?:gpl_)?(\S+)$", line)
        if m:
            out.add(m.group(1))
    return out


def dump_bytes(out):
    """The bytes of an `objdump -s` listing: per line an address, then groups of two to eight hex digits
    separated by single spaces, then at least two spaces and the ASCII column. The last group of a line may
    be short (one to three bytes). The first version (2026-12-23) took full groups only and so cut the end of
    the last name of a section: on 2026-12-24 21:52 it reported nf_defrag_ipv4_disable as missing for
    nft_tproxy.ko although nf_defrag_ipv4.ko exports it. (--selftest runs that listing.)"""
    data = bytearray()
    for line in out.splitlines():
        m = re.match(r"^\s*[0-9a-f]{4,16}\s+((?:[0-9a-f]{2,8}(?: |$))+)", line)
        if m:
            data.extend(bytes.fromhex(m.group(1).replace(" ", "")))
    return bytes(data)


def names(out):
    return set(s.decode("ascii", "replace") for s in dump_bytes(out).split(b"\0") if s)


def module_exports(objdump, path):
    try:
        out = run(objdump, "-s", "-j", "__ksymtab_strings", path)
    except subprocess.CalledProcessError:
        return set()
    return names(out)


# the listing of nf_defrag_ipv4.ko of image 20261224am: the second name ends three bytes into its last line
SAMPLE = "\n".join([
    "Contents of section __ksymtab_strings:",
    "",
    " 0000 6e665f64 65667261 675f6970 76345f65  nf_defrag_ipv4_e",
    " 0010 6e61626c 6500006e 665f6465 66726167  nable..nf_defrag",
    " 0020 5f697076 345f6469 7361626c 650000    _ipv4_disable.. ",
    "",
])
# (2026-12-24 23:58, review 23, suggestion 9) two more listings: the last group of the last line holds one
# byte, and the section ends with bytes that are all zero - the first version of the reader made
# 'CRYPTO_INTERNA' out of compat.ko's last name (a two-byte tail) and 'wiphy_locked_debugfs_writ' out of
# cfg80211.ko's, losing the real name each time (compared by hand on 2026-12-24 23:57)
SAMPLE_ONE_BYTE_TAIL = "\n".join(["Contents of section __ksymtab_strings:", "", " 0000 61620063 646500                 ab.cde.", ""])
SAMPLE_NUL_TAIL = "\n".join(["Contents of section __ksymtab_strings:", "", " 0000 78790000 00000000                 xy......", ""])


def selftest():
    cases = [("nf_defrag_ipv4.ko's listing", SAMPLE, {"nf_defrag_ipv4_enable", "nf_defrag_ipv4_disable"}),
             ("a one-byte last group", SAMPLE_ONE_BYTE_TAIL, {"ab", "cde"}),
             ("a tail of zero bytes", SAMPLE_NUL_TAIL, {"xy"})]
    rc = 0
    for label, listing, want in cases:
        got = names(listing)
        ok = got == want
        rc |= 0 if ok else 1
        print("selftest: %s - %s (%d names: %s)" % (label, "ok" if ok else "FAILED", len(got), " ".join(sorted(got))))
    return rc


def undefined(nm, path):
    return set(l.split()[-1] for l in run(nm, "-u", path).splitlines() if l.strip())


def main():
    args = sys.argv[1:]
    if args == ["--selftest"]:
        return selftest()
    if "--" not in args or args.index("--") < 4:
        sys.exit(__doc__)
    k = args.index("--")
    nm, objdump, vmlinux = args[0:3]
    before, check = args[3:k], args[k + 1:]
    if not check:
        sys.exit(__doc__)
    have = kernel_exports(nm, vmlinux)
    print("kernel exports: %d names" % len(have))
    exp = {}
    for p in before:
        exp[p] = module_exports(objdump, p)
        print("exports of %s: %d names" % (p.rsplit("/", 2)[-2] + "/" + p.rsplit("/", 1)[-1], len(exp[p])))
    rc = 0
    for p in check:
        need = undefined(nm, p)
        own = module_exports(objdump, p)
        avail = set(have)
        for q in before:
            if q != p:
                avail |= exp[q]
        missing = sorted(need - avail)
        name = p.rsplit("/", 1)[-1]
        print("%s: %d symbols needed, %d not exported by the kernel or the modules loaded before it" % (name, len(need), len(missing)))
        for s in missing[:40]:
            print("    missing: %s" % s)
        if missing:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
