#!/usr/bin/env python3
"""
Read-only check: compare the CONFIG_MODVERSIONS CRCs recorded in each built
.ko's __versions section against the CRCs the running GKI kernel exports,
as declared in android/abi_gki_aarch64.xml of the exact source tree.

Nothing is modified. Exits non-zero if any core-kernel symbol a module
imports has a CRC different from the declared one — i.e. the module would
be rejected by (or, worse, be ABI-incompatible with) the running kernel.

Symbols not in the XML must be exported by one of the other modules
checked together (cfg80211 -> mac80211 -> 8188eu); otherwise the kernel
(TRIM_UNUSED_KSYMS=y, KMI list only) would refuse the module with
"Unknown symbol", so that is reported as an error too.

Usage: check_modversions.py <abi_xml_dir> <module.ko> [...]
"""
import re
import struct
import sys
from pathlib import Path

CRC_RE = re.compile(r"<elf-symbol name='([^']+)'[^>]*\bcrc='0x([0-9a-fA-F]+)'")


def sections(data):
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    hdr = lambda i: struct.unpack_from("<IIQQQQ", data, e_shoff + i * e_shentsize)
    _, _, _, _, so, ss = hdr(e_shstrndx)
    strtab = data[so:so + ss]
    for i in range(e_shnum):
        n, _, _, _, off, size = hdr(i)
        yield strtab[n:strtab.find(b"\0", n)].decode(), off, size


def versions(path):
    data = path.read_bytes()
    for name, off, size in sections(data):
        if name == "__versions":
            for i in range(size // 64):
                b = off + i * 64
                crc = struct.unpack_from("<Q", data, b)[0] & 0xFFFFFFFF
                sym = data[b + 8:b + 64].split(b"\0")[0].decode()
                yield sym, crc


def exports(path):
    """Symbol names a .ko exports (its __ksymtab_<name> symbols)."""
    data = path.read_bytes()
    secs = {n: (o, sz) for n, o, sz in sections(data)}
    if ".symtab" not in secs or ".strtab" not in secs:
        return set()
    so, ss = secs[".symtab"]
    to, _ = secs[".strtab"]
    out = set()
    for i in range(ss // 24):
        nm = struct.unpack_from("<I", data, so + i * 24)[0]
        name = data[to + nm:data.find(b"\0", to + nm)].decode(errors="replace")
        if name.startswith("__ksymtab_"):
            out.add(name[len("__ksymtab_"):])
    return out


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    xml = Path(sys.argv[1]) / "abi_gki_aarch64.xml"
    table = {m.group(1): int(m.group(2), 16) for m in CRC_RE.finditer(xml.read_text(errors="replace"))}
    print(f"[*] {len(table)} declared core CRCs from {xml}")
    bad = 0
    kos = list(map(Path, sys.argv[2:]))
    provided = set().union(*(exports(k) for k in kos))
    print(f"[*] {len(provided)} symbols exported by the modules themselves")
    for ko in kos:
        ok = other = 0
        for sym, crc in versions(ko):
            if sym in table:
                if table[sym] == crc:
                    ok += 1
                else:
                    bad += 1
                    print(f"  MISMATCH {ko.name}: {sym} built=0x{crc:08x} kernel=0x{table[sym]:08x}")
            elif sym in provided:
                other += 1
            else:
                bad += 1
                print(f"  UNRESOLVED {ko.name}: {sym} (not exported by the GKI kernel nor by our modules)")
        print(f"[*] {ko.name}: {ok} core CRCs match, {other} non-core symbols (built together)")
    if bad:
        sys.exit(f"[!] {bad} problem(s) — module would not load cleanly on the running kernel")
    print("[*] all core CRCs match the running kernel and every import resolves — no patching needed")


if __name__ == "__main__":
    main()
