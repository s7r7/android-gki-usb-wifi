#!/usr/bin/env python3
"""
Read-only check: compare the CONFIG_MODVERSIONS CRCs recorded in each built
.ko's __versions section against the CRCs the running GKI kernel exports,
as declared in android/abi_gki_aarch64.xml of the exact source tree.

Nothing is modified. Exits non-zero if any core-kernel symbol a module
imports has a CRC different from the declared one — i.e. the module would
be rejected by (or, worse, be ABI-incompatible with) the running kernel.

Symbols not in the XML (e.g. cfg80211 -> mac80211 -> 8188eu, all built
together in the same job) are only listed, not judged.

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


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    xml = Path(sys.argv[1]) / "abi_gki_aarch64.xml"
    table = {m.group(1): int(m.group(2), 16) for m in CRC_RE.finditer(xml.read_text(errors="replace"))}
    print(f"[*] {len(table)} declared core CRCs from {xml}")
    bad = 0
    for ko in map(Path, sys.argv[2:]):
        ok = other = 0
        for sym, crc in versions(ko):
            if sym in table:
                if table[sym] == crc:
                    ok += 1
                else:
                    bad += 1
                    print(f"  MISMATCH {ko.name}: {sym} built=0x{crc:08x} kernel=0x{table[sym]:08x}")
            else:
                other += 1
        print(f"[*] {ko.name}: {ok} core CRCs match, {other} non-core symbols (built together)")
    if bad:
        sys.exit(f"[!] {bad} core CRC mismatch(es) — module would not match the running kernel")
    print("[*] all core CRCs match the running kernel — no patching needed")


if __name__ == "__main__":
    main()
