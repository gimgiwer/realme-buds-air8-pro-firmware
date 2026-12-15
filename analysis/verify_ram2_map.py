#!/usr/bin/env python3
"""Verify ordinary utility entries and typed data in Main RAM2 (Capstone 5)."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory

XIP, LOAD, ALIAS_DELTA = 0x0C018000, 0x200B9B20, 0x1FE00000
RAM2_FILE, LO, HI = 0xB5A8, 0xE8A8, 0x12DC0

# (sample direct call, XIP veneer, odd instruction alias)
VENEERS = (
    (0x0C093ACA, 0x0C1B53C0, 0x002BD679),
    (0x0C08D7DC, 0x0C1B54A0, 0x002BD949),
    (0x0C1B3D24, 0x0C1B5860, 0x002C056D),
    (0x0C0E7914, 0x0C1B5910, 0x002BD97D),
    (0x0C0E9F9A, 0x0C1B5940, 0x002BD809),
    (0x0C150CE6, 0x0C1B5A50, 0x002BD8EB),
    (0x0C07589C, 0x0C1B5B60, 0x002BD935),
    (0x0C078FDC, 0x0C1B5B70, 0x002BD9B7),
    (0x0C0E6FAC, 0x0C1B5D00, 0x002BD91B),
    (0x0C1B2EAE, 0x0C1B5DA0, 0x002C0A89),
    (0x0C093ECC, 0x0C1B6040, 0x002C0575),
    (0x0C0F177A, 0x0C1B6240, 0x002BD9C7),
    (0x0C093400, 0x0C1B6260, 0x002BD56D),
    (0x0C174F4E, 0x0C1B6270, 0x002BD8FD),
    (0x0C1B2EC8, 0x0C1B63D0, 0x002C0679),
    (0x0C1B2F00, 0x0C1B6420, 0x002C08F9),
    (0x0C173E9C, 0x0C1B6570, 0x002BD959),
)

CALLBACKS = (0x002BCFBB, 0x002BD883, 0x002BFDFF, 0x002BFE79)
ROOTS = tuple((v & ~1) + ALIAS_DELTA for v in (*(row[2] for row in VENEERS), *CALLBACKS))

# Keys are PC load sites in the load view used by the existing Thumb walker.
DISPATCH = {0x200BD35C: (0x00EDE8, 22), 0x200BFFC6: (0x011A54, 33)}

# Half-open unpacked ranges; consumer checks are performed below.
DATA = (
    (0x00ECA8, 0x00ECC8, "ram2-format-output-literals"),
    (0x00EDE8, 0x00EE40, "ram2-format-output-dispatch"),
    (0x00F020, 0x00F024, "ram2-format-wrapper-literal"),
    (0x00F2E0, 0x00F2E8, "ram2-format-input-wrapper-literals"),
    (0x00F410, 0x00F414, "ram2-duplicate-string-literal"),
    (0x011A54, 0x011AD8, "ram2-format-input-dispatch"),
    (0x011BEC, 0x011BFC, "ram2-format-input-literals"),
    (0x012044, 0x01204C, "ram2-sqrt-wrapper-literals"),
    (0x012328, 0x01237C, "ram2-cosine-kernel-constants"),
    (0x0124D8, 0x01250C, "ram2-sine-kernel-constants"),
)

OUTPUT_WORDS = (
    0x2BD3B9, 0x2BD3CD, 0x2BD349, 0x2BD349, 0x2BD349, 0x2BD349, 0x2BD3CD,
    0x2BD349, 0x2BD349, 0x2BD349, 0x2BD349, 0x2BD4D9, 0x2BD3FD, 0x2BD4BB,
    0x2BD349, 0x2BD349, 0x2BD4FB, 0x2BD349, 0x2BD3FD, 0x2BD349, 0x2BD349, 0x2BD4C3,
)
INPUT_WORDS = (
    0x2c007f, 0x2bffa5, 0x2bffa5, 0x2c00dd, 0x2bffa5, 0x2bffa5, 0x2bffa5,
    0x2bffa5, 0x2bffa5, 0x2bffa5, 0x2bffa5, 0x2c00f3, 0x2c00c9, 0x2c0057,
    0x2c0057, 0x2c0057, 0x2bffa5, 0x2c00cd, 0x2bffa5, 0x2bffa5, 0x2bffa5,
    0x2bffa5, 0x2c0103, 0x2c00d5, 0x2c0077, 0x2bffa5, 0x2bffa5, 0x2c00ff,
    0x2bffa5, 0x2c00c9, 0x2bffa5, 0x2bffa5, 0x2c007f,
)


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("expected unpacked 1.1.0.90 image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def check(value, expected, what):
        if value != expected:
            raise ValueError(f"{what}: {value!r} != {expected!r}")

    def off(addr):
        if addr >= XIP:
            return addr-XIP
        return addr-(LOAD-ALIAS_DELTA)+RAM2_FILE

    def at(addr):
        p = off(addr)
        return next(md.disasm(image[p:p+4], addr, count=1))

    def code(addr, expected):
        value = bytes.fromhex(expected)
        p = off(addr)
        check(image[p:p+len(value)], value, f"Thumb bytes at {addr:#x}")

    def bl(addr, target):
        i = at(addr)
        check((i.mnemonic, i.op_str), ("bl", f"#{target:#x}"), f"BL {addr:#x}")

    def pcref(addr, op):
        i = at(addr)
        check(i.mnemonic.split(".")[0], op, f"literal operation {addr:#x}")
        delta = int(i.op_str.split("[pc, #")[1].rstrip("]"), 0)
        return ((addr+4) & ~3)+delta

    def literal(addr, val):
        loc = pcref(addr, "ldr")
        check(unpack_from("<I", image, off(loc))[0], val, f"literal value {addr:#x}")
        return loc

    check(next(r for r in inventory(image) if r[2] == "Main RAM2"),
          (RAM2_FILE, 0x019B88, "Main RAM2", LOAD), "RAM2 mapping")
    for caller, veneer, raw in VENEERS:
        bl(caller, veneer)
        code(veneer, "01b4 0248 8446 01bc 6047 00bf")
        check(literal(veneer+2, raw), veneer+12, "veneer pool position")

    # Representative helper behavior; labels are inferred from operations.
    code(0x002C056C, "bbfe 400a 7047")  # vrintm.f32, bx lr
    bl(0x002C057E, 0x002C05C4)
    code(0x002C05C4, "b1ee c00a 7047")  # vsqrt.f32, bx lr
    check(at(0x002BD94A).op_str, "r2, [r1], #1", "copy source")
    check(at(0x002BD94E).op_str, "r2, [r3], #1", "copy destination")
    check(at(0x002BD8F0).op_str, "r0, r3", "end-address-return copy")
    check(at(0x002BD9C2).op_str, "r0, #1", "length excludes NUL")

    # Bounded absolute-pointer tables, with real ordinary formatting callers.
    bl(0x002BD58A, 0x002BCFE0)
    bl(0x002BD218, 0x002BD320)
    bl(0x002BD848, 0x002BFEB4)
    code(0x002BD352, "a7f1 6303 152b f6d8 01a1 51f8 23f0")
    code(0x002BFFBC, "a3f1 5802 202a efd8 01a1 51f8 22f0")
    for branch, (offset, n), words in zip(DISPATCH, DISPATCH.values(), (OUTPUT_WORDS, INPUT_WORDS)):
        addr = branch-ALIAS_DELTA
        check(at(addr).op_str.split(", ")[0], "pc", "PC load")
        adr = at(addr-2)
        delta = int(adr.op_str.split("#")[1], 0)
        check(off(((adr.address+4) & ~3)+delta), offset, "table base")
        check(unpack_from("<"+str(n)+"I", image, offset), words, "table words")
        check(all((p & 1) and LO <= off(p & ~1) < HI for p in words),
              True, "Thumb targets in gap")

    # Four traced indirect entries, which are distinct from jump-table arms.
    literal(0x002BD216, CALLBACKS[0])
    code(0x002BD32E, "9a46")
    check((at(0x002BD526).mnemonic, at(0x002BD526).op_str), ("blx", "sl"), "format output callback")
    literal(0x002BD826, CALLBACKS[1])
    code(0x002BD82C, "0d93")
    code(0x002BD882, "0020 7047")  # callback: return zero
    literal(0x002BFED6, CALLBACKS[2])
    literal(0x002BFEDA, CALLBACKS[3])
    code(0x002BFED6, "a449 a091 a449 a191")
    code(0x002BFF16, "a19b 2146 3046 9847")

    # Verify PC-relative load coverage. For ADR pairs, the following LDRD
    # supplies both words; for VLDR double the read also spans eight bytes.
    proven = set()

    def cover(start, width):
        proven.update(range(off(start), off(start)+width))

    for v in (0x2BCFF8, 0x2BD036, 0x2BD040, 0x2BD062, 0x2BD17E, 0x2BD18C,
              0x2BD216, 0x2BD156, 0x2BD56E, 0x2BD826, 0x2BD83A, 0x2BD97C,
              0x2BFEC6, 0x2BFED6, 0x2BFEDA, 0x2BFEC8, 0x2C0582, 0x2C071C,
              0x2C0764, 0x2C07EE, 0x2C07F8, 0x2C0880, 0x2C09A0):
        cover(pcref(v, "ldr"), 4)
    cover(pcref(0x2C0596, "vldr"), 4)
    cover(pcref(0x2C0878, "vldr"), 8)
    cover(pcref(0x2C0892, "vldr"), 8)
    for v in (0x2C06B2, 0x2C06BC, 0x2C06CE, 0x2C06E0, 0x2C06F2, 0x2C0704,
              0x2C094A, 0x2C0954, 0x2C0966, 0x2C0978, 0x2C098A, 0x2C0A1A):
        i = at(v)
        check(i.mnemonic, "adr", "constant address")
        j = at(v+i.size)
        check((j.mnemonic, j.op_str), ("ldrd", "r2, r3, [r3]"), "coefficient load pair")
        cover(((v+4) & ~3)+int(i.op_str.split("#")[1], 0), 8)
    for start, n in DISPATCH.values():
        proven.update(range(start, start+4*n))
    assigned = {p for start, end, _ in DATA for p in range(start, end)}
    check(proven, assigned, "complete data evidence")
    check(len(assigned), sum(b-a for a,b,_ in DATA), "disjoint data spans")
    check(min(assigned) >= LO and max(assigned) < HI, True, "data within gap")
    check(len(ROOTS), len(set(ROOTS)), "distinct roots")
    for root in ROOTS:
        p = off(root-ALIAS_DELTA)
        check(LO <= p < HI and p not in assigned, True, "entry not data")
        check(at(root-ALIAS_DELTA).size in (2,4), True, "decodable first instruction")
    print(f"OK: {len(ROOTS)} roots, {len(DATA)} data spans/{len(assigned)} bytes, "
          "22+33 verified dispatch words")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
