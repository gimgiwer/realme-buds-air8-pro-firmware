#!/usr/bin/env python3
"""Read-only validation of additional slot-0 roots and one bounded Thumb switch."""
import argparse
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH, CP = 0x0C018000, 0x2C018000, 0x00200B80
RAM2 = 0x200C8180 - 0x23E104

# Remove 0x00205678, which is an interior instruction, and keep the two other old roots.
WALK_ROOTS = (
    0x00200B84, 0x00205670, 0x002056F0, 0x00205730, 0x002070C4, 0x002071C4,
    0x0020722C, 0x002075B8, 0x00207638, 0x00207644, 0x00207668, 0x0020766C,
    0x00207674, 0x0020768C, 0x00207690, 0x00207694, 0x00207698, 0x0020771C,
    0x00208B6C, 0x00208D1C, 0x0020912C, 0x00209138, 0x00209248, 0x002092C0,
    0x00209460, 0x00209684,
)
# These file intervals are data, not candidate Thumb instructions.
ANNOTATIONS = [
    (0x02557A, 0x025582, "elevoc-enn-storage-kind-tbh"),
    (0x2065D4, 0x2065DC, "elevoc-ecns-plugin-descriptor"),
    (0x207300, 0x20730C, "elevoc-enn-conv1-record"),
    (0x20737C, 0x207388, "elevoc-enn-gru-record"),
    (0x207408, 0x207414, "elevoc-enn-reshape-record"),
    (0x207438, 0x207444, "elevoc-enn-vmul-record"),
    (0x24252C, 0x24253C, "elevoc-enn-op-registration-list"),
    (0x242D88, 0x242DA8, "elevoc-ecns-plugin-vtable"),
]


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(hashlib.sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    table = struct.unpack_from("<52I", image, 0x1C1414)
    t0, t1, d0, d1 = (table[n] - FLASH for n in (26, 39, 0, 13))
    need((t0, t1, d0, d1) == (0x1DCA8, 0x2B3B8, 0x42180, 0x509F8), "slot 0 layout")

    def off(a):
        if CP <= a < CP + t1 - t0:
            return t0 + a - CP
        if XIP <= a < XIP + len(image):
            return a - XIP
        if 0x002B0200 <= a < 0x002B96F8:
            return a - 0x002B0200 + 0x20B0
        raise ValueError(f"Unmapped code address {a:#x}")

    def ins(a, mnemonic, args=None):
        p = off(a)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i is not None and i.mnemonic.split(".")[0] == mnemonic, f"{a:#x} {mnemonic}")
        if args is not None:
            need(i.op_str == args, f"{a:#x} operands: {i.op_str}")
        return i

    def imm(a, mn, expected):
        op = ins(a, mn).operands[-1]
        need(op.type == ARM_OP_IMM and op.imm == expected, f"{a:#x} immediate {expected:#x}")

    def literal(a, expected):
        m = ins(a, "ldr").operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x} literal load")
        p = off((a & ~3) + 4 + m.mem.disp)
        need(struct.unpack_from("<I", image, p)[0] == expected, f"{a:#x} literal {expected:#x}")

    def words(p, values):
        need(struct.unpack_from(f"<{len(values)}I", image, p) == values, f"words at {p:#x}")

    # Main call initialization selects the ECNS plugin descriptor and RAM vtable.
    imm(0x002B2E6A, "bl", 0x002B7980)
    literal(0x002B7982, 0x0C104FE9)
    literal(0x0C104FE8, 0x200CCE04)
    ins(0x0C104FEC, "ldr", "r3, [r3, #0x14]")
    ins(0x0C104FF0, "blx", "r3")
    literal(0x0C104FFC, 0x2C21E5D4)
    words(0x2065D4, (0x200CCE04, 0x200CC5B8))
    need(RAM2 + 0x242D88 == 0x200CCE04, "vtable load address")
    words(0x242D88, (0x20771D, 0x207669, 0x207699, 0x207695,
                    0x207691, 0x20766D, 0x20768D, 0x207675))
    ins(0x002B2D22, "ldr", "r3, [sl]")
    ins(0x002B2D28, "blx", "r3")
    ins(0x002B2F88, "ldr", "r4, [r4, #8]")
    ins(0x002B2F8A, "blx", "r4")
    ins(0x002B2ED4, "ldr", "sl, [r2, #0x10]")
    ins(0x002B2EDE, "blx", "sl")
    ins(0x002B2FA0, "ldr", "r3, [r3, #0x1c]")
    ins(0x002B2FA2, "blx", "r3")
    imm(0x00207668, "movs", 0)
    ins(0x0020766A, "bx", "lr")

    # Four typed operator registrations and the per-instance run pointer assignments.
    imm(0x002B2C7A, "bl", 0x00207638)
    imm(0x00207638, "movs", 4)
    literal(0x0020763A, 0x200CC5A8)
    need(RAM2 + 0x24252C == 0x200CC5A8, "registration list load address")
    literal(0x0020E0F2, 0x0C108BE1)
    words(0x24252C, (0x2C21F300, 0x2C21F408, 0x2C21F37C, 0x2C21F438))
    for f, ident, init, name, load, store, run in (
        (0x207300, 2, 0x208B6D, b"CONV1", 0x208B6E, 0x208B78, 0x208D1D),
        (0x207408, 0x105, 0x20912D, b"RESHAPE", 0x20912C, 0x20912E, 0x209139),
        (0x20737C, 0x0D, 0x209249, b"GRU", 0x20924A, 0x209254, 0x2092C1),
        (0x207438, 0x10A, 0x209685, b"VMUL", 0x209688, 0x209694, 0x209461),
    ):
        kind, ctor, text = struct.unpack_from("<3I", image, f)
        need((kind, ctor) == (ident, init) and image.startswith(name + b"\0", text - FLASH),
             f"operator descriptor {f:#x}")
        literal(load, run)
        ins(store, "str", "r3, [r1, #0x44]")
    ins(0x0C108C20, "stm", "r3, {r0, r1, r2}")
    imm(0x0020857A, "bl", 0x0020E250)
    literal(0x0020E252, 0x0C108D0D)
    ins(0x0C108D3E, "ldr", "r3, [r4, #4]")
    ins(0x0C108D44, "bx", "r3")
    ins(0x0020887E, "ldr", "r3, [r5, #0x44]")
    ins(0x00208882, "blx", "r3")
    ins(0x002088D2, "ldr", "r3, [r5, #0x44]")
    ins(0x002088D6, "blx", "r3")

    # Module callback tables and model provider (only references, no model contents).
    words(0x4FF4C, (0x205671, 0x205731, 0x2056F1))
    words(0x50290, (0x2070C5, 0x20722D, 0x2071C5))
    ins(0x00205670, "push")
    ins(0x00205678, "add", "r1, sp, #4")
    literal(0x0020568A, 0x2001E0CC)
    ins(0x00205690, "str", "r3, [r0]")
    literal(0x002070E8, 0x2001E410)
    ins(0x002070EA, "str", "r3, [r0]")
    imm(0x0020719E, "bl", 0x00205808)
    imm(0x00205812, "bl", 0x0020E1F0)
    literal(0x0020E1F2, 0x0C108B09)
    imm(0x002B2C8A, "bl", 0x00207644)
    literal(0x00207646, 0x002075B9)
    imm(0x00207648, "bl", 0x0020E180)
    literal(0x0020E182, 0x0C108AE5)
    ins(0x0C108AEC, "str", "r3, [r2]")
    ins(0x0C108B18, "blx", "r3")

    # Only the proved four table entries; next byte is executable fallthrough target.
    imm(0x00208448, "cmp", 3)
    imm(0x0020844A, "bhi", 0x0020870E)
    ins(0x0020844E, "tbh", "[pc, r0, lsl #1]")
    p = off(0x00208452)
    need(p == 0x02557A, "CP0 switch table file offset")
    entries = struct.unpack_from("<4H", image, p)
    need(entries == (0xF, 0x148, 4, 0x136), "CP0 table")
    for entry, first in zip(entries, ("adds", "ldr", "lsr", "lsr")):
        ins(0x00208452 + 2 * entry, first)

    for root in WALK_ROOTS:
        need(off(root) in range(t0, t1) and not (root & 1), f"root range {root:#x}")
    prior = 0
    for start, end, name in ANNOTATIONS:
        need(prior <= start < end <= len(image), f"annotation {name}")
        prior = end
    print(f"OK: {len(WALK_ROOTS)} slot-0 roots, 4 ENN operators, and one 4-entry TBH table")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
