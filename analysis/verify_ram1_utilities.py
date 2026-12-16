#!/usr/bin/env python3
"""Verify RAM1 audio support, read-only flash geometry and literal boundaries."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, RAM1, RAM2, ALIAS = 0x0C018000, 0x002B0200, 0x002B9B20, 0x1FE00000
# (instruction-alias entry, XIP veneer, direct caller)
VENEERS = (
    (0x002B028C, 0x0C1B5CE0, 0x0C100F04),
    (0x002B0298, 0x0C1B5710, 0x0C100ED2),
    (0x002B084C, 0x0C1B5C70, 0x0C079FCC),
    (0x002B08A8, 0x0C1B5590, 0x0C13DD18),
    (0x002B095C, 0x0C1B5BA0, 0x0C0FD5A8),
    (0x002B0E88, 0x0C1B5F60, 0x0C094970),
    (0x002B28A0, 0x0C1B5F80, 0x0C1038D2),
    (0x002B2960, 0x0C1B65E0, 0x0C103908),
)
WALK_ROOTS = tuple(a + ALIAS for a, _, _ in VENEERS) + (0x200B2A08,)
FATAL_SITES = (0x002B0892, 0x002B0898, 0x002B090C, 0x002B0912, 0x002B098C, 0x002B0992)
# For each half-open file annotation: name and (PC-relative LDR, exact word).
POOLS = (
    (0x002144, 0x002148, "rom-table-fill-selector", ((0x002B028C, 0x2200FF58),)),
    (0x002150, 0x002154, "rom-table-copy-selector", ((0x002B0298, 0x2200FF58),)),
    (0x00274C, 0x002758, "flash-geometry-literals",
     ((0x002B0854, 0x200B96F8), (0x002B0890, 0x200B8674), (0x002B0896, 0x200B8688))),
    (0x0027C8, 0x0027D8, "flash-mapped-alignment-literals",
     ((0x002B08AE, 0x200B96F8), (0x002B08BE, 0x200B86B8),
      (0x002B090A, 0x200B8688), (0x002B0910, 0x200B8674))),
    (0x002848, 0x002854, "flash-info-copy-literals",
     ((0x002B0966, 0x200B96F8), (0x002B098A, 0x200B8674), (0x002B0990, 0x200B8688))),
    (0x002D48, 0x002D4C, "flash-cached-size-literal", ((0x002B0E88, 0x200B96F8),)),
    (0x0047F4, 0x004810, "cp-job-registration-literals",
     ((0x002B28B8, 0x200DE140), (0x002B28E6, 0x200DE13C), (0x002B2904, 0x002B2835),
      (0x002B2906, 0x200B0000), (0x002B2910, 0x002C3C51), (0x002B2912, 0x00200631),
      (0x002B291C, 0x002C3C81))),
    (0x0048B0, 0x0048B8, "cp-job-teardown-literals",
     ((0x002B297A, 0x200DE140), (0x002B29AE, 0x200DE13C))),
    (0x004914, 0x004920, "cp-job-notify-literals",
     ((0x002B2A08, 0x200DE13C), (0x002B2A0E, 0x200102C4), (0x002B2A44, 0x200102E4))),
)
ANNOTATIONS = tuple((a, b, "ram1-" + n) for a, b, n, _ in POOLS) + (
    (0x00A568, 0x00A598, "ram1-flash-alias-base-table"),)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(a):
        if 0x200B0200 <= a < 0x200C8120:
            a -= ALIAS
        if RAM1 <= a < RAM1 + 0xB5A8 - 0x20B0:
            return 0x20B0 + a - RAM1
        if RAM2 <= a < RAM2 + 0x19B88 - 0xB5A8:
            return 0xB5A8 + a - RAM2
        if XIP <= a < XIP + len(image):
            return a - XIP
        raise ValueError(f"Unmapped address {a:#x}")

    def ins(a, m, args=None):
        f = off(a)
        i = next(md.disasm(image[f:f + 4], a, count=1), None)
        need(i and i.mnemonic.split(".")[0] == m, f"{a:#x} {m}")
        if args is not None:
            need(i.op_str == args, f"{a:#x} {args}")
        return i

    def imm(a, m, v):
        op = ins(a, m).operands[-1]
        need(op.type == ARM_OP_IMM and op.imm == v, f"{a:#x} immediate {v:#x}")

    def lit(a, v, p=None):
        op = ins(a, "ldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"{a:#x} PC-relative LDR")
        f = off((a & ~3) + 4 + op.mem.disp)
        need((p is None or f == p) and unpack_from("<I", image, f)[0] == v, f"{a:#x} literal {v:#x}")

    for a, v, caller in VENEERS:
        imm(caller, "bl", v)
        ins(v, "push", "{r0}")
        lit(v + 2, a | 1, off(v + 12))
        ins(v + 4, "mov", "ip, r0")
        ins(v + 6, "pop", "{r0}")
        ins(v + 8, "bx", "ip")
    for a in (0x002C407A, 0x002C40EE):
        imm(a, "bl", 0x002B2A08)

    for a, n in ((0x002B028C, 0x30), (0x002B0298, 0x34)):
        ins(a + 2, "ldr", f"r3, [r3, #{n:#x}]")
        ins(a + 4, "bx", "r3")
    imm(0x0C100EFE, "movs", 120)
    imm(0x0C100F00, "movs", 0)
    imm(0x0C100EC8, "movs", 120)
    ins(0x0C100ECE, "mov", "r1, fp")
    ins(0x0C100ED0, "mov", "r0, sl")

    # Read-only NOR geometry: 4 * (id + 8 * id) = 36 bytes per entry.
    ins(0x002B0856, "add", "ip, r0, r0, lsl #3")
    ins(0x002B0862, "add", "ip, r4, ip, lsl #2")
    ins(0x002B086A, "ldr", "r6, [ip, #0x18]")
    imm(0x002B0872, "mov", 0x8000)
    imm(0x002B087A, "mov", 0x1000)
    ins(0x002B0888, "ldr", "r3, [r4, #0x1c]")
    ins(0x002B0E92, "ldr", "r0, [r0, #0x18]")
    imm(0x002B097A, "cmp", 18)
    imm(0x002B0982, "bl", 0x002B0298)
    ins(0x002B08C4, "add", "ip, r4, r0, lsl #4")
    ins(0x002B08C8, "add", "lr, lr, r0, lsl #4")
    ins(0x002B08CC, "ldr", "r0, [ip], #4")
    imm(0x002B08D2, "bhi", 0x002B08DC)
    imm(0x002B08DA, "bhi", 0x002B08E4)
    for a, v in ((0x002B08E8, 0x7F80), (0x002B08EC, 0x7F),
                 (0x002B08F6, 0xFF0), (0x002B08FA, 0xF)):
        imm(a, "bic", v)
    need(off(0x200B86B8) == 0x00A568 and unpack_from("<12I", image, 0x00A568) == (
        0x2C000000, 0x0C000000, 0x28000000, 0x08000000,
        0x34000000, 0x14000000, 0x30000000, 0x10000000,
        0x26000000, 0x06000000, 0x22000000, 0x02000000), "three four-base mapping rows")

    # The six diagnostics use the same terminal routine proven by verify_cp0_tail.
    for a in FATAL_SITES:
        imm(a, "bl", 0x002B4A48)
    imm(0x002B4A96, "bl", 0x002B547C)
    imm(0x002B55C8, "b", 0x002B55C8)

    imm(0x002B28A0, "cmp", 8)
    imm(0x002B28CE, "mov", 1)
    ins(0x002B28D2, "strb", "sb, [r5, r0]")
    for i, v in enumerate((4, 8, 0xC, 0x10)):
        a = 0x002B28D6 + 4 * i
        ins(a, "ldr", f"r2, [r1, #{v if v < 10 else hex(v)}]")
        ins(a + 2, "str", f"r2, [r3, #{v if v < 10 else hex(v)}]")
    imm(0x002B28F2, "movs", 2)
    ins(0x002B28F8, "strb", "r3, [r5, r4, lsl #2]")
    imm(0x002B2990, "movs", 3)
    ins(0x002B2992, "strd", "r2, r2, [r3, #4]")
    ins(0x002B2996, "str", "r2, [r3, #0xc]")
    imm(0x002B299C, "add", 0xB4)
    imm(0x002B29A2, "adds", 0x14)
    imm(0x002B29A4, "subs", 1)
    imm(0x002B29A6, "cmp", 1)
    imm(0x002B29A8, "bls", 0x002B29B4)
    ins(0x002B29BE, "strb", "r8, [r7, r4]")
    imm(0x002B2A12, "cmp", 5)
    ins(0x002B2A46, "strb", "r2, [r1, #1]!")
    imm(0x002B2A4E, "bl", 0x002B7860)

    for a, b, _, refs in POOLS:
        need(b - a == 4 * len(refs), "exact literal span width")
        for i, (src, v) in enumerate(refs):
            lit(src, v, a + 4 * i)
    prev = 0
    for a, b, _ in ANNOTATIONS:
        need(prev <= a < b, "ordered non-overlapping annotations")
        prev = b
    need(sum(b - a for a, b, _ in ANNOTATIONS) == 148, "typed byte total")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
    print("OK: 9 RAM1 roots, 6 terminal callsites and 148 typed bytes in 10 spans")
