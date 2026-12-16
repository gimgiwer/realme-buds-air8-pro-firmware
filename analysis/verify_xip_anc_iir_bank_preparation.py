#!/usr/bin/env python3
"""Verify local ANC IIR pending pairs, working bank capacities and padding."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
IDENTITY = (0x08000000, 0, 0, 0x08000000, 0, 0)
OFFSETS = (0, 0x2A8, 0x550, 0x7F8)
CAPACITIES = (5, 8, 8, 5)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def prepare(word, flag, sections, cap):
    return word, flag if sections else 1, cap, sections[:cap] + [IDENTITY] * max(0, cap - len(sections))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected):
        off = pc - XIP
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * len(expected)], pc, count=len(expected)))
        need(got == expected, f"instruction block {pc:#x}")

    def literal(pc, expected, off, value):
        ops(pc, expected)
        ins = next(cs.disasm(data[pc - XIP:pc - XIP + 4], pc, count=1))
        ref = ins.operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    ops(0x0C0AD29C, "movw r3, #0xc65d", "cmp r0, r3", "beq #0xc0ad2d8")
    literal(0x0C0AD2D8, "ldr r6, [pc, #0x88]", 0x095364, 0x200CE300)
    ops(0x0C0F824E, "bl #0xc0f9988", "ldrd r8, sl, [sp]", "mov r1, r5",
        "add r0, sp, #0x1c", "ldr.w sb, [sp, #0x10]", "bl #0xc0f9988",
        "ldr r7, [sp, #0x2c]", "ldr r6, [sp, #0x1c]", "cmp r7, sb", "ldr r5, [sp, #0x20]",
        "beq #0xc0f8286", "cmp.w sb, #0xff", "beq #0xc0f833c",
        "cmp r7, #0xff", "bne #0xc0f8302")
    ops(0x0C0F8286, "cmp r6, r8", "beq #0xc0f82a6", "cmp.w r8, #0xff",
        "beq.w #0xc0f83aa", "cmp r6, #0xff", "bne #0xc0f82d6")
    ops(0x0C0F82A6, "cmp r5, sl", "beq #0xc0f82e8", "cmp.w sl, #0xff",
        "beq #0xc0f836e", "cmp r5, #0xff", "bne #0xc0f82ee")
    ops(0x0C0F8304, "movs r2, #4", "ldr r0, [r3]", "uxtb r1, r7", "movs r3, #1",
        "bl #0xc0ad284", "b #0xc0f8286")
    ops(0x0C0F82D8, "uxtb r1, r6", "ldr r0, [r3]", "movs r3, #1", "mov r2, r3",
        "bl #0xc0ad284")
    ops(0x0C0F82EE, "movs r3, #1", "movs r2, #0xa", "ldr r1, [pc, #0xe4]", "ldr r0, [r1]",
        "uxtb r1, r5", "add sp, #0x38", "pop.w {r4, r5, r6, r7, r8, sb, sl, lr}",
        "b.w #0xc0ad284")

    for pc, op in (
        (0x0C0B0BEE, "ands r3, r1, #1"), (0x0C0B0C04, "ands r6, r4, #2"),
        (0x0C0B0C14, "ands r8, r4, #4"), (0x0C0B0C24, "ands r2, r4, #8"),
    ):
        ops(pc, op)
    literal(0x0C0B0C78, "ldr r3, [pc, #0x1c8]", 0x098E44, 0x200DA2DC)
    ops(0x0C0B0C7A, "mov.w r2, #0x154", "mov r1, r5", "mov r0, r3")
    ops(0x0C0B0C8A, "bl #0xc1b5710")
    literal(0x0C0B0DAA, "ldr r3, [pc, #0x98]", 0x098E44, 0x200DA2DC)
    ops(0x0C0B0DB0, "mov.w r2, #0x154", "add.w r1, r5, #0x2a8", "add.w r0, r3, #0x2a8")
    ops(0x0C0B0DC4, "bl #0xc1b5710")
    literal(0x0C0B0CA2, "ldr.w r8, [pc, #0x1a0]", 0x098E44, 0x200DA2DC)
    ops(0x0C0B0CA6, "mov.w r2, #0x154", "orr r7, r7, #4", "add.w r1, r5, #0x550",
        "add.w r0, r8, #0x550", "str.w r7, [sb]", "bl #0xc1b5710")
    ops(0x0C0B0CDE, "add.w r1, r5, #0x7f8")
    literal(0x0C0B0CE2, "ldr r5, [pc, #0x160]", 0x098E44, 0x200DA2DC)
    ops(0x0C0B0CE4, "mov.w r2, #0x154", "orr r6, r6, #8", "add.w r0, r5, #0x7f8",
        "str.w r6, [r8]", "bl #0xc1b5710")

    ops(0x0C0B0D08, "ands r5, r4, #5", "beq #0xc0b0d40", "ldrb.w r3, [fp]",
        "and r2, r3, #0xff", "cmp r3, #0", "bne #0xc0b0e04")
    ops(0x0C0B0D40, "ands r4, r4, #0xa", "beq #0xc0b0d78", "ldrb.w r3, [sl]",
        "and r2, r3, #0xff", "cmp r3, #0", "bne #0xc0b0dfc")
    for pc, reg, disp, off, v in (
        (0x0C0B0D22, 1, 0x120, 0x098E44, 0x200DA2DC),
        (0x0C0B0D2A, 0, 0x12C, 0x098E58, 0x200D983C),
        (0x0C0B0D38, 1, 0x120, 0x098E5C, 0x200DA82C),
        (0x0C0B0D3A, 0, 0x124, 0x098E60, 0x200D9D8C),
        (0x0C0B0D5A, 1, 0x10C, 0x098E68, 0x200DA584),
        (0x0C0B0D62, 0, 0x108, 0x098E6C, 0x200D9AE4),
        (0x0C0B0D70, 1, 0xFC, 0x098E70, 0x200DAAD4),
        (0x0C0B0D72, 0, 0x100, 0x098E74, 0x200DA034),
        (0x0C0AF1DA, 1, 0x78, 0x097254, 0x200DA034),
        (0x0C0AF51C, 1, 0x90, 0x0975B0, 0x200D983C),
        (0x0C0AF788, 1, 0x1A8, 0x097934, 0x200D9D8C),
        (0x0C0AFA4E, 1, 0x208, 0x097C58, 0x200D9D8C),
        (0x0C0AFC8E, 1, 0x2F0, 0x097F80, 0x200D9AE4),
        (0x0C0B0162, 1, 0x184, 0x0982E8, 0x200DA034),
    ):
        literal(pc, f"ldr r{reg}, [pc, #{disp:#x}]", off, v)
    for pc in (0x0C0B0D2C, 0x0C0B0D34, 0x0C0B0D64, 0x0C0B0D6C):
        ops(pc, "mov.w r2, #0x154")
    for pc in (0x0C0B0D30, 0x0C0B0D3C, 0x0C0B0D68, 0x0C0B0D74):
        ops(pc, "bl #0xc1b5710")
    for pc, cap, call in (
        (0x0C0AF1D6, 5, 0x0C0AF1DC), (0x0C0AF51A, 5, 0x0C0AF520),
        (0x0C0AF784, 8, 0x0C0AF78A), (0x0C0AFA4A, 8, 0x0C0AFA50),
        (0x0C0AFC8C, 8, 0x0C0AFC92), (0x0C0B015E, 5, 0x0C0B0164),
    ):
        ops(pc, f"movs r2, #{cap}")
        ops(call, "bl #0xc0aeeb4")

    ops(0x0C0AEEB8, "ldrh r3, [r1, #4]", "mov r8, r1", "strh r3, [r0, #4]",
        "ldrh r4, [r1, #6]", "mov r6, r0", "cmp r4, r2", "mov r7, r2",
        "strh r4, [r0, #6]", "bls #0xc0aef2c", "mov r4, r2", "strh r2, [r6, #6]")
    ops(0x0C0AEECE, "movs r5, #8", "mov.w sb, #0", "add.w ip, r6, r5", "add.w lr, r8, r5",
        "ldm.w lr!, {r0, r1, r2, r3}", "stm.w ip!, {r0, r1, r2, r3}", "add.w sb, sb, #1",
        "cmp sb, r4", "ldm.w lr, {r0, r1}", "add.w r5, r5, #0x18", "stm.w ip, {r0, r1}",
        "bne #0xc0aeed4", "cmp r4, r7", "bge #0xc0aef20")
    ops(0x0C0AEEFC, "mov.w r2, #0x8000000", "movs r5, #0", "add.w r3, r4, r4, lsl #1",
        "add.w r3, r6, r3, lsl #3", "adds r4, #1", "cmp r4, r7",
        "strd r2, r5, [r3, #0x14]", "strd r2, r5, [r3, #8]", "str r5, [r3, #0x1c]",
        "str r5, [r3, #0x10]", "add.w r3, r3, #0x18", "blt #0xc0aef0a")
    ops(0x0C0AEF20, "ldr.w r3, [r8]", "strh r7, [r6, #6]", "str r3, [r6]",
        "pop.w {r4, r5, r6, r7, r8, sb, pc}")
    ops(0x0C0AEF2C, "cmp r4, #0", "bne #0xc0aeece", "movs r3, #1", "strh r3, [r0, #4]",
        "b #0xc0aeefc")

    expected = [(4, 0, 2, 0), (3, 0, 0, 0)] + [(4, 0, 0, 0)] * 6 + [(4, 0, 1, 0)]
    for row, counts in enumerate(expected):
        start = 0x2352C4 + row * 0xAA0
        source = tuple(unpack_from("<H", data, start + off + 6)[0] for off in OFFSETS)
        actual = tuple(cap - min(n, cap) for cap, n in zip(CAPACITIES, source, strict=True))
        need(actual == counts, f"padding count bank {row}")
    s0 = (1, 2, 3, 4, 5, 6)
    need(prepare(9, 7, [s0], 5) == (9, 7, 5, [s0, IDENTITY, IDENTITY, IDENTITY, IDENTITY]),
         "ordinary short bank")
    need(prepare(9, 7, [], 5) == (9, 1, 5, [IDENTITY] * 5), "empty-source header and fill")
    need(prepare(9, 7, [s0] * 8, 5) == (9, 7, 5, [s0] * 5), "capacity clamps leading records")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("ANC IIR: staged pending pairs, working prefixes, exact padding and 56 data bytes")


if __name__ == "__main__":
    main()
