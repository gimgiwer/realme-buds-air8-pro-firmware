#!/usr/bin/env python3
"""Verify the stock local voice-buffer reset and its literal spans."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
MAPPINGS = (
    (0x00200B80, 0x0020E290, 0x01DCA8),
    (0x002B0200, 0x002B96F8, 0x0020B0),
    (0x0C018000, 0x0C1E0E10, 0),
)
DATA = ((0x02B1F4, 0x02B1F8), (0x0F0ADC, 0x0F0AE4), (0x19E51C, 0x19E520))
SEED = 0x3B03126F
BAD_ARGUMENT = 0x80000010

RESET = """
108a14 cmp r0, #0
108a16 beq #0xc108ad8
108a1c cmp r1, #0
108a1e beq #0xc108ad4
108a20 mov r8, r0
108a22 movs r2, #0x18
108a24 ldr r0, [r0, #0x10]
108a26 bl #0xc1b6510
108a2a ldrd r3, r4, [r8]
108a2e cmp r3, #0
108a30 beq #0xc108acc
108a32 cmp r4, #0
108a34 beq #0xc108aae
108a36 add.w r7, r8, #0x10
108a3a add.w sb, r7, r3, lsl #2
108a3e lsls r4, r4, #2
108a40 ldr r0, [r7, #4]!
108a44 ldr r5, [r7, #0xc]
108a46 ldr r6, [r7, #0x18]
108a48 adds r3, r0, r4
108a4a adds r1, r5, r4
108a4c cmp r0, r1
108a4e it lo
108a50 cmplo r5, r3
108a52 add.w r2, r6, r4
108a56 ite hs
108a58 movhs.w lr, #1
108a5c movlo.w lr, #0
108a60 cmp r0, r2
108a62 it lo
108a64 cmplo r6, r3
108a66 ite hs
108a68 movhs.w ip, #1
108a6c movlo.w ip, #0
108a70 tst.w lr, ip
108a74 beq #0xc108ab8
108a76 cmp r5, r2
108a78 it lo
108a7a cmplo r6, r1
108a7c blo #0xc108ab8
108a7e mov r2, r4
108a80 movs r1, #0
108a82 bl #0xc1b5ce0
108a86 mov r2, r4
108a88 movs r1, #0
108a8a mov r0, r5
108a8c bl #0xc1b5ce0
108a90 mov r2, r4
108a92 movs r1, #0
108a94 mov r0, r6
108a96 bl #0xc1b5ce0
108a9a cmp r7, sb
108a9c bne #0xc108a40
108a9e ldr.w r3, [r8, #0x38]
108aa4 add r4, r3
108aa6 str r2, [r3], #4
108aaa cmp r4, r3
108aac bne #0xc108aa6
108aae movs r0, #0
108ab0 str.w r0, [r8, #0xc]
108ab4 pop.w {r3, r4, r5, r6, r7, r8, sb, pc}
108ab8 movs r2, #0
108aba str r2, [r0], #4
108abe cmp r0, r3
108ac0 str r2, [r5], #4
108ac4 str r2, [r6], #4
108ac8 bne #0xc108aba
108aca b #0xc108a9a
108acc cmp r4, #0
108ace beq #0xc108aae
108ad0 lsls r4, r4, #2
108ad2 b #0xc108a9e
108ad6 b #0xc108ab4
108ada bx lr
"""


def check(value, label):
    if not value:
        raise ValueError(f"Evidence mismatch: {label}")


def synthetic(seed):
    def reset(groups, n):
        words = [7] * 16
        bulk_fills = []
        for a, b, c in groups:
            if n == 0:
                break
            disjoint = (
                (a >= b+n or b >= a+n)
                and (a >= c+n or c >= a+n)
                and (b >= c+n or c >= b+n)
            )
            bulk_fills.append(disjoint)
            if disjoint:
                for p in (a, b, c):
                    words[p:p+n] = [0] * n
            else:
                for j in range(n):
                    words[a+j] = words[b+j] = words[c+j] = 0
        for j in range(n):
            words[12+j] = seed
        return words, bulk_fills

    for starts, flags, zero in (
        ([(0, 3, 6)], [True], (0, 1, 2, 3, 4, 5, 6, 7, 8)),
        ([(0, 2, 6)], [False], (0, 1, 2, 3, 4, 6, 7, 8)),
        ([(0, 6, 2)], [False], (0, 1, 2, 3, 4, 6, 7, 8)),
        ([(0, 6, 7)], [False], (0, 1, 2, 6, 7, 8, 9)),
        ([], [], ()),
    ):
        words, bulk_fills = reset(starts, 3)
        check(bulk_fills == flags, "pairwise half-open interval routing")
        check(tuple(i for i, x in enumerate(words) if x == 0) == zero, "clear footprint")
        check(words[12:16] == [seed, seed, seed, 7], "seed footprint")
    check(reset([(0, 3, 6)], 0) == ([7]*16, []), "zero-sized spans")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        for lo, hi, first in MAPPINGS:
            if lo <= addr < hi:
                return first + addr - lo
        raise ValueError(f"Unmapped witness {addr:#x}")

    def decode(pc):
        p = off(pc)
        i = next(md.disasm(data[p:p+4], pc, count=1), None)
        check(i is not None, f"instruction {pc:#x}")
        return i

    def ins(pc, mnemonic, operands):
        i = decode(pc)
        check((i.mnemonic, i.op_str) == (mnemonic, operands), f"{pc:#x} {mnemonic} {operands}")

    def literal(pc, reg, pos, value):
        i = decode(pc)
        o = i.operands[1]
        check(i.mnemonic == "ldr" and i.reg_name(i.operands[0].reg) == reg
              and o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"literal load {pc:#x}")
        check(off(((pc+4)&~3) + o.mem.disp) == pos and unpack_from("<I", data, pos)[0] == value,
              f"literal word {pos:#x}")

    descriptor = 0x042180 + (0x2001E410 - 0x20010300)
    check(descriptor == 0x050290, "CP data slot-0 table mapping")
    check(unpack_from("<I", data, descriptor+8)[0] == 0x002071C5, "NS parameter callback descriptor")
    ins(0x002070EA, "str", "r3, [r0]")
    literal(0x002070E8, "r3", 0x0242E4, 0x2001E410)
    for site in (
        (0x002071C4, "cmp", "r2, #0xd0"),
        (0x002071CA, "bne", "#0x207224"),
        (0x002071D2, "add.w", "r1, r4, #0xc"),
        (0x002071D6, "ldr.w", "r0, [r4, #0xe0]"),
        (0x002071DA, "bl", "#0x20e0c0"),
        (0x002071DE, "ldr.w", "r0, [r4, #0xd8]"),
        (0x002B3014, "b.w", "#0x2b0298"),
        (0x002B029A, "ldr", "r3, [r3, #0x34]"),
        (0x002B029C, "bx", "r3"),
        (0x002B028E, "ldr", "r3, [r3, #0x30]"),
        (0x002B0290, "bx", "r3"),
    ):
        ins(*site)
    for entry, pos, target in (
        (0x0020E0C0, 0x02B1F4, 0x0C108A15),
        (0x0C1B6510, 0x19E51C, 0x002B3015),
        (0x0C1B5CE0, 0x19DCEC, 0x002B028D),
    ):
        ins(entry, "push", "{r0}")
        literal(entry+2, "r0", pos, target)
        ins(entry+4, "mov", "ip, r0")
        ins(entry+6, "pop", "{r0}")
        ins(entry+8, "bx", "ip")

    # Decode the entire bounded block so Capstone can track the IT conditions.
    lo, hi = 0x0C108A14, 0x0C108ADC
    instructions = {i.address: f"{i.mnemonic} {i.op_str}" for i in md.disasm(data[off(lo):off(hi)], lo)}
    for line in RESET.strip().splitlines():
        suffix, expected = line.split(maxsplit=1)
        pc = 0x0C000000 + int(suffix, 16)
        check(instructions.get(pc) == expected, f"{pc:#x} {expected}")
    literal(0x0C108AA2, "r2", 0x0F0ADC, SEED)
    literal(0x0C108AD4, "r0", 0x0F0AE0, BAD_ARGUMENT)
    literal(0x0C108AD8, "r0", 0x0F0AE0, BAD_ARGUMENT)
    previous_end = 0
    for first, last in DATA:
        check(previous_end <= first < last, "disjoint spans")
        previous_end = last
    check(sum(end - start for start, end in DATA) == 16, "typed-byte count")
    synthetic(SEED)
    print("OK: local voice reset, 24-byte copy, disjoint/overlap clears, seed; 3 spans / 16 bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
