#!/usr/bin/env python3
"""Check local ANC gain banks, multiplicative order and mode-dependent ramp counts."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

import verify_cp0_tail as terminal
import verify_xip_anc_mode_records as modes
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C0F8C4A, 0x0C0F8C4E),
    (0x0C0F8CEC, 0x0C0F8D04),
    (0x0C0F8D08, 0x0C0F8D92),
    (0x0C0F8DA0, 0x0C0F8E46),
    (0x0C0F8FBC, 0x0C0F9036),
    (0x0C0F9810, 0x0C0F98A8),
    (0x0C0F84F2, 0x0C0F84FA),
    (0x0C0F8670, 0x0C0F8678),
]
EXPECTED = """
0c0f8c4a bl #0xc0f8cec
0c0f8cec mov.w r2, #0x3f800000
0c0f8cf0 ldr r3, [pc, #0x10]
0c0f8cf2 add.w r1, r3, #0x40
0c0f8cf6 str r2, [r3]
0c0f8cf8 str r2, [r3, #4]
0c0f8cfa adds r3, #8
0c0f8cfc cmp r3, r1
0c0f8cfe bne #0xc0f8cf6
0c0f8d00 movs r0, #0
0c0f8d02 bx lr
0c0f8d08 movs r1, #0
0c0f8d0a push {r3, lr}
0c0f8d0c mov r3, r1
0c0f8d0e asr.w r2, r0, r3
0c0f8d12 lsls r2, r2, #0x1f
0c0f8d14 add.w r3, r3, #1
0c0f8d18 it mi
0c0f8d1a addmi r1, #1
0c0f8d1c cmp r3, #8
0c0f8d1e bne #0xc0f8d0e
0c0f8d20 cmp r1, #1
0c0f8d22 bne #0xc0f8d88
0c0f8d24 mrs lr, basepri
0c0f8d28 movs r3, #0x40
0c0f8d2a msr basepri, r3
0c0f8d2e movs r1, #0
0c0f8d30 mov ip, r1
0c0f8d32 mov r3, r1
0c0f8d34 asr.w r2, r0, r3
0c0f8d38 lsls r2, r2, #0x1f
0c0f8d3a it mi
0c0f8d3c movmi r1, r3
0c0f8d3e add.w r3, r3, #1
0c0f8d42 it mi
0c0f8d44 addmi.w ip, ip, #1
0c0f8d48 cmp r3, #8
0c0f8d4a bne #0xc0f8d34
0c0f8d4c cmp.w ip, #1
0c0f8d50 bne #0xc0f8d88
0c0f8d52 ldr r3, [pc, #0x40]
0c0f8d54 add.w r2, r3, r1, lsl #3
0c0f8d58 vstr s0, [r2]
0c0f8d5c vstr s1, [r2, #4]
0c0f8d60 vstr s0, [r2, #0x40]
0c0f8d64 vstr s1, [r2, #0x44]
0c0f8d68 vstr s0, [r2, #0x80]
0c0f8d6c vstr s1, [r2, #0x84]
0c0f8d70 vstr s0, [r2, #0xc0]
0c0f8d74 vstr s1, [r2, #0xc4]
0c0f8d78 vstr s0, [r2, #0x100]
0c0f8d7c vstr s1, [r2, #0x104]
0c0f8d80 msr basepri, lr
0c0f8d84 movs r0, #0
0c0f8d86 pop {r3, pc}
0c0f8d88 mov r2, r0
0c0f8d8a ldr r1, [pc, #0xc]
0c0f8d8c ldr r0, [pc, #0xc]
0c0f8d8e bl #0xc1b60c0
0c0f8da0 push {r3, r4, r5, lr}
0c0f8da2 mrs r5, basepri
0c0f8da6 movs r3, #0x40
0c0f8da8 msr basepri, r3
0c0f8dac mov.w r3, #0x3f800000
0c0f8db0 mov.w lr, #0
0c0f8db4 str r3, [r1]
0c0f8db6 mov r4, lr
0c0f8db8 str r3, [r2]
0c0f8dba mov r3, lr
0c0f8dbc asr.w ip, r0, r3
0c0f8dc0 tst.w ip, #1
0c0f8dc4 it ne
0c0f8dc6 movne lr, r3
0c0f8dc8 add.w r3, r3, #1
0c0f8dcc it ne
0c0f8dce addne r4, #1
0c0f8dd0 cmp r3, #8
0c0f8dd2 bne #0xc0f8dbc
0c0f8dd4 cmp r4, #1
0c0f8dd6 bne #0xc0f8e3c
0c0f8dd8 ldr r3, [pc, #0x6c]
0c0f8dda lsl.w r4, lr, #3
0c0f8dde add.w r0, r3, #0x140
0c0f8de2 add.w r3, r3, lr, lsl #3
0c0f8de6 add.w lr, r0, lr, lsl #3
0c0f8dea vldr s14, [r3]
0c0f8dee vldr s15, [r1]
0c0f8df2 vmul.f32 s15, s15, s14
0c0f8df6 vstr s15, [r1]
0c0f8dfa vldr s15, [r2]
0c0f8dfe vldr s14, [r3, #4]
0c0f8e02 vmul.f32 s15, s15, s14
0c0f8e06 adds r3, #0x40
0c0f8e08 cmp r3, lr
0c0f8e0a vstr s15, [r2]
0c0f8e0e bne #0xc0f8dea
0c0f8e10 ldr r3, [pc, #0x38]
0c0f8e12 vldr s15, [r1]
0c0f8e16 add r3, r4
0c0f8e18 vldr s14, [r3]
0c0f8e1c vmul.f32 s15, s15, s14
0c0f8e20 vstr s15, [r1]
0c0f8e24 vldr s15, [r2]
0c0f8e28 vldr s14, [r3, #4]
0c0f8e2c vmul.f32 s15, s15, s14
0c0f8e30 vstr s15, [r2]
0c0f8e34 msr basepri, r5
0c0f8e38 movs r0, #0
0c0f8e3a pop {r3, r4, r5, pc}
0c0f8e3c mov r2, r0
0c0f8e3e ldr r1, [pc, #0x10]
0c0f8e40 ldr r0, [pc, #0x10]
0c0f8e42 bl #0xc1b60c0
0c0f8fbc push {r4, lr}
0c0f8fbe mov r4, r1
0c0f8fc0 sub sp, #8
0c0f8fc2 mrs lr, basepri
0c0f8fc6 movs r3, #0x40
0c0f8fc8 msr basepri, r3
0c0f8fcc movs r1, #0
0c0f8fce mov ip, r1
0c0f8fd0 mov r3, r1
0c0f8fd2 asr.w r2, r4, r3
0c0f8fd6 lsls r2, r2, #0x1f
0c0f8fd8 it mi
0c0f8fda movmi r1, r3
0c0f8fdc add.w r3, r3, #1
0c0f8fe0 it mi
0c0f8fe2 addmi.w ip, ip, #1
0c0f8fe6 cmp r3, #8
0c0f8fe8 bne #0xc0f8fd2
0c0f8fea cmp.w ip, #1
0c0f8fee bne #0xc0f902c
0c0f8ff0 ldr r3, [pc, #0x44]
0c0f8ff2 add.w r1, r1, r0, lsl #3
0c0f8ff6 add.w r1, r3, r1, lsl #3
0c0f8ffa vstr s0, [r1]
0c0f8ffe vstr s1, [r1, #4]
0c0f9002 msr basepri, lr
0c0f9006 mov.w r3, #0x3f800000
0c0f900a mov r1, sp
0c0f900c add r2, sp, #4
0c0f900e mov r0, r4
0c0f9010 str r3, [sp]
0c0f9012 str r3, [sp, #4]
0c0f9014 bl #0xc0f8da0
0c0f9018 mov r0, r4
0c0f901a vldr s1, [sp, #4]
0c0f901e vldr s0, [sp]
0c0f9022 bl #0xc0b20c8
0c0f9026 movs r0, #0
0c0f9028 add sp, #8
0c0f902a pop {r4, pc}
0c0f902c mov r2, r4
0c0f902e ldr r1, [pc, #0xc]
0c0f9030 ldr r0, [pc, #0xc]
0c0f9032 bl #0xc1b60c0
0c0f9810 push {r3, r4, r5, r6, r7, lr}
0c0f9812 movs r4, #0
0c0f9814 vpush {d8}
0c0f9818 movs r5, #1
0c0f981a mov r6, r0
0c0f981c vmov.f32 s1, #1.000000e+00
0c0f9820 lsl.w r0, r5, r4
0c0f9824 vmov.f32 s0, s1
0c0f9828 uxtb r0, r0
0c0f982a adds r4, #1
0c0f982c bl #0xc0f8d08
0c0f9830 cmp r4, #8
0c0f9832 bne #0xc0f981c
0c0f9834 mov.w r4, #0x200
0c0f9838 vldr s16, [pc, #0x6c]
0c0f983c vldr s17, [pc, #0x6c]
0c0f9840 movs r7, #1
0c0f9842 uxtb r6, r6
0c0f9844 b #0xc0f9856
0c0f9846 cmp r5, #8
0c0f9848 bne #0xc0f985c
0c0f984a mov.w r0, #0x186
0c0f984e bl #0xc1b5c50
0c0f9852 subs r4, #1
0c0f9854 beq #0xc0f9878
0c0f9856 vadd.f32 s16, s16, s17
0c0f985a movs r5, #0
0c0f985c lsl.w r1, r7, r5
0c0f9860 ands r1, r6
0c0f9862 add.w r5, r5, #1
0c0f9866 beq #0xc0f9846
0c0f9868 vmov.f32 s1, s16
0c0f986c vmov.f32 s0, s16
0c0f9870 movs r0, #1
0c0f9872 bl #0xc0f8fbc
0c0f9876 b #0xc0f9846
0c0f9878 movs r5, #1
0c0f987a b #0xc0f9880
0c0f987c cmp r4, #8
0c0f987e beq #0xc0f98a0
0c0f9880 lsl.w r3, r5, r4
0c0f9884 ands.w r1, r6, r3
0c0f9888 add.w r4, r4, #1
0c0f988c beq #0xc0f987c
0c0f988e vmov.f32 s1, #1.000000e+00
0c0f9892 movs r0, #1
0c0f9894 vmov.f32 s0, s1
0c0f9898 bl #0xc0f8fbc
0c0f989c cmp r4, #8
0c0f989e bne #0xc0f9880
0c0f98a0 vpop {d8}
0c0f98a4 movs r0, #0
0c0f98a6 pop {r3, r4, r5, r6, r7, pc}
0c0f84f2 bl #0xc0f99c8
0c0f84f6 bl #0xc0f9810
0c0f8670 bl #0xc0f99c8
0c0f8674 bl #0xc0f9810
"""
POOLS = [
    (0x0E0D04, (0x200F7694,)),
    (
        0x0E0D94,
        (
            0x200F7554,
            0x2C1B6E90,
            0x2C1C0848,
        ),
    ),
    (
        0x0E0E48,
        (
            0x200F7554,
            0x200F7694,
            0x2C1B6E90,
            0x2C1C0848,
        ),
    ),
    (
        0x0E1038,
        (
            0x200F7554,
            0x2C1B6E90,
            0x2C1C0848,
        ),
    ),
    (
        0x0E18A8,
        (
            0x00000000,
            0x3B000000,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


def f32(x):
    return unpack_from("<f", pack("<f", x))[0]


def bits(x):
    return unpack_from("<I", pack("<f", x))[0]


def pair_product(pairs):
    a = b = 1.0
    for x, y in pairs:
        a = f32(a * x)
        b = f32(b * y)
    return a, b


def replay(mask, start, step):
    # Isolated ordinary path, with no writes by another task.
    unity = (1.0, 1.0)
    banks = [[unity] * 8 for _ in range(5)]
    extra = [unity] * 8
    selected = [i for i in range(8) if mask & (1 << i)]
    level = start
    calls = 0
    for j in range(1, 513):
        level = f32(level + step)
        for i in selected:
            banks[1][i] = (level, level)
            out = pair_product([row[i] for row in banks] + [extra[i]])
            need(out == (j / 512, j / 512), "two ordinary ramp components")
            calls += 1
    need(level == 1.0, "512-step endpoint")
    for i in selected:
        banks[1][i] = unity
        calls += 1
    need(all(x == unity for row in banks for x in row), "final unity state")
    return calls


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    actual = []
    words = {}
    for lo, hi in BLOCKS:
        pc = lo
        for item in md.disasm(d[lo - BASE : hi - BASE], lo):
            need(item.address == pc, "linear witness")
            pc += item.size
            actual.append(f"{item.address:08x} {item.mnemonic} {item.op_str}")
            for op in item.operands:
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    offset = ((item.address + 4) & ~3) + op.mem.disp - BASE
                    words[offset] = unpack_from("<I", d, offset)[0]
        need(pc == hi, f"last instruction of {lo:#x}")
    need(actual == EXPECTED.strip().splitlines(), "ordered gain-bank routines and two caller pairs")
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(words) == 13, "13 addressed words")
    modes.verify(d)
    need(
        d[0x19E0C0:0x19E0CA] == bytes.fromhex("01b4 0248 8446 01bc 6047")
        and unpack_from("<I", d, 0x19E0CC)[0] == 0x002B4A49,
        "terminal veneer",
    )
    terminal.verify(d)
    need(words[0xE0D94] == words[0xE0E48] == words[0xE1038] == 0x200F7554, "five-bank base")
    need(words[0xE0D04] == words[0xE0E4C] == 0x200F7694, "separate last factor")
    slots = {words[0xE0D94] + 64 * b + 8 * i for b in range(5) for i in range(8)}
    slots.update(words[0xE0D04] + 8 * i for i in range(8))
    need(slots == set(range(0x200F7554, 0x200F76D4, 8)), "48 disjoint pair slots")
    start, step = unpack_from("<2f", d, 0xE18A8)
    need((start, step) == (0.0, 1 / 512), "exact binary32 ramp constants")
    masks = [
        modes.presence(unpack_from("<7I", d, modes.BASE - modes.FLASH + 28 * i)) for i in range(14)
    ]
    counts = {mask: replay(mask, start, step) for mask in set(masks)}
    need([counts[m] for m in masks] == [0, 1539] + [1026] * 12, "component update call counts")
    for mask in range(256):
        need(replay(mask, start, step) == 513 * mask.bit_count(), "ordinary one-bit updates")
    # Distinguish the repeated binary32 rounding from one final rounding.
    factors = [f32(i / 10) for i in range(1, 7)]
    a, b = pair_product([(x, 0.5) for x in factors])
    exact = Fraction(1)
    for x in factors:
        exact *= Fraction.from_float(x)
    reference = Fraction.from_float(unpack_from("<f", pack("<I", 0x3A3CBE63))[0])
    need(abs(exact - reference) < Fraction(1, 1 << 35), "exact rational product inside half-ULP")
    need(
        bits(a) == 0x3A3CBE64 and bits(float(exact)) == 0x3A3CBE63 and b == 1 / 64,
        "independent pair rounding",
    )
    print(
        "5 x 8 pairs + 8 final pairs; 512 levels, one repeated endpoint; per-row calls 0 / 1539 / 1026; 52 literal bytes"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
