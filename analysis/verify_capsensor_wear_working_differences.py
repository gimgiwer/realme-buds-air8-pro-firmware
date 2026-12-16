#!/usr/bin/env python3
"""Check the nominal capacitive wear front-end averages and references."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
NEW = 0x3CA3D70A
OLD = 0x3F7AE148
DIV6 = 0x2AAAAAAB
LITERALS = (
    (0x0C10BF36, 0x0C10C1A4, 0x200CD9AC),
    (0x0C10BF44, 0x0C10C1A8, 0x200CD9C8),
    (0x0C10BF4C, 0x0C10C1AC, 0x20102C6C),
    (0x0C10BF4E, 0x0C10C1B0, 0x20102DA8),
    (0x0C10BF92, 0x0C10C1B4, 0x20102D0C),
    (0x0C10BFA0, 0x0C10C1B8, 0x2010292C),
    (0x0C10BFF4, 0x0C10C1BC, NEW),
    (0x0C10C000, 0x0C10C1C0, OLD),
    (0x0C10C014, 0x0C10C1C4, 0x20102AB0),
    (0x0C10C044, 0x0C10C1C8, 0x20102968),
    (0x0C10C050, 0x0C10C1CC, 0x20102924),
    (0x0C10C0AE, 0x0C10C1CC, 0x20102924),
    (0x0C10C082, 0x0C10C1D0, 0x20102B24),
    (0x0C10C0C0, 0x0C10C1D0, 0x20102B24),
    (0x0C10C0C6, 0x0C10C1D4, 0x20102948),
    (0x0C10C112, 0x0C10C1E4, 0x20102C70),
    (0x0C10C114, 0x0C10C1E8, 0x20102D10),
    (0x0C10C140, 0x0C10C1EC, 0x20102AB8),
    (0x0C10BF40, 0x0C10C1FC, 0x2010296C),
    (0x0C10BF7A, 0x0C10C200, 0x200CD9B0),
    (0x0C10BFA8, 0x0C10C204, 0x2010294C),
    (0x0C10C02C, 0x0C10C208, DIV6),
    (0x0C10C5DE, 0x0C10C798, 0x2010292C),
    (0x0C10C5E0, 0x0C10C7CC, 0x2010294C),
)
OPS = """
0c10b7dc movs r2, #7
0c10b7e2 add r3, sp, #0x6c
0c10b7e4 str r2, [sp]
0c10b7e6 bl #0xc10beb4
0c10bb74 ldrh r1, [r2, #2]
0c10bb76 ldrh r2, [r2]
0c10bb78 strh r1, [r3]
0c10bb7a strh r2, [r3, #2]
0c10bed2 sdiv r2, r4, r2
0c10bee4 uxtb r2, r2
0c10bf1a ldr r6, [r0, #0x10]
0c10bf1c adds r0, #0x24
0c10bf22 str.w r4, [sl]
0c10bf28 add.w lr, lr, #1
0c10bf30 cmp r8, lr
0c10bf34 bgt #0xc10bef2
0c10bf38 ldrb r2, [r5]
0c10bf3a cmp r2, #0
0c10bf3c bne.w #0xc10c5e6
0c10bf46 ldrd r5, r1, [fp]
0c10bf4a str r1, [r7, #0x2c]
0c10bf50 add.w r4, r6, #0x9c
0c10bf54 ldr r0, [r4, #-0x4]!
0c10bf58 str r0, [r4, #4]
0c10bf5a ldr r0, [r1, #-0x4]!
0c10bf5e cmp r4, r6
0c10bf60 str r0, [r1, #4]
0c10bf62 bne #0xc10bf54
0c10bf64 ldrb r1, [r2, #2]
0c10bf66 ldrb r0, [r2]
0c10bf68 ldr.w ip, [r3, r1, lsl #2]
0c10bf6c str r1, [r7, #0x24]
0c10bf6e ldr.w r1, [r3, r0, lsl #2]
0c10bf72 ldrb.w r8, [r2, #3]
0c10bf76 ldrb.w sb, [r2, #1]
0c10bf7e str r0, [r7, #0x18]
0c10bf80 sub.w r0, ip, r1
0c10bf84 str r0, [r4]
0c10bf86 ldr.w r6, [r3, r8, lsl #2]
0c10bf8a ldr.w r4, [r3, sb, lsl #2]
0c10bf8e ldr.w lr, [sl]
0c10bf94 subs r4, r6, r4
0c10bf96 cmp.w lr, #0
0c10bf9a str r4, [r2]
0c10bf9c blt.w #0xc10c5de
0c10bfa2 add r5, r1
0c10bfa4 str.w ip, [r2, lr, lsl #2]
0c10bfac str.w r5, [fp]
0c10bfb0 str.w r6, [ip, lr, lsl #2]
0c10bfb4 ldr.w r1, [r3, sb, lsl #2]
0c10bfb8 ldr r6, [r7, #0x2c]
0c10bfba add r6, r1
0c10bfbc str.w r6, [fp, #4]
0c10bfc0 bne.w #0xc10c432
0c10bfc4 mov.w lr, #-1
0c10bfc8 cmp r5, #0
0c10bfca it lt
0c10bfcc adds r5, #7
0c10bfce cmp r6, #0
0c10bfd0 it lt
0c10bfd2 adds r6, #7
0c10bfd4 asrs r1, r6, #3
0c10bfd6 str.w r1, [fp, #4]
0c10bfda asrs r5, r5, #3
0c10bfdc str r1, [r7, #0x2c]
0c10bfde ldr r1, [r7, #0x18]
0c10bfe0 str.w r5, [fp]
0c10bfe4 ldr.w r1, [r3, r1, lsl #2]
0c10bfe8 str.w lr, [sl]
0c10bfec vmov s15, r1
0c10bff0 vmov s14, r5
0c10bff8 vcvt.f32.u32 s15, s15
0c10bffc vcvt.f32.s32 s13, s14
0c10c004 vmul.f32 s15, s15, s11
0c10c008 vfma.f32 s15, s13, s12
0c10c00c vcvt.s32.f32 s15, s15
0c10c010 vstr s15, [fp]
0c10c016 ldr r1, [r2, #0x10]
0c10c018 ldr r6, [r5]
0c10c01a ldr r5, [r5, #4]
0c10c01c vldr s14, [r7, #0x2c]
0c10c020 str r5, [r7, #0x18]
0c10c022 ldr r5, [r7, #0x24]
0c10c024 str r1, [r7, #0x2c]
0c10c026 ldr.w r5, [r3, r5, lsl #2]
0c10c02a ldr r1, [r2]
0c10c030 add.w lr, r5, r1
0c10c034 ldr r1, [r2, #4]
0c10c036 vcvt.f32.s32 s14, s14
0c10c03a add lr, r1
0c10c03c ldr r1, [r2, #8]
0c10c03e str r6, [r7, #0x14]
0c10c040 add lr, r1
0c10c042 ldr r1, [r2, #0xc]
0c10c046 add lr, r1
0c10c048 ldr r1, [r7, #0x2c]
0c10c04a add r1, lr
0c10c04c smull r5, lr, sl, r1
0c10c052 sub.w r1, lr, r1, asr #31
0c10c056 str r1, [r5]
0c10c060 vldr s15, [lr]
0c10c064 vcvt.f32.u32 s15, s15
0c10c068 vmul.f32 s15, s15, s11
0c10c06c vfma.f32 s15, s14, s12
0c10c070 vcvt.s32.f32 s15, s15
0c10c074 vstr s15, [fp, #4]
0c10c078 vmov lr, s15
0c10c07c subs r1, r1, r5
0c10c07e ldr r5, [r7, #0x14]
0c10c080 subs r1, r1, r5
0c10c084 str r1, [r7, #0x2c]
0c10c086 str r1, [r5]
0c10c088 ldr.w r1, [r3, r8, lsl #2]
0c10c08c ldr.w r5, [ip]
0c10c090 add r1, r5
0c10c092 ldr.w r5, [ip, #4]
0c10c096 add r1, r5
0c10c098 ldr.w r5, [ip, #8]
0c10c09c add r1, r5
0c10c09e ldr.w r5, [ip, #0xc]
0c10c0a2 add r1, r5
0c10c0a4 ldr.w r5, [ip, #0x10]
0c10c0a8 add r1, r5
0c10c0aa smull sb, sl, sl, r1
0c10c0b0 sub.w r1, sl, r1, asr #31
0c10c0b4 str r1, [r5, #4]
0c10c0b6 ldr r5, [r7, #0x18]
0c10c0b8 sub.w r1, r1, lr
0c10c0bc sub.w fp, r1, r5
0c10c0c2 str.w fp, [r5, #4]
0c10c0c8 ldr r1, [r5, #-0x4]
0c10c0cc str r1, [r5], #-4
0c10c0d0 ldr r1, [r6, #-0x4]
0c10c0d4 cmp r5, r2
0c10c0d6 str r1, [r6], #-4
0c10c0da bne #0xc10c0c8
0c10c0dc ldr r2, [r7, #0x24]
0c10c0de ldr.w r2, [r3, r2, lsl #2]
0c10c0e2 str r2, [r5]
0c10c0e4 ldr.w r3, [r3, r8, lsl #2]
0c10c0ec str.w r3, [ip]
0c10c116 add.w ip, r1, #0xc
0c10c11a cmp r1, ip
0c10c11c add r2, r0
0c10c11e add r3, r4
0c10c120 beq #0xc10c132
0c10c122 ldr r0, [r1], #4
0c10c126 ldr r4, [r6], #4
0c10c12a cmp r1, ip
0c10c12c add r2, r0
0c10c12e add r3, r4
0c10c130 bne #0xc10c122
0c10c132 cmp r2, #0
0c10c134 it lt
0c10c136 adds r2, #3
0c10c138 asrs r2, r2, #2
0c10c13c cmp r3, #0
0c10c13e str r2, [r7, #0xc]
0c10c142 it lt
0c10c144 adds r3, #3
0c10c146 str r1, [r2]
0c10c148 asrs r2, r3, #2
0c10c14c str r2, [r7, #0x24]
0c10c17e str r2, [r3]
0c10c432 add.w r3, lr, #-1
0c10c436 str.w r3, [sl]
0c10c43e strb r2, [r3, #4]
0c10c5e4 b #0xc10bfec
0c10c9c6 ldr r1, [r7, #0x2c]
0c10c9ca add r1, fp
0c10c9cc ldr r2, [r2, #0x14]
0c10c9ce eor.w r3, r1, r1, asr #31
0c10c9d2 sub.w r3, r3, r1, asr #31
0c10c9d6 cmp r2, r3
0c10c9d8 bls.w #0xc10cc3e
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def as_float(bits):
    return Fraction(unpack("<f", pack("<I", bits))[0])


def rn(v):
    if v < 0:
        return -rn(-v)
    approx = unpack("<I", pack("<f", float(v)))[0]
    best = min(range(max(0, approx-1), approx+2), key=lambda k: (abs(as_float(k)-v), k & 1))
    return as_float(best)


def six_quotient(n):
    return (n*DIV6 >> 32) - (n >> 31)


def narrow_i32_div_pow2(n, k):
    return (n + ((1 << k)-1 if n < 0 else 0)) >> k


def ref_step(old, complement):
    sample_product = rn(rn(complement)*as_float(NEW))
    return int(rn(rn(old)*as_float(OLD)+sample_product))


def lane(s, complement, prior, old, deduction, raw_tail):
    raw = s-complement
    raw_avg = narrow_i32_div_pow2(raw+sum(raw_tail), 2)
    mean = six_quotient(s+sum(prior))
    new_ref = ref_step(old, complement)
    return raw, raw_avg, mean, new_ref, mean-new_ref-deduction


def fixture(initial_index, selectors):
    assert initial_index == 7 and selectors == (5, 1, 4, 0)
    primary_history = [None]*8
    for i, current in zip(range(initial_index, -1, -1), range(1300, 1308), strict=True):
        primary_history[i] = current
    assert primary_history == list(range(1307, 1299, -1))
    complement_sum = sum(range(100, 108))
    assert narrow_i32_div_pow2(complement_sum, 3) == 103
    for x in (-2**31, -13, -7, -6, -1, 0, 1, 6, 7, 13, 2**31-1):
        assert six_quotient(x) == int(Fraction(x, 6))
    assert narrow_i32_div_pow2(-7, 2) == -1
    assert lane(1600, 1100, [1300, 1360, 1420, 1480, 1540], 1000, 100, [450, 400, 350]) == (
        500, 425, 1450, 1002, 348)
    assert lane(2800, 1900, [2500, 2560, 2620, 2680, 2740], 2000, 200, [-100, -200, -300]) == (
        900, 75, 2650, 1998, 452)
    x, y = 20_000, -21_000
    assert abs(x+y) < 5500 < abs(x)+abs(y)


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        op = ins.operands[1]
        must(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+op.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, literal-XIP)[0] == expected, f"word at {literal:#x}")
    s0, s1 = unpack_from("<HH", image, 0x2074F0)
    fixture(unpack_from("<i", image, 0x243934)[0], (s1 & 255, s1 >> 8, s0 & 255, s0 >> 8))
    must(unpack_from("<I", image, 0x207504)[0] == 5500, "existing combined-magnitude bound")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"capsensor wear averages failed: {error}\n")
    print("ok: wear sample projection, startup index, two working means and combined magnitude")


if __name__ == "__main__":
    main()
