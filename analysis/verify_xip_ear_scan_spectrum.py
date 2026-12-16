#!/usr/bin/env python3
"""Verify ordinary ECD frame normalization, spectrum packing and histories."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x07A538, 0x07A550), (0x07A564, 0x07A574), (0x07AAC4, 0x07AAC8),
         (0x07BED4, 0x07BEDC), (0x19D81C, 0x19D820))
LITERALS = (
    (0x0C0922CA, 0x07A538, 0x200D5F84, "ldr"),
    (0x0C0922F6, 0x07A53C, 0x415FFFFF, "ldr"),
    (0x0C09230E, 0x07A540, 0x2C1D89E8, "ldr"),
    (0x0C092344, 0x07A544, 0x200D5F64, "ldr"),
    (0x0C0923B4, 0x07A548, 0x200D5F8C, "ldr"),
    (0x0C092428, 0x07A54C, 0x200D6B94, "ldr"),
    (0x0C0924F0, 0x07A564, 0x200D6B9C, "ldr"),
    (0x0C0922C2, 0x07A568, 0x200D5F80, "ldr.w"),
    (0x0C0922C6, 0x07A56C, 0x200D5F7C, "ldr.w"),
    (0x0C092346, 0x07A570, 0x200D5F88, "ldr.w"),
    (0x0C092A04, 0x07AAC4, 0x0C092299, "ldr"),
    (0x0C093E84, 0x07BED4, 0x3C75C28F, "vldr"),
    (0x0C093E88, 0x07BED8, 0x3F7C28F6, "vldr"),
    (0x0C1B5812, 0x19D81C, 0x002B9B35, "ldr"),
    # Existing shared arithmetic operands, not counted here.
    (0x0C1B54F2, 0x19D4FC, 0x002BB9F9, "ldr"),
    (0x0C1B5692, 0x19D69C, 0x002BBA1D, "ldr"),
    (0x0C1B57C2, 0x19D7CC, 0x002BBACD, "ldr"),
    (0x0C1B57D2, 0x19D7DC, 0x002BC091, "ldr"),
    (0x0C1B6522, 0x19E52C, 0x002BBD21, "ldr"),
    (0x002B9BEA, 0x00B6D0, 0x3EDE5BD9, "vldr"),
    (0x002B9BEE, 0x00B6D4, 0x355427DB, "vldr"),
    (0x002B9BF6, 0x00B6D8, 0x3E9A2080, "vldr"),
)
OPS = """
0c0922b4 lsrs.w sb, r1, #3
0c0922c0 adds r3, r0, #4
0c0922cc str r3, [sp, #8]
0c0922ce ldr.w r2, [sl, r6, lsl #3]
0c0922d6 str r2, [r3, r5]
0c0922da ldr.w r2, [r3, r6, lsl #3]
0c0922e4 str r2, [r3, r5]
0c0922ec ldr r0, [r3, r5]
0c0922ee bl #0xc1b54f0
0c0922f2 mov.w r2, #-0x40000000
0c0922f8 bl #0xc1b6520
0c0922fc bl #0xc1b57d0
0c092304 add.w r5, r5, #4
0c092308 str.w r0, [r7, #0x200]
0c092310 movs r6, #0
0c092312 movs r2, #0
0c092314 movs r3, #0
0c092316 add.w r8, r7, #0x7f8
0c09231a b #0xc092320
0c09231c ldrd r2, r3, [r7], #8
0c092328 ldr r0, [r5]
0c09232a bl #0xc1b5690
0c09232e ldrd r2, r3, [sp, #8]
0c092332 bl #0xc1b57c0
0c092336 bl #0xc1b57d0
0c09233a cmp r8, r7
0c092340 str r0, [r5]
0c092342 bne #0xc09231c
0c092354 ldr r5, [r6, #0x20]
0c09237e bl #0xc1b5600
0c092386 ldr.w r3, [sl]
0c09238e str r3, [r7]
0c092394 add.w r1, sl, #8
0c092398 adds r2, r7, #4
0c09239a ldr r0, [r1], #4
0c0923a2 str r0, [r2], #4
0c0923a8 ldr.w r3, [sl, #4]
0c0923ac add.w r5, r7, r5, lsl #2
0c0923b0 str r3, [r5, #-0x4]
0c0923b6 ldr r3, [r6]
0c0923b8 sub.w r1, r3, #0xc8
0c0923bc adds r2, r3, #1
0c0923be cmp.w r1, #0x1f4
0c0923c2 str r2, [r6]
0c0923c4 blo.w #0xc092504
0c0923c8 subw r3, r3, #0x433
0c0923cc cmp.w r3, #0x1f4
0c0923d0 blo.w #0xc0924f0
0c0923d4 cmp.w r2, #0x628
0c0923d8 beq #0xc092422
0c0923e2 mov.w r6, #-0x40000000
0c0923f6 ldr r0, [r2, r5]
0c0923fc bl #0xc1b54f0
0c092404 bl #0xc1b6520
0c092408 bl #0xc1b57d0
0c092410 str.w r0, [sl]
0c092424 vmov.f32 s13, #5.000000e-01
0c09242a ldrd r2, r1, [r5]
0c09243a vadd.f32 s15, s15, s14
0c09243e vmul.f32 s15, s15, s13
0c092444 cmp.w r3, #0x204
0c092448 vstr s15, [r2]
0c0924f8 ldr r2, [r5, #4]
0c0924fa ldr r1, [r3]
0c0924fc bl #0xc093e3c
0c09250c ldr r2, [r5]
0c09250e ldr r1, [r3]
0c092510 bl #0xc093e3c
0c0928cc bl #0xc093d18
0c092902 cmp.w r1, #0x204
0c092906 str r2, [r3]
0c092908 bne #0xc0928fc
0c09291a cmp.w r3, #0x204
0c09291e str r1, [r2]
0c092920 bne #0xc092914
0c092992 mov.w r1, #0x100
0c09299a bl #0xc1b5ec0
0c092a08 str r3, [sp, #0x1c]
0c092a1e bl #0xc1a4dc4
0c093e3c vldr s15, [r0]
0c093e42 vmul.f32 s15, s15, s15
0c093e4e vstmia r4!, {s15}
0c093e52 add.w r5, r0, #0x3f8
0c093e56 vldr s14, [r3, #4]
0c093e5a vldr s15, [r3, #8]
0c093e5e vmul.f32 s15, s15, s15
0c093e62 vfma.f32 s15, s14, s14
0c093e66 adds r3, #8
0c093e6a vstmia r4!, {s15}
0c093e6e bne #0xc093e56
0c093e70 vldr s15, [r0, #0x3fc]
0c093e74 vmul.f32 s15, s15, s15
0c093e7c vstr s15, [r1, #0x200]
0c093e80 vmov.f32 s19, #2.000000e+01
0c093e8c add.w r6, r1, #0x204
0c093e90 vldmia r4!, {s0}
0c093e9c vsqrt.f32 s16, s0
0c093ea2 vmov.f32 s0, s16
0c093ea6 bl #0xc1b5810
0c093eaa vmul.f32 s0, s0, s19
0c093eae vstr s0, [r4, #-4]
0c093eb2 vmul.f32 s0, s0, s18
0c093eb6 vldr s15, [r5]
0c093eba vfma.f32 s0, s15, s17
0c093ec0 vstmia r5!, {s0}
0c093ec4 bne #0xc093e90
0c093eca pop {r4, r5, r6, pc}
0c1b54f8 bx ip
0c1b5698 bx ip
0c1b57c8 bx ip
0c1b57d8 bx ip
0c1b5818 bx ip
0c1b6528 bx ip
2b9b3e bl #0x2b9ba0
2b9be6 bl #0x2b9c60
2b9bf2 vmul.f32 s0, s0, s13
2b9bfa vfma.f32 s0, s16, s14
2b9bfe vfma.f32 s0, s16, s15
"""


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: {got!r} != {expected!r}")


def offset(v):
    if 0x0C073C6C <= v < 0x0C1E0E10:
        return v - 0x0C018000
    if 0x002B9B20 <= v < 0x002C8110:
        return v - 0x002B9B20 + 0x00B5A8
    raise ValueError(f"unmapped witness {v:#x}")


def round_f32(q):
    """Round a finite rational to binary32 with exact ties to even."""
    q = Fraction(q)
    if not q:
        return q
    a = abs(q)
    e = a.numerator.bit_length() - a.denominator.bit_length()
    if a < Fraction(2)**e:
        e -= 1
    ulp = Fraction(2)**max(-149, e - 23)
    return round(q / ulp) * ulp


def verify_arithmetic(image):
    denominator = unpack("<d", pack("<II", 0xC0000000, 0x415FFFFF))[0]
    equal(denominator, 8388607.0, "exact binary64 normalization divisor")
    value = round_f32(Fraction(4194304, int(denominator)))
    equal(pack("<f", float(value)), pack("<I", 0x3F000001), "normalized half-scale example")

    # The host model checks just the packed endpoint and pair geometry.
    packed = [1, 10, 3, 4] + [0] * 252
    reordered = [packed[0], *packed[2:], packed[1]]
    power = [reordered[0]**2]
    power.extend(round_f32(reordered[k]**2 + round_f32(reordered[k + 1]**2))
                 for k in range(1, len(reordered) - 1, 2))
    power.append(reordered[-1]**2)
    equal((len(power), power[0], power[1], power[-1]), (129, 1, 25, 100), "packed power")

    add, keep = map(Fraction, unpack_from("<2f", image, 0x07BED4))
    state = Fraction(0)
    fresh = round_f32(20 * add)
    for i in range(500):
        state = round_f32(keep * state + fresh)
        if i in (0, 499):
            expected = 0x3E999999 if i == 0 else 0x419FEAA2
            equal(pack("<f", float(state)), pack("<I", expected), f"history update {i + 1}")
    equal(tuple(sum(lo <= n < lo + 500 for n in range(1576)) for lo in (200, 1075)),
          (500, 500), "two independent update windows")


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(v):
        p = offset(v)
        result = next(md.disasm(image[p:p + 4], v, count=1), None)
        if result is None:
            raise ValueError(f"cannot decode {v:#x}")
        return result

    for line in OPS.strip().splitlines():
        address, mnemonic, operands = line.split(maxsplit=2)
        i = insn(int(address, 16))
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb {address}")
    for v, p, value, mnemonic in LITERALS:
        i = insn(v)
        op = i.operands[-1]
        equal((i.mnemonic, op.type, op.mem.base), (mnemonic, ARM_OP_MEM, ARM_REG_PC),
              f"literal load {v:#x}")
        equal(offset(((v + 4) & ~3) + op.mem.disp), p, f"literal displacement {v:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal word {p:#x}")

    equal(sum(hi - lo for lo, hi in SPANS), 56, "new data byte count")
    verify_arithmetic(image)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("ECD local spectrum: normalization, packed bins, history and five spans (56 bytes) passed")


if __name__ == "__main__":
    main()
