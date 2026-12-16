#!/usr/bin/env python3
"""Check optional sensor AEC post-update gains on the pinned stock image."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x1D616C, 0x1D6170), (0x1D6DDC, 0x1D6DE0), (0x1D7464, 0x1D7468),
         (0x1D7764, 0x1D7778), (0x1D7878, 0x1D7884))
LITERALS = (
    (0x54D446, 0x1D616C, 0x00000000),
    (0x54DD24, 0x1D6DDC, 0x00000000),
    (0x54E320, 0x1D7464, 0x00000000),
    (0x54E3E0, 0x1D7464, 0x00000000),
    (0x54E538, 0x1D7764, 0x467FFC00),
    (0x54E544, 0x1D7768, 0x46FFFE00),
    (0x54E55E, 0x1D776C, 0x38D1B717),
    (0x54E598, 0x1D7770, 0x3E99999A),
    (0x54E5E0, 0x1D7774, 0x3CF5C28F),
    (0x54E89C, 0x1D7878, 0x00000000),
    (0x54E604, 0x1D787C, 0x3F333333),
    (0x54E608, 0x1D7880, 0x33D6BF95),
    (0x54E780, 0x1D787C, 0x3F333333),
    (0x54E794, 0x1D7880, 0x33D6BF95),
)
OPS = """
004c1688 mov.w r8, #0
004c16f6 strd r8, r8, [sp, #0xc]
004c16fa strd r8, r8, [sp, #4]
004c1700 add r7, sp, #4
004c170a mov r3, r7
004c170e bl #0x54ba68
004c171c mov r3, r7
004c1720 bl #0x54ba68
004c1998 bl #0x54d120
0054a032 movs r1, #0xf0
0054a036 mov.w r0, #0x7d00
0054a8f2 movs r0, #0
0054a8f4 strd r0, r0, [sp, #0x10]
0054a8f8 strd r0, r0, [sp, #8]
0054a8fc add r3, sp, #8
0054a906 bl #0x54ba68
0054aa32 bl #0x54d120
0054ba70 mov sb, r1
0054ba78 mov r6, r3
0054ba86 ldrb r0, [r6, #1]
0054ba88 strb r0, [r4, #5]
0054baa2 strd r1, r0, [r4, #0x18]
0054bb26 ldrb r1, [r4, #5]
0054bb2a cbz r1, #0x54bb96
0054bb36 str.w r0, [r4, #0x8c]
0054bb46 str.w r0, [r4, #0x80]
0054bb56 str.w r0, [r4, #0x84]
0054bb66 str r0, [r4, #0x7c]
0054bb74 str r0, [r4, #0x78]
0054bb82 str.w r0, [r4, #0x90]
0054bb92 str.w r0, [r4, #0x94]
0054bbcc movw r2, #0xd70a
0054bbd0 vcvt.f32.s32 s10, s10
0054bbd4 movt r2, #0x3ba3
0054bbd8 str r2, [r4, #0x68]
0054bbec str r1, [r4, #0x50]
0054bc02 str r1, [r4, #0x54]
0054bc08 mov.w r1, #0x3f800000
0054bc1c vmov s6, sb
0054bc2c vmul.f32 s8, s6, s8
0054bc30 vdiv.f32 s6, s6, s10
0054bc34 vdiv.f32 s2, s8, s10
0054bc38 str r1, [r4, #0x5c]
0054bc3a str r1, [r4, #0x58]
0054bc52 vstr s6, [r4, #0x64]
0054bc56 vstr s2, [r4, #0x60]
0054bc62 str r1, [r3, r0]
0054d12e ldrd r5, r0, [r0, #0x10]
0054d132 ldr.w r6, [fp, #0x20]
0054d136 ldr.w sb, [fp, #0x48]
0054d13c str r0, [sp, #0x1c]
0054d13e ldr.w r0, [fp, #0x18]
0054d146 ldr.w r0, [fp, #0x1c]
0054d15a strd r6, r5, [sp, #0x34]
0054d446 vldr s16, [pc, #-0x17c]
0054d466 vmul.f32 s2, s0, s0
0054d46e vadd.f32 s2, s2, s16
0054d4a2 vadd.f32 s16, s2, s0
0054d80c ldrb.w r0, [fp, #5]
0054d812 beq.w #0x54d968
0054d81a vldr s2, [sb]
0054d826 vmul.f32 s0, s2, s0
0054d82a vstr s0, [r0]
0054dcae ldrd sl, r8, [sp, #0x18]
0054dcf6 lsls r1, r6, #2
0054dcfa bl #0x554acc
0054dcfe ldrb.w r0, [fp, #5]
0054dd06 cbz r0, #0x54dd16
0054dd08 ldr.w r2, [fp, #0x8c]
0054dd12 bl #0x54f410
0054dd24 vldr s18, [pc, #0x214]
0054dd80 vldr s0, [r6]
0054dd8a vsub.f32 s4, s4, s0
0054dd92 vstr s4, [r6]
0054ddae vmul.f32 s0, s0, s0
0054ddb2 vsub.f32 s8, s8, s4
0054ddba vadd.f32 s0, s0, s18
0054ddbe vmul.f32 s10, s4, s4
0054ddc2 vmul.f32 s4, s8, s4
0054de2e vadd.f32 s18, s6, s0
0054de42 vadd.f32 s22, s6, s10
0054de46 vadd.f32 s20, s0, s2
0054df20 bl #0x54f410
0054e014 vstr s0, [r0]
0054e018 ldrb.w r0, [fp, #5]
0054e01e beq.w #0x54e5b8
0054e022 ldr.w r0, [fp, #0x38]
0054e026 ldr.w r2, [fp, #0x7c]
0054e032 vmul.f32 s0, s0, s0
0054e036 mov.w ip, #0x64
0054e03a vstr s0, [r2]
0054e06c vmul.f32 s0, s0, s0
0054e070 vmul.f32 s2, s2, s2
0054e076 vadd.f32 s0, s2, s0
0054e07c vstr s0, [r5, #0x14]
0054e13c mul lr, r5, ip
0054e15c vstr s0, [r0]
0054e160 ldr.w r3, [fp, #0x8c]
0054e164 ldr.w r1, [fp, #0x78]
0054e170 vstr s0, [r1]
0054e1a4 vmul.f32 s0, s0, s0
0054e1a8 vmul.f32 s2, s2, s2
0054e1ae vadd.f32 s0, s2, s0
0054e1b4 vstr s0, [r7, #0x14]
0054e282 vstr s0, [r0]
0054e29c ldrd r1, r3, [fp, #0x7c]
0054e2b2 vsub.f32 s2, s2, s4
0054e2b8 vstr s2, [r1, #4]
0054e2d4 vsub.f32 s2, s2, s4
0054e2da vstr s2, [r1, #4]
0054e320 vldr s0, [pc, #0x2a0]
0054e33c vmul.f32 s4, s12, s4
0054e348 vadd.f32 s0, s4, s0
0054e3f8 vmul.f32 s6, s6, s6
0054e3fe vadd.f32 s4, s6, s4
0054e45c vmaxnm.f32 s6, s22, s2
0054e470 vldr s10, [fp, #0x64]
0054e482 vsub.f32 s8, s8, s2
0054e486 vmul.f32 s8, s8, s10
0054e48a vadd.f32 s2, s8, s2
0054e48e vstr s2, [r0, #4]
0054e4aa vsub.f32 s8, s8, s2
0054e4b0 vmul.f32 s8, s8, s10
0054e4b4 vadd.f32 s2, s8, s2
0054e4b8 vstr s2, [r0, #4]
0054e4c4 vldr s2, [fp, #0x60]
0054e4cc vmul.f32 s2, s2, s18
0054e4d4 vdiv.f32 s2, s2, s6
0054e4e0 vsub.f32 s14, s8, s2
0054e4e4 vmul.f32 s4, s2, s4
0054e4e8 vmul.f32 s12, s14, s12
0054e4ec vmul.f32 s10, s14, s10
0054e4f0 vmul.f32 s0, s2, s0
0054e4f4 vadd.f32 s2, s12, s4
0054e4f8 vadd.f32 s4, s10, s0
0054e4fc vmaxnm.f32 s0, s2, s8
0054e500 vmul.f32 s2, s0, s1
0054e504 vstr s4, [fp, #0x58]
0054e508 vstr s0, [fp, #0x5c]
0054e50c vcmp.f32 s4, s2
0054e510 vmaxnm.f32 s4, s4, s2
0054e518 vminnm.f32 s2, s4, s0
0054e51c blt #0x54e530
0054e51e vcmp.f32 s4, s0
0054e526 it gt
0054e530 vstr s2, [fp, #0x58]
0054e534 vdiv.f32 s0, s2, s0
0054e538 vldr s2, [pc, #0x388]
0054e53c ldr.w r0, [fp, #0x50]
0054e540 vcmp.f32 s0, s2
0054e544 vldr s2, [pc, #0x380]
0054e54c vselgt.f32 s2, s2, s0
0054e550 vmov.f32 s0, #5.000000e-01
0054e554 vmul.f32 s4, s2, s18
0054e558 cbz r0, #0x54e5c8
0054e55e vldr s10, [pc, #0x36c]
0054e562 vmov.f32 s12, #3.000000e+00
0054e566 mul r0, sl, sl
0054e56a vmul.f32 s10, s16, s10
0054e56e vmul.f32 s4, s4, s12
0054e572 vmul.f32 s12, s20, s20
0054e576 vadd.f32 s4, s4, s10
0054e57a vmul.f32 s10, s6, s18
0054e57e vdiv.f32 s4, s4, s6
0054e582 vadd.f32 s8, s10, s8
0054e586 mul r0, r0, sl
0054e58a vdiv.f32 s6, s12, s8
0054e594 vmaxnm.f32 s4, s4, s6
0054e598 vldr s6, [pc, #0x334]
0054e59c vminnm.f32 s4, s4, s0
0054e5a0 vmul.f32 s4, s4, s6
0054e5a8 vcvt.f32.s32 s6, s6
0054e5cc vldr s10, [fp, #0x54]
0054e5d4 vcmp.f32 s10, s12
0054e5dc ble.w #0x54e86c
0054e5e0 vldr s10, [pc, #0x2f0]
0054e5e4 vmul.f32 s10, s18, s10
0054e5e8 vcmp.f32 s4, s10
0054e5f0 ble.w #0x54e86c
0054e5f4 movs r0, #1
0054e5f6 str.w r0, [fp, #0x50]
0054e604 vldr s8, [pc, #0x3d4]
0054e608 vldr s10, [pc, #0x3d4]
0054e618 ldrd r5, r1, [fp, #0x78]
0054e61c ldr.w r6, [fp, #0x44]
0054e62c vmul.f32 s12, s12, s2
0054e630 vmul.f32 s1, s14, s0
0054e636 vminnm.f32 s12, s12, s1
0054e642 vmul.f32 s12, s12, s8
0054e646 vadd.f32 s1, s1, s6
0054e64a vmul.f32 s3, s4, s14
0054e64e vmul.f32 s14, s1, s14
0054e652 vadd.f32 s12, s12, s3
0054e656 vadd.f32 s14, s14, s10
0054e65c vdiv.f32 s12, s12, s14
0054e662 vstr s12, [r6, #-0xc]
0054e7a4 vdiv.f32 s12, s12, s14
0054e7a8 vstr s12, [r1]
0054e85c vstr s0, [r0]
0054e86c mov.w r0, #0x3e8
0054e870 mul r0, sl, r0
0054e87c vcmp.f32 s16, s2
0054e884 ble #0x54e89c
0054e886 vmul.f32 s2, s16, s0
0054e88a vmul.f32 s0, s6, s0
0054e88e vminnm.f32 s0, s2, s0
0054e892 vdiv.f32 s0, s0, s6
0054e89c vldr s0, [pc, #0x138]
0054e8a6 mul r0, sl, sl
0054e8ac mul r0, r0, sl
0054e8b8 vcvt.f32.s32 s2, s2
0054e8e8 ldr.w r6, [fp, #0x44]
0054e8f8 vadd.f32 s4, s4, s2
0054e8fe vdiv.f32 s4, s0, s4
0054e902 vstr s4, [r6, #-0xc]
0054e966 vldr s4, [r2]
0054e972 vdiv.f32 s4, s0, s4
0054e976 vstr s4, [r2]
0054e9be vldr s2, [fp, #0x54]
0054e9c2 vadd.f32 s0, s2, s0
0054e9c6 vstr s0, [fp, #0x54]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def decode_word(word):
    exponent = ((word >> 23) & 255) - 127
    return Fraction((word & 0x7FFFFF) | 0x800000) * Fraction(2)**(exponent - 23)


def f32(x):
    """Round a finite exact rational to binary32, nearest ties to even."""
    x = Fraction(x)
    if not x:
        return x
    a = abs(x)
    exponent = a.numerator.bit_length() - a.denominator.bit_length()
    if a < Fraction(2)**exponent:
        exponent -= 1
    ulp = Fraction(2)**max(exponent - 23, -149)
    return round(x / ulp) * ulp


def synthetic():
    # Finite host arithmetic only; this does not execute or emulate a firmware function.
    n, frame, sample_rate = 512, 240, 32000
    half = Fraction(1, 2)
    x, y, e, c = 1024000, 20000, max(30000, 100 * frame), 10000
    parts, p = 1, 10
    small = decode_word(0x38D1B717)
    point_three = decode_word(0x3E99999A)
    point_zero_three = decode_word(0x3CF5C28F)
    point_seven = decode_word(0x3F333333)
    eps = decode_word(0x33D6BF95)
    k = f32(Fraction(1, 20))

    def latch(old, accum, ratio):
        return old or (accum > parts and f32(ratio * y) > f32(point_zero_three * y))

    require(not latch(False, 1, k) and not latch(False, 2, point_zero_three), "both latch equalities")
    require(latch(True, 0, 0) and latch(False, 2, k), "retained and new latch")
    def selector(ratio):
        return 32767 if ratio > 16383 else ratio

    require(selector(16383) == 16383 and selector(16384) == 32767, "literal ratio selector")

    def fallback(x):
        a = f32(min(f32(x * half), f32(e * half)) / e) if x > 1000 * n else Fraction(0)
        return a, f32(a / f32(p + n**3))

    require(fallback(512000) == (0, 0), "reference energy equality")
    a, q = fallback(x)
    require(a == half and q == decode_word(0x317FFFFE), "fallback gain")

    g1 = f32(f32(f32(3 * f32(k * y)) + f32(small * x)) / e)
    g2 = f32(f32(c * c) / f32(f32(e * y) + 1))
    g = f32(point_three * min(half, max(g1, g2)))

    def active(bin_pred, bin_error):
        first = min(f32(k * bin_pred), f32(half * bin_error))
        num = f32(f32(point_seven * first) + f32(g * bin_error))
        den = f32(f32(f32(p + n**3) * bin_error) + eps)
        return f32(num / den)

    require(g2 > g1 and g == decode_word(0x3D4CCCCE), "block gain chooses correlation term")
    require((active(8, 4), active(80, 4)) ==
            (decode_word(0x3075C28E), decode_word(0x314CCCCB)), "two active bin minimum branches")

    # Two synthetic deviations for the outer update: de=(6,-4), dy=(2,-2).
    rate = f32(frame * half / sample_rate)
    z = f32(f32(rate * y) / e)
    retained = f32(1 - z)
    auto = max(1, f32(retained + f32(z * 8)))
    cross = f32(retained + f32(z * 20))
    ratio = f32(min(auto, max(f32(decode_word(0x3BA3D70A) * auto), cross)) / auto)
    require(z == decode_word(0x3B23D70A) and auto == decode_word(0x3F823D71) and
            cross == decode_word(0x3F86147B) and ratio == 1, "deviation statistics and upper clamp")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def off(addr):
        if 0x540000 <= addr < 0x557DE0:
            return 0x1C8EA0 + addr - 0x540000
        if 0x4C0000 <= addr < 0x4D2B60:
            return 0x1E780C + addr - 0x4C0000
        raise ValueError(f"Unmapped local sensor address {addr:#x}")

    def ins(addr):
        p = off(addr)
        return next(cs.disasm(data[p:p+4], addr, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    for addr, expected_off, expected_word in LITERALS:
        i = ins(addr)
        require(i is not None and i.mnemonic == "vldr", f"literal load at {addr:#x}")
        src = i.operands[1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        p = off(((addr + 4) & ~3) + src.mem.disp)
        require(p == expected_off and unpack_from("<I", data, p)[0] == expected_word,
                f"literal value and address at {addr:#x}")
    require({off + j for _, off, _ in LITERALS for j in range(4)} ==
            {p for start, end in SPANS for p in range(start, end)}, "exact literal span coverage")
    synthetic()
    print("AEC optional gains: option off in inspected presets; verified two write paths and 44 data bytes")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
