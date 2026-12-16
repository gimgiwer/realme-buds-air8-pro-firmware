#!/usr/bin/env python3
"""Verify the sensor's ordinary finite binary32 exp-like and log-like helpers."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

EXP = (0x40549A78, 0, 0xC2FC0000, 0x42F28C51, 0x409AF5F8, 0x41DDD2FE, 0xBFBEBC8D, 0x4B000000)
LOG = (0x34000000, 0x3EB444F9, 0xBFBFBF75, 0xBFDCE9A3, 0xC2F87377, 0x3E9A209B)
OPS = """
54f0a4 vldr s2, [pc, #0x64]
54f0a8 vldr s4, [pc, #0x68]
54f0ac vmul.f32 s0, s0, s2
54f0b0 vmov.f32 s2, #1.000000e+00
54f0b4 vcmp.f32 s0, #0
54f0b8 vmaxnm.f32 s0, s0, s4
54f0bc vrintz.f32 s4, s0
54f0c0 vldr s6, [pc, #0x4c]
54f0c4 vmrs apsr_nzcv, fpscr
54f0c8 it lt
54f0ca vmov.f32 s6, s2
54f0ce vsub.f32 s2, s0, s4
54f0d2 vldr s4, [pc, #0x48]
54f0d6 vadd.f32 s2, s2, s6
54f0da vldr s6, [pc, #0x44]
54f0de vsub.f32 s4, s4, s2
54f0e2 vldr s8, [pc, #0x40]
54f0e6 vdiv.f32 s4, s6, s4
54f0ea vldr s6, [pc, #0x2c]
54f0ee vmul.f32 s2, s2, s8
54f0f2 vadd.f32 s0, s0, s6
54f0f6 vadd.f32 s0, s0, s2
54f0fa vldr s2, [pc, #0x2c]
54f0fe vadd.f32 s0, s0, s4
54f102 vmul.f32 s0, s0, s2
54f106 vcvt.u32.f32 s0, s0
54f10a bx lr
54f12c vmov r0, s0
54f130 movs r1, #0x7e
54f132 bfi r0, r1, #0x17, #9
54f136 vmov s2, r0
54f13a vldr s4, [pc, #0x40]
54f13e vldr s6, [pc, #0x44]
54f142 vadd.f32 s4, s2, s4
54f146 vcvt.f32.u32 s0, s0
54f14a vdiv.f32 s4, s6, s4
54f14e vldr s6, [pc, #0x28]
54f152 vldr s8, [pc, #0x34]
54f156 vmul.f32 s0, s0, s6
54f15a vldr s6, [pc, #0x24]
54f15e vadd.f32 s0, s0, s8
54f162 vmul.f32 s2, s2, s6
54f166 vadd.f32 s0, s0, s2
54f16a vldr s2, [pc, #0x20]
54f16e vadd.f32 s0, s0, s4
54f172 vmul.f32 s0, s0, s2
54f176 bx lr
54aac8 vldr s2, [pc, #0x22c]
54aad0 vldr s0, [r1, #4]
54aad6 vmul.f32 s0, s0, s2
54aada bl #0x54f0a4
54aae2 vstr s0, [r8, #0x14]
4c8518 vldr s2, [pc, #0x1b0]
4c8530 vmul.f32 s4, s4, s2
4c859a vsqrt.f32 s0, s0
4c859e lsrs r0, r0, #1
4c85a4 vldr s2, [r4, #0x1c]
4c85ac vmul.f32 s2, s2, s4
4c85b0 vdiv.f32 s0, s0, s2
4c85b4 bl #0x54f12c
4c85bc vmov.f32 s2, #2.000000e+01
4c85c4 vmul.f32 s0, s0, s2
"""
LAYOUT = ((0x004C0000, 0x1E780C), (0x00540000, 0x1C8EA0))


def file_offset(va):
    base, start = next((base, start) for base, start in reversed(LAYOUT) if va >= base)
    return va - base + start


def word(value):
    return unpack("<I", pack("<f", value))[0]


def rational(bits):
    return Fraction(unpack("<f", pack("<I", bits))[0])


def rn(value):
    """Select the nearest binary32 value with exact rational tie-breaking."""
    if not value:
        return Fraction(0)
    if value < 0:
        return -rn(-value)
    approx = word(float(value))
    best = min(range(max(0, approx-1), approx+2),
               key=lambda i: (abs(rational(i) - value), i & 1))
    return rational(best)


def exp_like(z, p):
    alpha, zero, low, bias, denominator, numerator, slope, scale = p
    v = rn(z*alpha)
    x = max(v, low)
    r = rn(rn(x - int(x)) + (1 if v < 0 else zero))
    a = rn(numerator/rn(denominator-r))
    b = rn(r*slope)
    c = rn(rn(rn(x+bias)+b)+a)
    return rational(int(rn(c*scale))), v, r


def log_like(z, p):
    scale, bias, slope, numerator, offset, finish = p
    bits = word(z)
    m = rational((bits & 0x7FFFFF) | 0x3F000000)
    a = rn(numerator/rn(m+bias))
    b = rn(rn(Fraction(bits))*scale)
    c = rn(m*slope)
    return rn(rn(rn(rn(b+offset)+c)+a)*finish)


def fixture(exp_constants, log_constants):
    e = tuple(map(rational, exp_constants))
    l = tuple(map(rational, log_constants))
    for db, gain_bits, db_back in (
        (-13, 0x3E653C40, 0xC15004FE),
        (-6, 0x3F004D80, 0xC0C00126),
        (0, 0x3F800000, 0xB770D2F2),
        (6, 0x3FFF6540, 0x40C0000C),
    ):
        z = rn(db*rational(0x3D4CCCCD))
        gain, _, _ = exp_like(z, e)
        assert word(gain) == gain_bits
        assert word(rn(20*log_like(gain, l))) == db_back

    for u, want_l, back_u in (
        (0x3F000000, 0xBE9A20B3, 0x3F000080),
        (0x3F800000, 0xB540A8C2, 0x3F800080),
        (0x40000000, 0x3E9A2083, 0x40000080),
    ):
        z = log_like(rational(u), l)
        assert word(z) == want_l
        assert word(exp_like(z, e)[0]) == back_u

    g, v, r = exp_like(rational(0xBE9A209B), e)
    assert (word(g), v, r) == (0x3F0000C0, -1, 1)
    g, v, r = exp_like(rational(0x3E9A209B), e)
    assert (word(g), v, r) == (0x40000000, 1, 0)
    # One synthetic nonzero bin: (2^46)(2^-46) = 1, sqrt(1) = 1.
    z = rn(1/rational(0x42AF453B))
    assert word(z) == 0x3C3AF4F1
    assert word(log_like(z, l)) == 0xBFF8A9AE
    assert word(rn(20*log_like(z, l))) == 0xC21B6A0D


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    instructions = {}
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ofs = file_offset(va)
        ins = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (p, ins.mnemonic, ins.op_str)
        instructions[va] = ins
    groups = (
        (0x54F10C, (0x54F0A4, 0x54F0C0, 0x54F0A8, 0x54F0EA, 0x54F0D2, 0x54F0DA,
                    0x54F0E2, 0x54F0FA), EXP),
        (0x54F178, (0x54F14E, 0x54F13A, 0x54F15A, 0x54F13E, 0x54F152, 0x54F16A), LOG),
        (0x54ACF8, (0x54AAC8,), (0x3D4CCCCD,)),
        (0x4C86CC, (0x4C8518,), (0x28800000,)),
    )
    for base, uses, expected in groups:
        for i, (use, bits) in enumerate(zip(uses, expected, strict=True)):
            ins = instructions[use]
            op = ins.operands[1]
            assert op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
            dest = ((use + 4) & ~3) + op.mem.disp
            assert dest == base + 4*i
            assert unpack_from("<I", image, file_offset(dest))[0] == bits
    fixture(EXP, LOG)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor base-10 verification failed: {error}\n")
    print("ok: binary32 helpers, finite branch order, EQ and environment fixtures")


if __name__ == "__main__":
    main()
