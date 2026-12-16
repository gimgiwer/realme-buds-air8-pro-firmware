#!/usr/bin/env python3
"""Verify normal real-FFT interior split/merge order and rounded paired examples."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

TABLES = (
    (64, 0x1E20EC, 0x540152, 0x540164, 0x2030158C, 64946735, 1125899906842624),
    (128, 0x1E22EC, 0x5400E4, 0x5400F8, 0x2030178C, 64946735, 1125899906842624),
    (256, 0x1E26EC, 0x54011C, 0x540130, 0x20301B8C, 4717657, 70368744177664),
)
OPS = """
5400e4 ldr r2, [pc, #0x10]
5400e8 str r2, [r3, #0x14]
54011c ldr r2, [pc, #0x10]
540120 str r2, [r3, #0x14]
540152 ldr r2, [pc, #0x10]
540156 str r2, [r3, #0x14]
540e7a vmov.f32 s8, #5.000000e-01
540e8e ldr r3, [r0, #0x14]
540e90 ldrh.w lr, [r0]
540e9c add.w lr, lr, #-1
540ea0 add.w r0, r3, #0x10
540ea4 add.w r3, r1, lr, lsl #3
540ea8 subs r3, #8
540eaa adds r1, #0x10
540eac add.w ip, r2, #0x10
540eb0 vldr s14, [r1, #-8]
540eb4 vldr s13, [r3, #0xc]
540eb8 vldr s15, [r3, #8]
540ebc vldr s9, [r1, #-4]
540ec0 vldr s12, [r0, #-8]
540ec4 vldr s11, [r0, #-4]
540ec8 vsub.f32 s10, s15, s14
540ecc vadd.f32 s15, s15, s14
540ed0 vsub.f32 s14, s9, s13
540ed4 vfma.f32 s15, s12, s10
540ed8 vadd.f32 s13, s13, s9
540edc vfma.f32 s14, s11, s10
540ee0 vfma.f32 s15, s11, s13
540ee4 vfms.f32 s14, s12, s13
540ee8 vmul.f32 s15, s15, s8
540eec vmul.f32 s14, s14, s8
540ef0 add.w lr, lr, #-1
540ef8 add.w ip, ip, #8
540efc add.w r0, r0, #8
540f00 add.w r1, r1, #8
540f04 sub.w r3, r3, #8
540f08 vstr s15, [ip, #-0x10]
540f0c vstr s14, [ip, #-0xc]
540f10 bgt #0x540eb0
540f20 vmov.f32 s8, #5.000000e-01
540f34 ldrh.w ip, [r0]
540f38 ldr r0, [r0, #0x14]
540f3a add.w ip, ip, #-1
540f4a lsl.w r3, ip, #3
540f50 subs r3, #8
540f52 add r3, r1
540f54 adds r0, #0x10
540f56 adds r2, #0x10
540f58 adds r1, #0x10
540f5a vldr s14, [r1, #-8]
540f5e vldr s13, [r3, #0xc]
540f62 vldr s15, [r3, #8]
540f66 vldr s9, [r1, #-4]
540f6a vldr s12, [r0, #-8]
540f6e vldr s11, [r0, #-4]
540f72 vsub.f32 s10, s14, s15
540f76 vadd.f32 s15, s15, s14
540f7a vsub.f32 s14, s9, s13
540f7e vfms.f32 s15, s12, s10
540f82 vadd.f32 s13, s13, s9
540f86 vfma.f32 s14, s11, s10
540f8a vfms.f32 s15, s11, s13
540f8e vfms.f32 s14, s12, s13
540f92 vmul.f32 s15, s15, s8
540f96 vmul.f32 s14, s14, s8
540f9a subs.w ip, ip, #1
540f9e add.w r2, r2, #8
540fa2 add.w r0, r0, #8
540fa6 add.w r1, r1, #8
540faa sub.w r3, r3, #8
540fae vstr s15, [r2, #-0x10]
540fb2 vstr s14, [r2, #-0xc]
540fb6 bne #0x540f5a
"""


def word(x):
    return unpack("<I", pack("<f", x))[0]


def rational(u):
    return Fraction(unpack("<f", pack("<I", u))[0])


def rn(v):
    if not v:
        return Fraction(0)
    if v < 0:
        return -rn(-v)
    approx = word(float(v))
    best = min(range(max(0, approx-1), approx+2),
               key=lambda i: (abs(rational(i)-v), i & 1))
    return rational(best)


def transform_pair(first, opposite, twiddle, inverse=False):
    a, b = first
    c, d = opposite
    s, t = twiddle
    delta = rn(a-c if inverse else c-a)
    real_sum, imag_delta, imag_sum = rn(c+a), rn(b-d), rn(d+b)
    if inverse:
        real = rn(real_sum-s*delta)
        real = rn(real-t*imag_sum)
    else:
        real = rn(real_sum+s*delta)
        real = rn(real+t*imag_sum)
    imag = rn(imag_delta+t*delta)
    imag = rn(imag-s*imag_sum)
    return rn(real/2), rn(imag/2)


def fixture(twiddles):
    for m, coefficients in twiddles.items():
        mid = coefficients[m//2]
        assert mid == (1, 0)
        pair = (Fraction(1, 2), Fraction(3, 4))
        w = transform_pair(pair, pair, mid)
        assert w == (pair[0], -pair[1])
        assert transform_pair(w, w, mid, inverse=True) == pair
    m, j = 256, 17
    a = (Fraction(1, 2), Fraction(-1, 4))
    b = (Fraction(3, 2), Fraction(3, 4))
    s = twiddles[m][j]
    t = twiddles[m][m-j]
    x = transform_pair(a, b, s)
    y = transform_pair(b, a, t)
    assert (*map(word, s), *map(word, t)) == (0x3E541501, 0x3F7A7302, 0x3E541501, 0xBF7A7302)
    assert tuple(map(word, x)) == (0x3FAC8FB0, 0xBD803E78)
    assert tuple(map(word, y)) == (0x3F26E0A0, 0x3F6FF831)
    assert tuple(map(word, transform_pair(x, y, s, inverse=True))) == (0x3F000000, 0xBE800001)
    assert tuple(map(word, transform_pair(y, x, t, inverse=True))) == (0x3FC00000, 0x3F400000)


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    instructions = {}
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ofs = va - 0x00540000 + 0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (p, ins.mnemonic, ins.op_str)
        instructions[va] = ins
    twiddles = {}
    for m, offset, use, literal, address, num, den in TABLES:
        ins = instructions[use]
        op = ins.operands[1]
        assert op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
        assert ((use + 4) & ~3) + op.mem.disp == literal
        assert unpack_from("<I", image, literal-0x00540000+0x1C8EA0)[0] == address
        assert address - 0x20300140 + 0x1E0CA0 == offset
        pairs = [tuple(map(rational, unpack_from("<2I", image, offset+8*j)))
                 for j in range(m)]
        assert pairs[0] == (0, 1)
        assert all(pairs[k] == (pairs[m-k][0], -pairs[m-k][1]) for k in range(1, m))
        assert max(abs(s*s+c*c-1) for s, c in pairs) == Fraction(num, den)
        twiddles[m] = pairs
    fixture(twiddles)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor real FFT interior verification failed: {error}\n")
    print("ok: mirrored real FFT split/merge, exact stored pair symmetry and rounded fixtures")


if __name__ == "__main__":
    main()
