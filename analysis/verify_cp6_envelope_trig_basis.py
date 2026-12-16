#!/usr/bin/env python3
"""Check directly read CP6 trigonometric literals and two local arithmetic stages."""

from argparse import ArgumentParser
from decimal import Decimal, localcontext
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02D13C
PI = Decimal("3.141592653589793238462643383279502884197169399375105820974944592307816406286208998628034826")
# (first unpacked byte, ((one direct VFP load, signed k), ...)).
# k=0 is +0; k=16 is shorthand for the separately verified half-scale k=8.
POOLS = (
    (0x033744, (
        (0x2072C6, 8), (0x207046, 0), (0x207452, -4), (0x2072FA, 15),
        (0x207476, 12), (0x207312, 11), (0x207462, -12), (0x20734E, -9),
        (0x20743E, 4), (0x20731A, 7), (0x2072E2, 5), (0x2073A6, 10),
        (0x207412, -15), (0x207382, 6), (0x207396, 14), (0x20740E, -14),
        (0x2073B2, -6), (0x20738A, 2), (0x20739A, -2), (0x2073EA, -10),
        (0x207302, 9), (0x20733A, 3), (0x207342, -5), (0x207322, -11),
        (0x20736E, -13), (0x207466, -7), (0x2072EE, 1), (0x20735E, -3),
        (0x2072D2, 13), (0x207442, -1),
    )),
    (0x033FA0, (
        (0x2075F2, 11), (0x2075F6, 5), (0x20760A, 8), (0x20760E, -8),
        (0x207626, -1), (0x207636, -13), (0x207642, 13), (0x20764A, 9),
        (0x20765E, 3), (0x207666, -15), (0x20767E, 7), (0x2076A2, -14),
        (0x2078F2, 16),
    )),
    (0x033FDC, (
        (0x207AB8, 11), (0x207AC8, -13), (0x20777A, -12), (0x207782, 12),
        (0x207AE0, 3), (0x207682, -5), (0x207692, 6), (0x20768E, -11),
        (0x2076C6, -10), (0x2076BE, 10), (0x207B24, -15), (0x20772E, -9),
        (0x207B3C, 8), (0x207B44, 7), (0x20770E, 1), (0x20773E, -7),
        (0x207706, -6), (0x207B84, 13), (0x20776E, 4), (0x207792, -4),
        (0x20769E, -3), (0x2076CE, -2), (0x2076DE, 14), (0x2076B2, 2),
        (0x207BDC, -1), (0x2076AE, 15),
    )),
)
OPS = """
00200f76 add.w r7, r4, #0x6b0
00200f82 mov r1, r7
00200f86 bl #0x206e84
00200f90 mov r0, r7
00200f92 add.w r7, r4, #0x6f0
00200f98 mov r2, r7
00200f9c bl #0x207ef0
00206e8e mov r7, r0
00206e90 mov r6, r1
00207ef0 push.w {r4, r5, r6, r7, r8, lr}
002072c2 vdiv.f32 s13, s14, s15
002072ce vfma.f32 s15, s13, s14
002072d6 vmov.f32 s1, s15
002072da vmov.f32 s5, s15
002072de vfma.f32 s1, s31, s12
002072e6 vmov.f32 s7, s15
002072ea vfma.f32 s5, s31, s12
002072f2 vmov.f32 s0, s15
002072f6 vfma.f32 s7, s31, s12
002072fe vmov.f32 s3, s15
00207306 vfma.f32 s0, s31, s13
0020730a vfma.f32 s3, s31, s10
0020730e vmov.f32 s2, s15
00207316 vmov.f32 s4, s15
0020731e vmov.f32 s13, s7
00207326 vmov.f32 s7, s15
0020732a vfma.f32 s2, s31, s11
0020732e vfma.f32 s7, s31, s10
00207332 vfma.f32 s4, s31, s9
00207906 vmul.f32 s19, s3, s17
00207c18 vstr s12, [r6, #0x20]
00207c1c vstr s11, [r6, #0x38]
00207c20 vstr s15, [r6, #0x3c]
"""
EXTRA = (0x2072CA, 0x033748, "s15")
LOCAL = (
    (0x2072C6, "s14"), (0x2072D2, "s12"), (0x2072E2, "s12"), (0x2072EE, "s12"),
    (0x2072FA, "s13"), (0x207302, "s10"), (0x207312, "s11"), (0x20731A, "s9"),
    (0x207322, "s10"), (0x2078F2, "s17"),
)


def require(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def word(x):
    return unpack("<I", pack("<f", x))[0]


def f32(x):
    """Round an exact rational to nearest-even binary32 in the checked domain."""
    x = Fraction(x)
    if not x:
        return 0.0
    a = abs(x)
    p = a.numerator.bit_length() - a.denominator.bit_length()
    if a < Fraction(2) ** p:
        p -= 1
    step = Fraction(2) ** max(-149, p - 23)
    return float(round(x / step) * step)


def basis(k):
    if k == 0:
        return 0.0
    with localcontext() as ctx:
        ctx.prec = 82
        x = PI * Decimal(8 if k == 16 else k) / 32
        t = x
        s = x
        for n in range(1, 37):
            t *= -x * x / ((2 * n) * (2 * n + 1))
            s += t
    return f32(Fraction(s) / (2 if k == 16 else 1))


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(pc):
        off = pc - VIEW
        require(0x02D13C <= off < 0x039884, f"CP6 address {pc:#x}")
        z = next(md.disasm(data[off:off + 4], pc, count=1), None)
        require(z is not None, f"decode {pc:#x}")
        return z

    def literal(pc, off, reg=None):
        z = ins(pc)
        require(z.mnemonic == "vldr", f"VFP literal load {pc:#x}")
        mem = z.operands[1]
        require(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        require((((pc + 4) & ~3) + mem.mem.disp - VIEW) == off, f"literal target {pc:#x}")
        if reg is not None:
            require(z.reg_name(z.operands[0].reg) == reg, f"literal result register {pc:#x}")

    for line in OPS.strip().splitlines():
        p, op = line.split(" ", 1)
        z = ins(int(p, 16))
        require(f"{z.mnemonic} {z.op_str}" == op, f"instruction {p}")
    require(tuple((p, p + 4 * len(rows)) for p, rows in POOLS) ==
            ((0x033744, 0x0337BC), (0x033FA0, 0x033FD4), (0x033FDC, 0x034044)),
            "literal extent census")
    coeff = {}
    local = dict(LOCAL)
    for p, rows in POOLS:
        for i, (pc, k) in enumerate(rows):
            off = p + 4 * i
            literal(pc, off, local.get(pc))
            bits = unpack_from("<I", data, off)[0]
            require(bits == word(basis(k)), f"signed basis word {off:#x}")
            coeff[k] = Fraction(unpack_from("<f", data, off)[0])
    literal(*EXTRA)
    require(set(coeff) == set(range(-15, 17)), "32 distinct operands")
    require(word(float(coeff[8])) == 0x3F3504F3 and word(float(coeff[16])) == 0x3EB504F3,
            "full and half k=8")
    a, b = (Fraction(f32(q)) for q in (Fraction(13, 10), Fraction(-9, 10)))
    v = Fraction(f32(a * coeff[8]))
    reg_words = tuple(word(f32(v + b * coeff[k])) for k in (15, 13, 11, 9, 7, 5, -11, 1))
    require(word(float(v)) == 0x3F6B533B and reg_words == (
        0x3CC11B2A, 0x3D6D897E, 0x3E008597, 0x3E64E4E2,
        0x3EB25263, 0x3EFD6E3D, 0x3FDB4288, 0x3F54BDF2,
    ), "finite seed and eight fused intermediates")
    require(word(f32(v + Fraction(f32(b * coeff[15])))) == 0x3CC11B20,
            "early-rounding negative control")
    require(word(f32(a * coeff[16])) == 0x3EEB533B, "separate half-scale multiply")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    parser.add_argument("--ranges", action="store_true")
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    if args.ranges:
        for p, rows in POOLS:
            print(f"{p:#08x}\t{p + 4 * len(rows):#08x}\t{len(rows) * 4}")
    else:
        print("Verified 69 CP6 literal loads, 32 distinct basis operands and eight fused intermediates.")


if __name__ == "__main__":
    main()
