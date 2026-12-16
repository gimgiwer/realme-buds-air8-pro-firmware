#!/usr/bin/env python3
"""Verify the finite local CP0 ANF crossover and comparator in stock 1.1.0.90."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ((0x021FA4, 0x021FAC, "cp0-anf-mean-crossover-pair"),)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def fixture_fma(a, b, c):
    z = Fraction(a) * Fraction(b) + Fraction(c)
    as_f64 = float(z)
    need(Fraction(as_f64) == z, "exact dyadic intermediate in FMA fixture")
    return f32(as_f64)


def check_host_arithmetic(image):
    zero, crossover = unpack_from("<2f", image, 0x021FA4)

    def rms(a, b):
        return f32(sqrt(f32(0.5 * fixture_fma(b, b, fixture_fma(a, a, zero)))))

    def mean(a, b):
        return f32(0.5 * f32(f32(a + zero) + b))

    def compare(z, t, x, g, factor):
        rz, rt = rms(*z), rms(*t)
        mx, mg = mean(*x), mean(*g)
        use_rms = mg > crossover
        value = rz > f32(factor * rt) if use_rms else mx > f32(factor * mg)
        return use_rms, int(value), bits(rz), bits(rt), bits(mx), bits(mg)

    z, t = (2.0, 0.0), (1.0, 1.0)
    x = (0.125, 0.25)
    cross_pair = (crossover, crossover)
    high = (0.5, 0.5)
    need(compare(z, t, x, cross_pair, 1.0)
         == (False, 0, 0x3FB504F3, 0x3F800000, 0x3E400000, 0x3EB5AA1A),
         "crossover equality selects the failing mean comparison")
    need(compare(z, t, x, high, 1.0)
         == (True, 1, 0x3FB504F3, 0x3F800000, 0x3E400000, 0x3F000000),
         "above crossover selects the passing RMS comparison")
    need(compare(z, t, cross_pair, cross_pair, 1.0)[:2] == (False, 0),
         "equal means are not strictly greater")
    need(compare(t, t, x, high, 1.0)[:2] == (True, 0),
         "equal RMS values are not strictly greater")
    need(compare(z, t, (0.5, 0.5), cross_pair, 1.0)[:2] == (False, 1),
         "mean branch can independently pass")
    need(compare(z, t, x, high, 1.5)[:2] == (True, 0),
         "the shared factor applies to the tracked RMS")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation, p, raw in (
        (0x00204FCE, "vldr s8, [pc, #-0x154]", 0x021FA4, 0x00000000),
        (0x00205016, "vldr s12, [pc, #-0x198]", 0x021FA8, 0x3EB5AA1A),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock scalar word")

    instructions = """
2057a2 bl #0x204b2c
204e9e vldr s24, [r2, #0x1c]
204f0c vldr s10, [r4, #0x28]
204f4e vldr s14, [r4, #0x48]
204f7a vldr s12, [r4, #0x2c]
204fa2 vldr s9, [r4, #0x4c]
204fd2 vmov.f32 s0, s8
204fd6 vfma.f32 s0, s11, s11
204fda vmov.f32 s23, s8
204fde vfma.f32 s23, s10, s10
204fe2 vfma.f32 s0, s7, s7
204fe6 vadd.f32 s15, s15, s8
204fea vadd.f32 s14, s14, s8
204fee vmov.f32 s21, #5.000000e-01
204ff2 vfma.f32 s23, s12, s12
204ff6 vmul.f32 s0, s0, s21
204ffa vadd.f32 s18, s15, s6
204ffe vadd.f32 s19, s14, s9
205002 bl #0x2081d8
205006 vmov.f32 s22, s0
20500a vmul.f32 s0, s23, s21
20500e bl #0x2081d8
205012 vmul.f32 s15, s19, s21
20501a vmul.f32 s13, s24, s0
20501e vcmpe.f32 s15, s12
205022 vmul.f32 s18, s18, s21
205026 vmul.f32 s14, s24, s15
20502a vmrs apsr_nzcv, fpscr
20502e ite gt
205030 vcmpe.f32 s22, s13
205034 vcmpe.f32 s18, s14
205038 vmrs apsr_nzcv, fpscr
20503c ite gt
20503e movs r2, #1
205040 movs r2, #0
205042 movs r1, #0
205044 str r2, [r4, #0x14]
205046 str r1, [r4, #0x10]
205048 mov r3, r2
20504a cmp r2, #0
20504c beq.w #0x2051d2
2081e6 vsqrt.f32 s0, s15
2081ea bx lr
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic(image)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 ANF finite crossover, strict comparisons and two local state stores (8 bytes).")


if __name__ == "__main__":
    main()
