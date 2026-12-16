#!/usr/bin/env python3
"""Verify the ordinary CP0 ANF paired trackers and level update schedule."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = (
    (0x021F9C, 0x021FA4, "cp0-anf-second-tracker-ema-pair"),
    (0x022400, 0x02240C, "cp0-anf-first-tracker-and-shared-rise"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def fma_fixture(a, b, c):
    z = Fraction(a) * Fraction(b) + Fraction(c)
    as_f64 = float(z)
    need(Fraction(as_f64) == z, "exact dyadic intermediate in FMA fixture")
    return f32(as_f64)


def check_host_arithmetic(image):
    rise = unpack_from("<f", image, 0x022408)[0]
    feed, hold = unpack_from("<2f", image, 0x022400)

    def gain(x, g, count, factor, limit):
        if x < g:
            return fma_fixture(g, 0.75, f32(x * 0.25)), 0
        if x < f32(factor * g):
            return fma_fixture(g, 0.875, f32(x * 0.125)), 0
        count += 1
        return (min(1.0, f32(g + rise)) if count > limit else g), count

    cases = (
        (0.25, 0.75, 9, 2.0, 3, 0x3F200000, 0),
        (0.75, 0.5, 9, 2.0, 3, 0x3F080000, 0),
        (1.0, 0.5, 2, 2.0, 3, 0x3F000000, 3),
        (1.0, 0.5, 3, 2.0, 3, 0x3F041893, 4),
        (1.0, f32(0.995), 3, 1.0, 3, 0x3F800000, 4),
    )
    for x, g, c, k, limit, word, count_out in cases:
        out, count = gain(x, g, c, k, limit)
        need((bits(out), count) == (word, count_out), "independent finite level example")
    need(bits(fma_fixture(0.875, hold, f32(0.5 * feed))) == 0x3F566666,
         "separate fixed tracker EMA")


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
        (0x00204F8A, "vldr s13, [pc, #-0x118]", 0x021F9C, 0x3DCCCCCD),
        (0x00204F8E, "vldr s9, [pc, #-0x118]", 0x021FA0, 0x3F666666),
        (0x00205154, "vldr s14, [pc, #0x180]", 0x022400, 0x3DCCCCCD),
        (0x00205158, "vldr s13, [pc, #0x180]", 0x022404, 0x3F666666),
        (0x0020522E, "vldr s8, [pc, #0xb0]", 0x022408, 0x3C83126F),
        (0x00205298, "vldr s12, [pc, #0x44]", 0x022408, 0x3C83126F),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock scalar word")

    instructions = """
2057a2 bl #0x204b2c
204e92 vldr s4, [r2, #0x18]
204e96 vldr s9, [r2, #0x14]
204e9a vldr s8, [r2, #0x24]
204ea2 ldr.w ip, [r2, #0x28]
204f0c vldr s10, [r4, #0x28]
204f10 vstr s5, [r4, #0x34]
204f14 vcmpe.f32 s11, s10
204f18 vmrs apsr_nzcv, fpscr
204f20 bmi.w #0x205154
204f24 vldr s14, [r4, #0x30]
204f28 vmul.f32 s14, s4, s14
204f2c vcmpe.f32 s11, s14
204f30 vmrs apsr_nzcv, fpscr
204f34 bpl #0x204f4e
204f36 vmov.f32 s14, #1.000000e+00
204f3a vsub.f32 s14, s14, s9
204f3e vmul.f32 s14, s14, s11
204f42 vfma.f32 s14, s9, s10
204f4a vstr s14, [r4, #0x28]
20515c vmul.f32 s14, s11, s14
205160 vfma.f32 s14, s10, s13
205168 vstr s14, [r4, #0x28]
204f4e vldr s14, [r4, #0x48]
204f52 vcmpe.f32 s15, s14
204f56 vmrs apsr_nzcv, fpscr
204f5a bmi.w #0x20517c
20516c vldr s14, [r4, #0x48]
205170 vcmpe.f32 s15, s14
205174 vmrs apsr_nzcv, fpscr
205178 bpl.w #0x204f5e
204f5e vmul.f32 s13, s8, s14
204f62 vcmpe.f32 s15, s13
204f66 vmrs apsr_nzcv, fpscr
204f6a bmi.w #0x205252
20517c vmov.f32 s13, #2.500000e-01
205180 vmul.f32 s13, s15, s13
205184 vmov.f32 s12, #7.500000e-01
205188 vfma.f32 s13, s14, s12
20518c movs r3, #0
20518e str r3, [r4, #0x20]
205194 vstr s13, [r4, #0x48]
205252 vmov.f32 s13, #1.250000e-01
205256 vmul.f32 s13, s15, s13
20525a vmov.f32 s12, #8.750000e-01
20525e b #0x205188
204f6e ldr r3, [r4, #0x20]
204f70 adds r3, #1
204f72 cmp ip, r3
204f74 str r3, [r4, #0x20]
204f76 blo.w #0x205298
20529c vadd.f32 s14, s14, s12
2052a0 vmov.f32 s13, #1.000000e+00
2052a4 vcmpe.f32 s14, s13
2052a8 vmrs apsr_nzcv, fpscr
2052ac it le
2052ae vmov.f32 s13, s14
2052b2 vmov.f32 s14, s13
2052b6 vstr s13, [r4, #0x48]
2052ba b #0x204f7a
204f7a vldr s12, [r4, #0x2c]
204f7e vcmpe.f32 s12, s7
204f82 vmrs apsr_nzcv, fpscr
204f86 ble.w #0x2051a8
205190 vldr s12, [r4, #0x2c]
205198 vcmpe.f32 s12, s7
20519c vmrs apsr_nzcv, fpscr
2051a4 bgt.w #0x204f8a
204f92 vmul.f32 s13, s7, s13
204f96 vfma.f32 s13, s12, s9
204f9e vstr s13, [r4, #0x2c]
2051a8 vmul.f32 s13, s4, s5
2051ac vcmpe.f32 s13, s7
2051b0 vmrs apsr_nzcv, fpscr
2051b4 ble.w #0x204fa2
2051b8 vmov.f32 s13, #1.000000e+00
2051bc vsub.f32 s13, s13, s9
2051c0 vmul.f32 s13, s13, s7
2051c4 vfma.f32 s13, s9, s12
2051cc vstr s13, [r4, #0x2c]
204fa2 vldr s9, [r4, #0x4c]
204fa6 vcmpe.f32 s9, s6
204faa vmrs apsr_nzcv, fpscr
204fae ble.w #0x205206
204fb2 vmov.f32 s13, #2.500000e-01
204fb6 vmul.f32 s13, s6, s13
204fba vmov.f32 s8, #7.500000e-01
204fbe vfma.f32 s13, s9, s8
204fc2 movs r3, #0
204fc4 str r3, [r4, #0x24]
204fca vstr s13, [r4, #0x4c]
205206 vmul.f32 s8, s8, s9
20520a vcmpe.f32 s8, s6
20520e vmrs apsr_nzcv, fpscr
205212 ble #0x205222
205214 vmov.f32 s13, #1.250000e-01
205218 vmul.f32 s13, s6, s13
20521c vmov.f32 s8, #8.750000e-01
205220 b #0x204fbe
205222 ldr r3, [r4, #0x24]
205224 adds r3, #1
205226 cmp ip, r3
205228 str r3, [r4, #0x24]
20522a bhs.w #0x204fce
205232 vadd.f32 s9, s9, s8
205236 vmov.f32 s13, #1.000000e+00
20523a vcmpe.f32 s9, s13
20523e vmrs apsr_nzcv, fpscr
205242 it le
205244 vmov.f32 s13, s9
20524c vstr s13, [r4, #0x4c]
"""
    for line in instructions.strip().splitlines():
        anchor, operation = line.split(" ", 1)
        ins(int(anchor, 16), operation)
    check_host_arithmetic(image)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 ANF: paired trackers, two blend rates and delayed finite rise verified")
