#!/usr/bin/env python3
"""Verify the slot-0 sigmoid/tanh wrappers that store signed 16-bit values."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import floor, trunc
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = (
    (0x01FBA0, 0x01FBA4, "cp0-float-sigmoid-table-pointer"),
    (0x01FBD0, 0x01FBD4, "cp0-quantized-sigmoid-table-pointer"),
    (0x01FBEC, 0x01FBF4, "cp0-float-tanh-grid-and-table-pointer"),
    (0x01FC20, 0x01FC28, "cp0-quantized-tanh-grid-and-table-pointer"),
)
CODE_WINDOWS = (
    (0x00200CEC, 0x00200ECC),
    (0x00202A7C, 0x00202AA6),
    (0x00202ACC, 0x00202AF6),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def check_host_arithmetic(image):
    def one_value(table, bound, grid, x, q):
        u = f32(f32(min(bound, max(-bound, x)) + bound) * grid)
        i = floor(u)
        remainder = f32(u - i)
        delta = f32(table[i + 1] - table[i])
        fused = Fraction(delta) * Fraction(remainder) + Fraction(table[i])
        as_f64 = float(fused)
        need(Fraction(as_f64) == fused, "FMA fixture must be exactly representable before f32 rounding")
        return quantize(f32(f32(as_f64) * (1 << (15 - q))))

    def quantize(x):
        unbounded = trunc(f32(x + (0.5 if x > 0 else -0.5)))
        return unbounded, max(-32768, min(32767, unbounded))

    sigmoid = unpack_from("<322f", image, 0x242DF8)
    tanh = unpack_from("<386f", image, 0x243300)
    need(
        [one_value(sigmoid, 10, 16, x, 7)[1] for x in (-10, -0.09375, 0, 0.09375, 10)]
        == [0, 122, 128, 134, 256],
        "stored sigmoid values on a five-sample synthetic vector",
    )
    need(
        [one_value(tanh, 6, 32, x, 0) for x in (-6, -0.046875, 0, 0.046875, 6)]
        == [(-32768, -32768), (-1535, -1535), (0, 0), (1535, 1535), (32768, 32767)],
        "stored tanh values, half-grid interpolation and positive endpoint saturation",
    )
    need([quantize(x)[1] for x in (-1.5, 0, 1.5)] == [-2, 0, 2], "synthetic signed half-bias")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = ((a + 4) & ~3) + m.mem.disp - CP0
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    for a, end in CODE_WINDOWS:
        p = a - CP0
        decoded = tuple(md.disasm(image[p:p + end - a], a))
        need(decoded and decoded[-1].address + decoded[-1].size == end, f"{a:#x}: decoded bounds")

    literal(0x00202A64, "ldr r3, [pc, #0x10]", 0x01FBA0, 0x200CCE74)
    literal(0x00202AB0, "vldr s3, [pc, #0x10]", 0x01FBEC, 0x42000000)
    literal(0x00202AB4, "ldr r3, [pc, #0x10]", 0x01FBF0, 0x200CD37C)
    literal(0x00202A94, "ldr r3, [pc, #0x10]", 0x01FBD0, 0x200CCE74)
    literal(0x00202AE4, "vldr s3, [pc, #0x10]", 0x01FC20, 0x42000000)
    literal(0x00202AE8, "ldr r3, [pc, #0x10]", 0x01FC24, 0x200CD37C)

    instructions = """
202a72 b.w #0x200b84
202abe b.w #0x200b84
202a7c rsb.w r3, r3, #0xf
202a80 mov.w ip, #1
202a84 lsl.w r3, ip, r3
202a88 vmov s4, r3
202a8c vmov.f32 s2, #1.000000e+01
202a90 vcvt.f32.s32 s4, s4
202a96 vmov.f32 s3, #1.600000e+01
202a9a vmov.f32 s1, s2
202a9e vmov.f32 s0, #-1.000000e+01
202aa2 b.w #0x200cec
202acc rsb.w r3, r3, #0xf
202ad0 mov.w ip, #1
202ad4 lsl.w r3, ip, r3
202ad8 vmov s4, r3
202adc vmov.f32 s2, #6.000000e+00
202ae0 vcvt.f32.s32 s4, s4
202aea vmov.f32 s1, s2
202aee vmov.f32 s0, #-6.000000e+00
202af2 b.w #0x200cec
200cec push.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}
200cf0 bic r4, r2, #1
200cf4 cmp r4, #0
200cfa mov r7, r2
200cfc vmov.f32 s19, s0
200d00 vmov.f32 s18, s1
200d04 vmov.f32 s22, s2
200d08 vmov.f32 s21, s3
200d0c vmov.f32 s20, s4
200d10 mov r8, r0
200d12 mov r6, r1
200d14 mov fp, r3
200d16 ble.w #0x200ec8
200d1c vmov.f32 s23, #5.000000e-01
200d24 add.w r4, r1, r4, lsl #1
200d28 vldr s17, [sl]
200d2c vldr s16, [sl, #4]
200d30 vcmpe.f32 s19, s17
200d34 vmrs apsr_nzcv, fpscr
200d38 it gt
200d3a vmov.f32 s17, s19
200d3e vcmpe.f32 s19, s16
200d42 vmrs apsr_nzcv, fpscr
200d46 vcmpe.f32 s18, s17
200d4a it gt
200d4c vmov.f32 s16, s19
200d50 vmrs apsr_nzcv, fpscr
200d54 it mi
200d56 vmov.f32 s17, s18
200d5a vadd.f32 s17, s17, s22
200d5e vcmpe.f32 s18, s16
200d62 vmrs apsr_nzcv, fpscr
200d66 vmul.f32 s17, s17, s21
200d6a it mi
200d6c vmov.f32 s16, s18
200d74 vadd.f32 s16, s16, s22
200d78 bl #0x2081f8
200d7c vmul.f32 s16, s16, s21
200d88 bl #0x2081f8
2081f8 vrintm.f32 s0, s0
2081fc bx lr
200d8c vcvt.s32.f32 s15, s24
200d90 vsub.f32 s17, s17, s24
200d98 add.w r3, fp, r3, lsl #2
200d9c vldr s15, [r3]
200da0 vldr s13, [r3, #4]
200da4 vsub.f32 s13, s13, s15
200dac vfma.f32 s15, s13, s17
200db0 add.w sb, sb, #4
200db4 add.w sl, sl, #8
200dc0 vldr s13, [r3, #4]
200dc8 vldr s15, [r3]
200dcc vsub.f32 s16, s16, s0
200dd0 vsub.f32 s13, s13, s15
200dd4 vmul.f32 s14, s20, s14
200dd8 vfma.f32 s15, s13, s16
200ddc vcmpe.f32 s14, #0
200de0 vmul.f32 s15, s20, s15
200de8 it gt
200dea vadd.f32 s14, s14, s23
200dee vcmpe.f32 s15, #0
200df2 it le
200df4 vsub.f32 s14, s14, s23
200dfc ite gt
200dfe vadd.f32 s15, s15, s23
200e02 vsub.f32 s15, s15, s23
200e06 vcvt.s32.f32 s14, s14
200e0a vcvt.s32.f32 s15, s15
200e12 ssat ip, #0x10, ip
200e16 strh ip, [sb, #-0x4]
200e1a cmp sb, r4
200e20 ssat ip, #0x10, ip
200e24 strh ip, [sb, #-0x2]
200e28 bne.w #0x200d28
200e2c bic r5, r5, #1
200e30 adds r5, #2
200e32 cmp r7, r5
200e34 bgt #0x200e3e
200e3e add.w r8, r8, r5, lsl #2
200e42 vldr s15, [r8]
200e46 vcmpe.f32 s15, s19
200e4a vmrs apsr_nzcv, fpscr
200e4e it pl
200e50 vmov.f32 s19, s15
200e54 vcmpe.f32 s18, s19
200e58 vmrs apsr_nzcv, fpscr
200e5c ite pl
200e5e vmov.f32 s16, s19
200e62 vmov.f32 s16, s18
200e66 vadd.f32 s16, s16, s22
200e6a vmul.f32 s16, s16, s21
200e72 bl #0x2081f8
200e76 vcvt.s32.f32 s15, s0
200e7a vsub.f32 s16, s16, s0
200e82 add.w fp, fp, r3, lsl #2
200e86 vldr s15, [fp]
200e8a vldr s14, [fp, #4]
200e8e vsub.f32 s14, s14, s15
200e92 vfma.f32 s15, s14, s16
200e96 vmov.f32 s14, #5.000000e-01
200e9a vmul.f32 s15, s15, s20
200ea2 vcmpe.f32 s15, #0
200eaa ite gt
200eac vadd.f32 s15, s15, s14
200eb0 vsub.f32 s15, s15, s14
200eb4 vcvt.s32.f32 s15, s15
200ebc ssat r3, #0x10, r3
200ec0 strh.w r3, [r6, r5, lsl #1]
200ec8 movs r5, #0
200eca b #0x200e32
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic(image)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 sigmoid/tanh: wrapper literals, pair and tail math, and signed16 output verified")
