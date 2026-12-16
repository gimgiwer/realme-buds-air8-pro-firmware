#!/usr/bin/env python3
"""Verify the finite local CP0 post-filter run gain construction before transpose."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import exp_model, log_model

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ()


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def host_fma(a, b, c):
    z = Fraction(a) * Fraction(b) + Fraction(c)
    as_f64 = float(z)
    need(Fraction(as_f64) == z, "exact dyadic intermediate in FMA fixture")
    return f32(as_f64)


def check_host_arithmetic(image):
    eps = unpack_from("<f", image, 0x023F24)[0]

    def curve(h, base, scale):
        odds = f32(scale / f32(h + eps))
        return f32(base + f32(f32(1.0-base) / f32(1.0+odds)))

    def shape(global_gain, run_gain, ratio, multiplier):
        b = host_fma(-run_gain, global_gain, 1.0)
        e = float(exp_model(Fraction(-ratio)))
        u = f32(f32(f32(1.0+ratio)*e)*b)
        local = f32(1.0/f32(1.0+f32(u/f32(1.0-b))))
        logarithm = float(log_model(Fraction(local)))
        exponent = f32(logarithm*multiplier)
        return b, e, local, float(exp_model(Fraction(exponent)))

    g = curve(0.5, 0.25, 0.25)
    head, tail = curve(0.5, 0.5, 0.5), curve(0.5, 0.25, 1.0)
    need((g, head, tail) == (0.75, 0.75, 0.5), "three synthetic curve parameter pairs")
    h = shape(g, head, 0.5, 0.5)
    t = shape(g, tail, 0.5, 0.5)
    need(tuple(map(bits, h)) == (0x3EE00000, 0x3F1B4598, 0x3F15EA95, 0x3F43E78E),
         "finite head shape and subsequent local log/exp")
    need(tuple(map(bits, t)) == (0x3F200000, 0x3F1B4598, 0x3ECB78A2, 0x3F2161EC),
         "finite tail shape and subsequent local log/exp")
    need(bits(f32(sqrt(h[2]))) == 0x3F43E78F, "direct square root is a distinct rounding route")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation in (
        (0x00206E20, "vldr s10, [pc, #-0x28]"),
        (0x00206E94, "vldr s10, [pc, #-0x9c]"),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == 0x023F24 and unpack_from("<I", image, off)[0] == 0x2EDBE6FF,
             f"{a:#x}: reused epsilon word")

    instructions = """
206cd4 ldrd r8, r7, [r5, #0xc]
206d5a ldr r1, [r5, #0x64]
206d5c ldr r6, [r5, #0x18]
206dae add.w r3, r6, #0x64
206e24 vldr s7, [r1, #0x58]
206e28 vldr s11, [r1, #0x54]
206e2c vdiv.f32 s9, s15, s14
206e30 mov r4, r8
206e32 mov r0, r8
206e34 mov r2, r6
206e36 vmov.f32 s12, #1.000000e+00
206e3a vcmpe.f32 s13, s9
206e3e vmrs apsr_nzcv, fpscr
206e42 it le
206e44 vmov.f32 s13, s9
206e48 vadd.f32 s13, s13, s10
206e4c vsub.f32 s8, s12, s11
206e50 vdiv.f32 s15, s7, s13
206e54 vadd.f32 s15, s15, s12
206e58 vdiv.f32 s13, s8, s15
206e5c vadd.f32 s13, s13, s11
206e60 vldmia r2!, {s15}
206e64 vldr s11, [r1, #0x64]
206e68 vldr s9, [r1, #0x5c]
206e6c vadd.f32 s15, s15, s10
206e70 cmp r3, r2
206e72 vdiv.f32 s14, s11, s15
206e76 vsub.f32 s11, s12, s9
206e7a vadd.f32 s14, s14, s12
206e7e vdiv.f32 s15, s11, s14
206e82 vadd.f32 s15, s15, s9
206e86 vstmia r0!, {s15}
206e8a bne #0x206e60
206e8c cmp.w sl, #0x19
206e90 bls.w #0x2070a2
206e98 add.w lr, r6, sl, lsl #2
206e9c vmov.f32 s12, #1.000000e+00
206ea0 add.w r2, r8, #0x64
206ea4 lsl.w r0, sl, #2
206ea8 vldmia r3!, {s15}
206eac vldr s11, [r1, #0x68]
206eb0 vldr s9, [r1, #0x60]
206eb4 vadd.f32 s15, s15, s10
206eb8 cmp lr, r3
206eba vdiv.f32 s14, s11, s15
206ebe vsub.f32 s11, s12, s9
206ec2 vadd.f32 s14, s14, s12
206ec6 vdiv.f32 s15, s11, s14
206eca vadd.f32 s15, s15, s9
206ece vstmia r2!, {s15}
206ed2 bne #0x206ea8
206ed4 add r0, r8
206ed6 vmov.f32 s12, #1.000000e+00
206eda mov r2, r7
206edc mov r3, r8
206ede vldmia r3!, {s14}
206ee2 vmov.f32 s15, s12
206ee6 vfms.f32 s15, s14, s13
206eea cmp r0, r3
206eec vstmia r2!, {s15}
206ef0 bne #0x206ede
206ef2 vmov.f32 s17, #1.000000e+00
206ef6 mov r6, r8
206efc ldr r3, [r5, #0x14]
206efe add.w r3, r3, fp, lsl #2
206f02 vldr s15, [r3]
206f06 vneg.f32 s0, s15
206f0a vadd.f32 s16, s15, s17
206f0e bl #0x2081cc
206f12 vldmia r7!, {s14}
206f16 vmul.f32 s15, s16, s0
206f1a vsub.f32 s13, s17, s14
206f1e vmul.f32 s15, s15, s14
206f26 vdiv.f32 s14, s15, s13
206f2c vadd.f32 s15, s14, s17
206f30 vdiv.f32 s14, s17, s15
206f34 vstmia r6!, {s14}
206f38 bne #0x206efc
206f3e vldr s0, [r4]
206f42 bl #0x2081d0
206f46 ldr r3, [r5, #0x64]
206f48 vldr s15, [r3, #0x14]
206f4c vmul.f32 s0, s0, s15
206f50 bl #0x2081cc
206f5a vstmia r4!, {s0}
206f5e bne #0x206f3e
206f68 ldr r1, [r5, #0x3c]
206f6a mov r0, r8
206f6c bl #0x20e1d0
2081cc b.w #0x2b9e60
2081d0 b.w #0x2ba83c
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
    print("Verified CP0 post-filter run curves, separate nonlinear pass and transpose handoff.")


if __name__ == "__main__":
    main()
