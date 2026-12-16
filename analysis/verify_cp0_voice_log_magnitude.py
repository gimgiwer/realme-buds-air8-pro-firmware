#!/usr/bin/env python3
"""Verify ordinary CP0 complex-to-log-magnitude rows and the fixed high-band slot."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import log, sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ((0x022D3C, 0x022D44, "cp0-voice-log-magnitude-epsilon-and-row-constant"),)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def check_host_arithmetic(epsilon, fixed):
    def argument(re, im):
        value = Fraction(re) * Fraction(re) + Fraction(f32(im * im))
        as_f64 = float(value)
        need(Fraction(as_f64) == value, "exact dyadic intermediate in FMA fixture")
        return f32(f32(sqrt(f32(as_f64))) + epsilon)

    vals = [(3, 4), (0, 2), (1, 0), (5, 12)]
    words = [bits(argument(re, im)) for re, im in vals]
    need(words == [0x40A00002, 0x40000004, 0x3F800008, 0x41500001],
         "binary32 inputs to the four logarithms in a synthetic low row")
    need(bits(argument(0.0, 0.0)) == 0x358637BD, "zero magnitude receives the additive epsilon")
    need(bits(f32(log(epsilon))) == fixed == 0xC15D0C55, "host reference for the stored high-row word")
    lo, hi = 0x180 // 8, 0x680 // 8
    need((lo, hi, lo + hi) == (48, 208, 256), "complex read loop counts")
    need((0x188 // 8, 0x300 // 16, (lo + hi) * 16) == (49, lo, 4096),
         "first high source bin, row index and total row storage")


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
        (0x002058D8, "vldr s18, [pc, #0x338]", 0x022D3C, 0x358637BD),
        (0x002059B8, "vldr s19, [pc, #0x258]", 0x022D3C, 0x358637BD),
        (0x002059BC, "ldr r7, [pc, #0x258]", 0x022D40, 0xC15D0C55),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: exact stock literal")

    instructions = """
2072a8 bl #0x2058b4
2058b4 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
2058b8 vpush {d8, d9, d10}
2058bc sub sp, #0x1c
2058d2 ldr.w fp, [r0, #0x10]
2058d6 ldr r6, [sp, #0x58]
2058dc mov ip, r3
2058e4 strd r2, ip, [sp, #4]
2058e8 ldr r1, [sp, #0x5c]
2058ea str r1, [sp, #0xc]
2058ec strd r3, r2, [sp, #0x10]
2058f0 add.w r0, r2, #0x180
2058f4 mov sb, r6
2058f6 mov r4, fp
2058f8 mov r7, ip
2058fa mov r8, r1
2058fc mov r6, r2
2058fe mov r5, r0
205900 mov sl, ip
205902 vldr s0, [r6, #0xc]
205906 vldr s15, [r6, #8]
20590a vldr s17, [r7, #0xc]
20590e vldr s21, [r7, #8]
205912 vldr s20, [r8, #8]
205916 vldr s16, [r8, #0xc]
20591a vmul.f32 s0, s0, s0
20591e adds r6, #8
205920 vfma.f32 s0, s15, s15
205924 bl #0x2081d8
205928 vmul.f32 s17, s17, s17
20592c vmov.f32 s19, s0
205934 vfma.f32 s0, s21, s21
205938 bl #0x2081d8
20593c vmul.f32 s16, s16, s16
205940 vmov.f32 s17, s0
205948 vfma.f32 s0, s20, s20
20594c bl #0x2081d8
205950 vmov.f32 s16, s0
205954 vadd.f32 s0, s19, s18
205958 bl #0x2081d0
205960 vstr s15, [r4]
205964 vadd.f32 s0, s17, s18
205968 bl #0x2081d0
205970 vstr s15, [r4, #4]
205974 vadd.f32 s0, s16, s18
205978 bl #0x2081d0
20597c vstr s0, [r4, #0xc]
205980 vldr s0, [sb, #0xc]
205984 vldr s15, [sb, #8]
205988 vmul.f32 s0, s0, s0
20598c adds r7, #8
20598e vfma.f32 s0, s15, s15
205992 bl #0x2081d8
205996 vadd.f32 s0, s0, s18
20599a bl #0x2081d0
20599e cmp r6, r5
2059a0 vstr s0, [r4, #8]
2059a4 add.w r8, r8, #8
2059a8 add.w r4, r4, #0x10
2059ac add.w sb, sb, #8
2059b0 bne #0x205902
2059b2 ldrd r1, r3, [sp, #0xc]
2059b6 ldr r2, [sp, #0x14]
2059c2 mov r6, sl
2059c4 add.w r5, r2, #0x680
2059c8 mov r4, r2
2059ca mov r8, r1
2059ce vldr s0, [r4, #0x18c]
2059d2 vldr s15, [r4, #0x188]
2059d6 vldr s17, [r6, #0x18c]
2059da vldr s21, [r6, #0x188]
2059de vldr s20, [r8, #0x188]
2059e2 vldr s16, [r8, #0x18c]
2059e6 vmul.f32 s0, s0, s0
2059ea adds r4, #8
2059ec vfma.f32 s0, s15, s15
2059f0 bl #0x2081d8
2059f4 vmul.f32 s17, s17, s17
2059f8 vmov.f32 s18, s0
205a00 vfma.f32 s0, s21, s21
205a04 bl #0x2081d8
205a08 vmul.f32 s16, s16, s16
205a0c vmov.f32 s17, s0
205a14 vfma.f32 s0, s20, s20
205a18 bl #0x2081d8
205a1c vmov.f32 s16, s0
205a20 vadd.f32 s0, s18, s19
205a24 bl #0x2081d0
205a2c vstr s15, [fp, #0x300]
205a30 vadd.f32 s0, s17, s19
205a34 bl #0x2081d0
205a3c vstr s15, [fp, #0x304]
205a40 vadd.f32 s0, s16, s19
205a44 bl #0x2081d0
205a48 cmp r4, r5
205a4a vstr s0, [fp, #0x30c]
205a4e str.w r7, [fp, #0x308]
205a52 add.w r6, r6, #8
205a56 add.w r8, r8, #8
205a5a add.w fp, fp, #0x10
205a5e bne #0x2059ce
2081d0 b.w #0x2ba83c
2081e6 vsqrt.f32 s0, s15
"""
    for line in instructions.strip().splitlines():
        anchor, operation = line.split(" ", 1)
        ins(int(anchor, 16), operation)
    check_host_arithmetic(unpack_from("<f", image, 0x022D3C)[0], unpack_from("<I", image, 0x022D40)[0])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 voice log magnitudes: 48+208 rows, additive epsilon, and fixed high-row word verified")
