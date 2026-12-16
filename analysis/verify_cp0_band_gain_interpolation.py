#!/usr/bin/env python3
"""Verify the nominal CP0 four-gain to per-bin interpolation and write order."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import trunc
from pathlib import Path
from struct import pack, unpack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def fma_fixture(a, b, c):
    value = Fraction(a) * Fraction(b) + Fraction(c)
    as_f64 = float(value)
    need(Fraction(as_f64) == value, "exact dyadic intermediate in FMA fixture")
    return f32(as_f64)


def check_host_arithmetic():
    # Nominal positive widths and orderly spans, not arbitrary geometry.
    m, rate_word = 17, 32_000
    spacing = f32(f32(rate_word) / f32(2 * (m - 1)))
    center = [min(trunc(f32(hz / spacing)), m - 1) for hz in (4000, 9000, 13_000)]
    half = [trunc(f32(0.5 * f32(hz / spacing))) for hz in (4000, 4000, 4000)]
    need(center == [4, 9, 13] and half == [2, 2, 2], "synthetic bin geometry")
    g = list(map(f32, (0.2, 0.1, 0, 0.3)))
    out = [None] * m
    stores = {}

    def write(i, value):
        out[i] = bits(value)
        stores.setdefault(i, []).append(out[i])

    def flat(first, last, gain):
        for i in range(first, last + 1):
            write(i, gain)

    def ramp(first, length, g0, g1):
        need(length > 1, "positive-width ramp fixture")
        step = f32(f32(g1 - g0) / (length - 1))
        for j in range(length):
            write(first + j, fma_fixture(step, j, g0))

    flat(0, center[0] - half[0], g[0])
    ramp(center[0] - half[0], 2 * half[0], g[0], g[1])
    for i in (1, 2):
        flat(center[i - 1] + half[i - 1], center[i] - half[i], g[i])
        ramp(center[i] - half[i] + 1, 2 * half[i], g[i], g[i + 1])
    flat(center[2] + half[2], m - 1, g[3])
    need(
        out == [0x3E4CCCCD, 0x3E4CCCCD, 0x3E4CCCCD, 0x3E2AAAAB, 0x3E088888, 0x3DCCCCCC,
                0x3DCCCCCD, 0x3DCCCCCD, 0x3DCCCCCD, 0x3D888888, 0x3D088888, 0x00000000,
                0x00000000, 0x3DCCCCCD, 0x3E4CCCCD, 0x3E99999A, 0x3E99999A],
        "final per-bin words",
    )
    need(stores[5] == [0x3DCCCCCC], "first ramp leaves its rounded endpoint")
    need(stores[11] == [0xB1800000, 0x00000000], "second ramp endpoint overwritten by plateau")
    need(len(stores[2]) == len(stores[15]) == 2, "first and last duplicated endpoints")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    instructions = """
206c26 ldr r3, [r5, #0x28]
206c34 add r0, sp, #0x28
206c36 mov r1, r4
206c38 mov r2, r5
206c48 vstr s14, [sp, #0x34]
206c4c bl #0x2065d8
2065d8 vldr s15, [r2, #4]
2065dc ldr r2, [r2, #0x64]
2065de push.w {r4, r5, r6, r7, r8, sb, sl, lr}
2065e2 subs r4, r1, #1
2065e4 vldr s10, [r2, #0x48]
2065e8 vldr s12, [r2, #0x50]
2065ec vldr s9, [r2, #0x40]
2065f0 vldr s5, [r2, #0x3c]
2065f4 vldr s6, [r2, #0x4c]
2065f8 vldr s7, [r2, #0x44]
2065fc lsls r2, r4, #1
2065fe vcvt.f32.u32 s13, s15
206602 vmov s15, r2
206606 vcvt.f32.u32 s15, s15
20660a vmov.f32 s8, #5.000000e-01
20660e vdiv.f32 s14, s13, s15
206614 vdiv.f32 s15, s12, s14
206618 vdiv.f32 s12, s9, s14
20661c vdiv.f32 s9, s7, s14
206620 vdiv.f32 s11, s10, s14
206624 vdiv.f32 s10, s5, s14
206628 vdiv.f32 s13, s6, s14
20662c vcvt.u32.f32 s9, s9
206630 vmul.f32 s11, s11, s8
206634 vcvt.u32.f32 s10, s10
206638 vmov r5, s9
20663c vmov r2, s10
206640 vmul.f32 s14, s13, s8
206644 vcvt.u32.f32 s12, s12
206648 vcvt.u32.f32 s13, s11
20664c cmp r5, r4
20664e vmov r7, s12
206652 it ge
206654 mov r5, r4
206656 vmul.f32 s15, s15, s8
20665a cmp r2, r4
20665c vmov r6, s13
206660 it ge
206662 mov r2, r4
206664 vcvt.u32.f32 s15, s15
206668 cmp r7, r4
20666a vcvt.u32.f32 s14, s14
20666e str r2, [sp]
206670 sub.w r2, r2, r6
206674 it ge
206676 mov r7, r4
206678 adds r4, r2, #1
20667a vmov r8, s15
20667e str r5, [sp, #8]
206680 vstr s13, [sp, #0x10]
206684 str r7, [sp, #4]
206686 vstr s14, [sp, #0x14]
20668a vstr s15, [sp, #0x18]
206692 add.w ip, r3, #4
206696 add.w ip, ip, r2, lsl #2
20669a lsls r4, r2, #2
20669c mov r2, r3
20669e ldr r7, [r0]
2066a0 str r7, [r2], #4
2066a4 cmp ip, r2
2066a6 bne #0x20669e
2066a8 lsls r6, r6, #1
2066aa cmp r6, #1
2066ac vldr s13, [r0]
2066b0 add r4, r3
2066b2 bls #0x206790
2066b4 subs r2, r6, #1
2066ba vldr s14, [r0, #4]
2066be vcvt.f32.u32 s15, s15
2066c2 vsub.f32 s14, s14, s13
2066c6 movs r2, #0
2066c8 vdiv.f32 s12, s14, s15
2066d0 vcvt.f32.s32 s14, s15
2066d4 vmov.f32 s15, s13
2066d8 vfma.f32 s15, s12, s14
2066dc adds r2, #1
2066de cmp r6, r2
2066e0 vstmia r4!, {s15}
2066e4 bne #0x2066cc
2066e6 add r4, sp, #0x10
2066e8 add.w ip, r0, #4
2066ec mov lr, sp
2066ee add.w r6, r0, #0xc
2066f2 ldr r7, [r4]
2066f4 ldr.w r2, [lr]
2066f8 ldr sb, [r4, #4]!
2066fc add r7, r2
2066fe ldr r2, [lr, #4]!
206702 sub.w r2, r2, sb
206706 cmp r7, r2
206708 it ls
20670a add.w sl, r3, r7, lsl #2
20670e bhi #0x20671e
206710 vldr s15, [ip]
206714 adds r7, #1
206716 cmp r2, r7
206718 vstmia sl!, {s15}
20671c bhs #0x206710
20671e lsl.w sb, sb, #1
206722 adds r2, #1
206724 cmp.w sb, #1
206728 vldmia ip!, {s13}
20672c add.w r2, r3, r2, lsl #2
206730 bls #0x20678a
206732 add.w r7, sb, #-1
20673a vldr s14, [ip]
20673e vcvt.f32.u32 s15, s15
206742 vsub.f32 s14, s14, s13
206746 movs r7, #0
206748 vdiv.f32 s12, s14, s15
206750 vcvt.f32.s32 s14, s15
206754 vmov.f32 s15, s13
206758 vfma.f32 s15, s12, s14
20675c adds r7, #1
20675e cmp sb, r7
206760 vstmia r2!, {s15}
206764 bne #0x20674c
206766 cmp r6, ip
206768 bne #0x2066f2
20676a add.w r2, r8, r5
20676e cmp r1, r2
206770 bls #0x206784
206772 add.w r2, r3, r2, lsl #2
206776 add.w r3, r3, r1, lsl #2
20677a ldr r1, [r0, #0xc]
20677c str r1, [r2], #4
206780 cmp r2, r3
206782 bne #0x20677a
20678a vstr s13, [r2]
206790 vstr s13, [r4]
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 per-bin gains: bin geometry, three ramp schedules and final write order verified")
