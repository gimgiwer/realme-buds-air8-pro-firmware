#!/usr/bin/env python3
"""Verify the finite CP0 post-filter and beamformer setup scalar maps."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, exp_model, f32, log_model

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
RAM2 = 0x002B9B20 - 0x00B5A8

OPS = """
20718a str.w r0, [r4, #0xf0]
207214 ldr.w r0, [r4, #0xf0]
207218 add.w r1, r4, #0x6c
207220 b.w #0x2068bc
2068bc cbz r0, #0x20692e
2068be cbz r1, #0x20692e
2068c2 movs r2, #0x6c
2068ca ldr r0, [r0, #0x64]
2068cc bl #0x2b3014
2068d0 movs r4, #0
2068d2 vmov.f32 s16, #2.000000e+01
2068d6 add.w r6, r5, #0x44
2068da ldr r3, [r5, #0x64]
2068dc add.w r3, r3, r4, lsl #2
2068e0 vldr s1, [r3, #0x1c]
2068e4 vmov.f32 s0, #1.000000e+01
2068e8 vdiv.f32 s1, s1, s16
2068ec bl #0x2081d4
2068f0 ldr r3, [r5, #0x64]
2068f2 add.w r3, r3, r4, lsl #2
2068f6 adds r4, #1
2068f8 vmov.f32 s15, s0
2068fc vstmia r6!, {s15}
206900 vldr s1, [r3, #0x2c]
206904 vmov.f32 s0, #1.000000e+01
206908 vdiv.f32 s1, s1, s16
20690c bl #0x2081d4
206910 cmp r4, #4
206912 vstr s0, [r6, #0xc]
206916 bne #0x2068da
206918 ldr r0, [r5, #0x64]
20691a ldr r3, [r5, #0x2c]
20691c ldr r1, [r5]
20691e adds r0, #4
206920 mov r2, r5
206922 bl #0x2065d8
206b18 vldr s13, [r5, #0x54]
206b24 vdiv.f32 s12, s13, s15
206b30 vldr s14, [r5, #0x44]
206b3c vcmpe.f32 s12, s14
206b56 vstr s14, [sp, #0x28]
206b78 vldr s13, [r5, #0x58]
206b84 vdiv.f32 s12, s13, s15
206b90 vldr s14, [r5, #0x48]
206b9c vcmpe.f32 s12, s14
206bb6 vstr s14, [sp, #0x2c]
206bdc vldr s11, [r5, #0x5c]
206bec vdiv.f32 s12, s11, s15
206bf4 vldr s14, [r5, #0x4c]
206c00 vcmpe.f32 s12, s14
206c16 vstr s14, [sp, #0x30]
206c22 vldr s12, [r5, #0x60]
206c2c vldr s14, [r5, #0x50]
206c30 vdiv.f32 s13, s12, s15
206c3a vcmpe.f32 s14, s13
206c48 vstr s14, [sp, #0x34]
205704 ldr r0, [r4, #0xc]
205706 adds r1, r5, #4
205708 bl #0x204418
204426 movs r2, #0x1c
204428 ldr r0, [r0, #4]
20442c bl #0x2b3014
204430 vmov.f32 s0, #1.000000e+01
204436 bl #0x2081d0
20443a vldr s14, [r6, #0xc]
20443e vmul.f32 s0, s0, s14
204442 vmov.f32 s15, #2.000000e+01
204446 vdiv.f32 s0, s0, s15
20444a bl #0x2081cc
204452 vstr s15, [r5, #0x18]
204456 vmov.f32 s0, #1.000000e+01
20445a bl #0x2081d0
20445e ldr r3, [r5, #4]
204460 vldr s14, [r3, #0xc]
204464 vmul.f32 s0, s0, s14
204468 vmov.f32 s15, #1.000000e+01
20446c vdiv.f32 s0, s0, s15
204470 bl #0x2081cc
204482 vldr s15, [pc, #0x6c]
204486 vmul.f32 s0, s0, s15
20449a vstr s0, [r5, #0x1c]
204512 vldr s3, [r0, #0x1c]
20466a ble #0x20467a
20466c vcmpe.f32 s3, s6
204670 vmrs apsr_nzcv, fpscr
204674 ite mi
204676 movs r1, #1
204678 movs r1, #0
2081cc b.w #0x2b9e60
2081d0 b.w #0x2ba83c
2081d4 b.w #0x2ba0ec
2ba23c beq.w #0x2ba45c
2ba45c vmov.f32 s0, #1.000000e+00
2ba278 cmp.w r7, #0x3f800000
2ba27c beq.w #0x2ba4b4
2ba4b4 cmp r6, #0
2ba4b6 blt #0x2ba4ce
2ba4b8 vmov s0, r5
2ba4ce vmov.f32 s15, #1.000000e+00
2ba4d6 vdiv.f32 s0, s15, s14
2ba280 cmp.w r6, #0x40000000
2ba284 beq.w #0x2ba51e
2ba522 vmul.f32 s0, s15, s15
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        p = a - (RAM2 if a >= 0x002B9B20 else CP0)
        return next(md.disasm(image[p:p + 4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}" if i else "undecodable"
        need(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    a = 0x00204482
    mem = ins(a).operands[1]
    need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, "beamformer PC-relative scale")
    p = ((a + 4) & ~3) + mem.mem.disp - CP0
    need(p == 0x021618 and unpack_from("<I", image, p)[0] == 0x47800000, "65536 scale word")


def examples():
    # Only the four explicitly witnessed, ordinary pow special cases.
    def mapped(x):
        e = f32(Q(x, 20))
        base = Q(10)
        value = {-1: f32(Q(1) / base), 0: Q(1), 1: base, 2: f32(base * base)}[e]
        return bits_of(value)

    cap_input = (-20, 0, 20, 40)
    expected = (0x3DCCCCCD, 0x3F800000, 0x41200000, 0x42C80000)
    need(tuple(map(mapped, cap_input)) == expected, "synthetic cap bank")
    need(tuple(map(mapped, reversed(cap_input))) == expected[::-1], "synthetic numerator bank")

    log10 = log_model(Q(10))
    need(bits_of(log10) == 0x40135D8E, "finite log(10) model")
    for x, row in (
        (20, (0x41200000, 0x42C80001, 0x4AC80001)),
        (-20, (0x3DCCCCCC, 0x3C23D70A, 0x4423D70A)),
    ):
        prod = f32(log10 * x)
        a, b = (exp_model(f32(prod / div)) for div in (20, 10))
        need(tuple(map(bits_of, (a, b, f32(b * 65536)))) == row, f"beamformer x={x}")
    need(expected[-1] == bits_of(f32(Q(100))) == 0x42C80000, "exact power contrast")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: eight CP0 mapped cap/numerator scalars and two staged beamformer scalars; no new spans.")


if __name__ == "__main__":
    main()
