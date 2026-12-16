#!/usr/bin/env python3
"""Verify normal CP0 scalar output and the optional complex phase paths."""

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
ANNOTATIONS = (
    (0x022D50, 0x022D54, "cp0-phase-restoration-scalar-output-path-epsilon"),
    (0x022ED0, 0x022ED4, "cp0-phase-restoration-pair-only-path-epsilon"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def check_host_arithmetic(epsilon):
    def pair(re, im, gain):
        square_sum = Fraction(re) * Fraction(re) + Fraction(f32(im * im))
        as_f64 = float(square_sum)
        need(Fraction(as_f64) == square_sum, "exact dyadic intermediate in FMA fixture")
        length = f32(sqrt(f32(as_f64)))
        if length > epsilon:
            re, im = f32(re / length), f32(im / length)
        return length, (bits(f32(re * gain)), bits(f32(im * gain)))

    low, high = (0x2F8 // 8, 0x508 // 8)
    need((low, high, low + high) == (95, 161, 256), "two byte-strided output blocks")
    need(tuple((p + 8) // 8 for p in (0, (low - 1) * 8)) == (1, 95), "low pair indices")
    need(tuple((p + 0x300) // 8 for p in (0, (high - 1) * 8)) == (96, 256), "high pair indices")
    need(pair(3, 4, 2) == (5.0, (0x3F99999A, 0x3FCCCCCD)), "normal phase and gain")
    need(pair(0, 5, 2) == (5.0, (0x00000000, 0x40000000)), "other logical phase input")
    need(pair(epsilon, 0, 2) == (epsilon, (0x2F5BE6FF, 0x00000000)), "equality retains tiny pair")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation, p in (
        (0x00205ADA, "vldr s19, [pc, #0x14c]", 0x022D50),
        (0x00205B62, "vldr s19, [pc, #0xc4]", 0x022D50),
        (0x00205C9E, "vldr s19, [pc, #0x108]", 0x022ED0),
        (0x00205D1E, "vldr s19, [pc, #0x88]", 0x022ED0),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == 0x2EDBE6FF, f"{a:#x}: exact epsilon word")

    instructions = """
20728c ldr.w r3, [r0, #0x128]
207290 str r3, [sp, #0xc]
207292 movs r5, #0
207294 str r5, [sp, #8]
2072a8 bl #0x2058b4
2058b4 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
2058b8 vpush {d8, d9, d10}
2058bc sub sp, #0x1c
2058dc mov ip, r3
2058e4 strd r2, ip, [sp, #4]
2059be ldrd r8, sb, [sp, #4]
205a64 ldr.w r8, [sp, #4]
205a82 ldr.w ip, [r3, #0x18]
205aae ldr r3, [sp, #0x60]
205ab0 cmp r3, #0
205ab2 beq.w #0x205c30
205ab6 mov r2, r3
205ab8 movs r3, #0
205aba str r3, [r2]
205abc str r3, [r2, #4]
205abe ldr r3, [sp, #0x64]
205ac0 cmp r3, #0
205ac2 beq.w #0x205c9e
205ac6 ldr r7, [sp, #0x64]
205ac8 ldr r4, [sp, #0x60]
205aca str r4, [sp, #4]
205acc movs r3, #0
205ace str r3, [r7], #4
205ad2 mov r3, r4
205ad4 add.w sl, r4, #0x2f8
205ad8 mov r5, r4
205ade mov r4, r7
205ae0 mov r6, ip
205ae2 mov fp, ip
205ae4 mov r7, r3
205ae8 vdiv.f32 s14, s18, s0
205aec vdiv.f32 s15, s17, s0
205af0 vmul.f32 s14, s14, s16
205af4 vmul.f32 s15, s15, s16
205af8 vstr s14, [r5, #8]
205afc vstr s15, [r5, #0xc]
205b00 adds r5, #8
205b02 cmp r5, sl
205b04 vstmia r4!, {s16}
205b08 add.w sb, sb, #8
205b0c beq #0x205b5e
205b0e vldmia r6!, {s0}
205b12 bl #0x2081cc
205b16 vldr s17, [sb, #0xc]
205b1a vldr s18, [sb, #8]
205b1e vmul.f32 s15, s17, s17
205b22 vmov.f32 s16, s0
205b26 vfma.f32 s15, s18, s18
205b2e bl #0x2081d8
205b32 cmp r7, #0
205b34 beq #0x205b00
205b36 vcmpe.f32 s0, s19
205b3a vmrs apsr_nzcv, fpscr
205b3e bgt #0x205ae8
205b40 vmul.f32 s18, s16, s18
205b44 vmul.f32 s17, s16, s17
205b48 vstr s18, [r5, #8]
205b4c vstr s17, [r5, #0xc]
205b54 vstmia r4!, {s16}
205b66 add.w r5, r3, #0x180
205b6a ldr r3, [sp, #0x60]
205b6c add.w r6, fp, #0x17c
205b70 add.w r7, r3, #0x508
205b74 mov sb, r3
205b78 vdiv.f32 s14, s18, s0
205b7c vdiv.f32 s15, s17, s0
205b80 vmul.f32 s14, s14, s16
205b84 vmul.f32 s15, s15, s16
205b88 vstr s14, [r4, #0x300]
205b8c vstr s15, [r4, #0x304]
205b90 adds r4, #8
205b92 cmp r4, r7
205b94 vstmia r5!, {s16}
205b98 add.w r8, r8, #8
205b9e vldmia r6!, {s0}
205ba2 bl #0x2081cc
205ba6 vldr s17, [r8, #0x304]
205baa vldr s18, [r8, #0x300]
205bae vmul.f32 s15, s17, s17
205bb6 vfma.f32 s15, s18, s18
205bbe bl #0x2081d8
205bc2 cmp.w sb, #0
205bc6 beq #0x205b90
205bc8 vcmpe.f32 s0, s19
205bcc vmrs apsr_nzcv, fpscr
205bd0 bgt #0x205b78
205bd2 vmul.f32 s18, s16, s18
205bd6 vmul.f32 s17, s16, s17
205bda vstr s18, [r4, #0x300]
205bde vstr s17, [r4, #0x304]
205be6 vstmia r5!, {s16}
205c30 ldr r3, [sp, #0x64]
205c32 cmp r3, #0
205c34 bne.w #0x205ac6
205ca4 add.w r5, ip, #0x17c
205cb0 vmul.f32 s18, s18, s16
205cb4 vmul.f32 s17, s17, s16
205cba vstr s18, [r7, #8]
205cbe vstr s17, [r7, #0xc]
205ccc vldmia r4!, {s0}
205cd0 bl #0x2081cc
205cd4 vldr s17, [sb, #0xc]
205cd8 vldr s18, [sb, #8]
205cdc vmul.f32 s15, s17, s17
205ce4 vfma.f32 s15, s18, s18
205cec bl #0x2081d8
205cf0 vcmpe.f32 s0, s19
205cf4 vmrs apsr_nzcv, fpscr
205cf8 ble #0x205cb0
205cfa vdiv.f32 s14, s18, s0
205d08 vdiv.f32 s15, s17, s0
205d0c vmul.f32 s14, s14, s16
205d10 vmul.f32 s15, s15, s16
205d22 add.w r6, r6, #0x400
205d28 vdiv.f32 s14, s17, s0
205d2c vdiv.f32 s15, s18, s0
205d30 vmul.f32 s14, s14, s16
205d34 vmul.f32 s15, s15, s16
205d38 vstr s14, [fp, #0x300]
205d3c vstr s15, [fp, #0x304]
205d4e vldmia r4!, {s0}
205d52 bl #0x2081cc
205d56 vldr s18, [r8, #0x304]
205d5a vldr s17, [r8, #0x300]
205d5e vmul.f32 s15, s18, s18
205d66 vfma.f32 s15, s17, s17
205d6e bl #0x2081d8
205d72 vcmpe.f32 s0, s19
205d76 vmrs apsr_nzcv, fpscr
205d7a bgt #0x205d28
205d7c vmul.f32 s17, s16, s17
205d80 vmul.f32 s16, s16, s18
205d84 vstr s17, [fp, #0x300]
205d88 vstr s16, [fp, #0x304]
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic(unpack_from("<f", image, 0x022D50)[0])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 complex phase: scalar-only stock caller, optional pairs and magnitude guards verified")
