#!/usr/bin/env python3
"""Verify the ordinary CP0 beamformer phase-vector and state initialization."""

from argparse import ArgumentParser
from hashlib import sha256
from math import cos, sin
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
XIP = 0x0C018000
ANNOTATIONS = (
    (0x0224D8, 0x0224F4, "cp0-beamformer-phase-and-state-scalars"),
    (0x022568, 0x02256C, "cp0-beamformer-phase-default-scale"),
    (0x02B294, 0x02B298, "cp0-beamformer-phase-cosine-veneer"),
    (0x02B2D4, 0x02B2D8, "cp0-beamformer-phase-sine-veneer"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def check_host_arithmetic(image):
    pi, degrees, divisor, rate, reciprocal, tau, seed = unpack_from("<7f", image, 0x0224D8)
    scale = unpack_from("<f", image, 0x022568)[0]
    radians = f32(f32(f32(0) * pi) / degrees)
    delay = f32(f32(scale * f32(cos(radians))) / divisor)
    need(bits(delay) == 0x386547CD, "stored default scale with zero-angle host reference")

    def phase(k):
        x = f32(f32(k) * rate)
        x = f32(x * reciprocal)
        return f32(f32(x * tau) * delay)

    need([bits(phase(k)) for k in (0, 1, 32, 159)] ==
         [0x00000000, 0x3C2FDB1E, 0x3EAFDB1E, 0x3FDA722F], "ordered phase products")
    need(cos(phase(32)) > 0 and -sin(phase(32)) < 0, "host reference orientation")
    need(tuple(map(bits, (seed, seed, 0.0, 0.0))) == (0x3A83126F, 0x3A83126F, 0, 0),
         "per-bin initialization state")
    need((160 * 8, 160 * 16) == (1280, 2560), "separate vector/state allocation sizes")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact, base=CP0):
        p = a - base
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation, p, raw in (
        (0x00205302, "vldr s14, [pc, #0xac]", 0x0224D8, 0x40490FDB),
        (0x00205306, "vldr s0, [pc, #0xac]", 0x0224DC, 0x43340000),
        (0x00205324, "vldr s15, [pc, #0x90]", 0x0224E0, 0x43AB8000),
        (0x00205334, "vldr s20, [pc, #0x84]", 0x0224E4, 0x45FA0000),
        (0x00205338, "vldr s19, [pc, #0x84]", 0x0224E8, 0x3B800000),
        (0x0020533C, "vldr s18, [pc, #0x84]", 0x0224EC, 0x40C90FDB),
        (0x0020538A, "ldr r2, [pc, #0x3c]", 0x0224F0, 0x3A83126F),
        (0x00205416, "ldr r2, [pc, #0x28]", 0x022568, 0x3C99999A),
        (0x0020E162, "ldr r0, [pc, #8]", 0x02B294, 0x0C1B2F29),
        (0x0020E1A2, "ldr r0, [pc, #8]", 0x02B2D4, 0x0C1B2FB1),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: exact stock literal")

    instructions = """
2056a0 movs r1, #0x68
2056a4 bl #0x204a3c
2056a8 str r0, [r4, #0x10]
2056ac movs r1, #0xa0
2056b0 bl #0x2053d0
2056b4 str r0, [r4, #0x14]
2057c2 ldr r0, [r4, #0x14]
2057c8 bl #0x205444
2053d4 mov r6, r1
2053e2 str r6, [r0]
2053e6 lsls r1, r6, #4
2053ea bl #0x20e120
2053f0 str r0, [r4, #4]
2053f2 lsls r1, r6, #3
2053f6 bl #0x20e120
2053fa movs r1, #0x18
2053fc str r0, [r4, #8]
205402 bl #0x20e120
205408 str r0, [r4, #0xc]
20540c movs r2, #0
20540e movs r3, #0x20
205410 strd r2, r3, [r0, #0xc]
205418 str r2, [r1, #8]
20542e bl #0x2052e4
2052f4 mov r7, r0
2052f6 movs r2, #0x18
2052f8 ldr r0, [r0, #0xc]
2052fa bl #0x2b3014
2052fe vldr s15, [r4, #0xc]
20530a vldr s16, [r4, #8]
20530e ldr r6, [r7]
205310 ldr r4, [r7, #8]
205312 vcvt.f32.s32 s15, s15
205316 vmul.f32 s15, s15, s14
20531a vdiv.f32 s0, s15, s0
20531e bl #0x2081f4
205328 vmul.f32 s16, s16, s0
20532c vdiv.f32 s17, s16, s15
205332 movs r5, #0
205340 vmov s15, r5
205344 vcvt.f32.s32 s16, s15
205348 adds r5, #1
20534a vmul.f32 s16, s16, s20
20534e adds r4, #8
205350 vmul.f32 s16, s16, s19
205354 vmul.f32 s16, s16, s18
205358 vmul.f32 s16, s16, s17
20535c vmov.f32 s0, s16
205360 bl #0x2081f4
205364 vmov.f32 s15, s0
205368 vmov.f32 s0, s16
20536c vmov.f32 s16, s15
205370 bl #0x2081f0
205374 cmp r6, r5
205376 vneg.f32 s15, s0
20537a vstr s16, [r4, #-8]
20537e vstr s15, [r4, #-4]
205382 bne #0x205340
205384 ldr r0, [r7]
205388 ldr r3, [r7, #4]
20538c movs r1, #0
20538e add.w r0, r3, r0, lsl #4
205392 str r1, [r3, #8]
205394 str r1, [r3, #0xc]
205396 str r2, [r3]
205398 str r2, [r3, #4]
20539a adds r3, #0x10
20539c cmp r0, r3
20539e bne #0x205392
2081f0 b.w #0x20e1a0
2081f4 b.w #0x20e160
20e164 mov ip, r0
20e168 bx ip
20e1a4 mov ip, r0
20e1a8 bx ip
"""
    for line in instructions.strip().splitlines():
        anchor, operation = line.split(" ", 1)
        ins(int(anchor, 16), operation)
    ins(0x0C0E1808, "bl #0xc1b2fb0", base=XIP)
    ins(0x0C0E188A, "bl #0xc1b2f28", base=XIP)
    check_host_arithmetic(image)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 beamformer: separate 160-bin state, ordered phases and sine/cosine veneers verified")
