#!/usr/bin/env python3
"""Verify local PCM gain curve formulas, state, and coefficient words."""
from argparse import ArgumentParser
from hashlib import sha256
from math import exp, isclose, log
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
RAM2 = 0x002B9B20

OPS = """
0c0e099e ldrb r3, [r0, #4]
0c0e09a4 cmp r3, #2
0c0e09a8 bhi #0xc0e09b4
0c0e09aa ldrd r2, r1, [r0, #8]
0c0e09ae cmp r1, r2
0c0e09b0 bge #0xc0e09c4
0c0e09b2 cbz r2, #0xc0e09c4
0c0e09b4 cmp r3, #4
0c0e09b6 bhi.w #0xc0e0af6
0c0e09ba tbb [pc, r3]
0c0e09c4 ldr r3, [r4, #0x18]
0c0e09c6 str r3, [r4, #0x10]
0c0e09c8 vpop {d8}
0c0e09cc pop {r4, pc}
0c0e0a24 vstr s0, [r4, #0x10]
0c0e0a28 adds r3, #1
0c0e0a2a str r3, [r4, #0xc]
0c0e0af6 vldr s0, [r4, #0x18]
0c0e0afa ldr r3, [r4, #0xc]
0c0e0afc b #0xc0e0a24
0c0e0a5a vldr s0, [r4, #0x14]
0c0e0a5e vldr s17, [pc, #0xa0]
0c0e0a62 vmaxnm.f32 s0, s0, s17
0c0e0a66 bl #0xc1b6150
0c0e0a6a vldr s15, [r4, #0x18]
0c0e0a6e vmov.f32 s16, s0
0c0e0a72 vmaxnm.f32 s0, s15, s17
0c0e0a76 bl #0xc1b6150
0c0e0a7a vldr s15, [r4, #0xc]
0c0e0a7e vcvt.f32.s32 s14, s15
0c0e0a82 vldr s15, [r4, #8]
0c0e0a86 vcvt.f32.s32 s15, s15
0c0e0a8a vsub.f32 s0, s0, s16
0c0e0a8e vdiv.f32 s13, s14, s15
0c0e0a92 vfma.f32 s16, s13, s0
0c0e0a96 vmov.f32 s0, s16
0c0e0a9a bl #0xc1b5880
0c0e0a9e ldr r3, [r4, #0xc]
0c0e0aa0 b #0xc0e0a24
0c1b6152 ldr r0, [pc, #8]
0c1b6154 mov ip, r0
0c1b6158 bx ip
0c1b5882 ldr r0, [pc, #8]
0c1b5884 mov ip, r0
0c1b5888 bx ip
002ba846 bl #0x2b9c60
002b9c80 ubfx r1, r3, #0, #0x17
002b9c86 asrs r3, r3, #0x17
002b9cae vsub.f32 s0, s0, s15
002b9df2 vmul.f32 s0, s15, s0
002b9df6 vfma.f32 s0, s15, s14
002b9e6a bl #0x2b9edc
002ba056 vfma.f32 s15, s0, s14
002ba066 vfms.f32 s8, s14, s12
002ba06a vmul.f32 s14, s14, s13
0c0e0aa2 ldr r3, [r4, #0xc]
0c0e0aa4 vmov.f32 s11, #2.000000e+00
0c0e0aac vcvt.f32.s32 s10, s15
0c0e0ab0 vldr s15, [r4, #8]
0c0e0ab4 vcvt.f32.s32 s13, s15
0c0e0ab8 vmov.f32 s14, #3.000000e+00
0c0e0abc vdiv.f32 s12, s10, s13
0c0e0ac0 vldr s0, [r4, #0x14]
0c0e0ac4 vldr s15, [r4, #0x18]
0c0e0ac8 vmul.f32 s13, s12, s12
0c0e0acc vfms.f32 s14, s12, s11
0c0e0ad0 vsub.f32 s15, s15, s0
0c0e0ad4 vmul.f32 s14, s13, s14
0c0e0ad8 vfma.f32 s0, s14, s15
0c0e0adc b #0xc0e0a24
0c0e0ade vldr s0, [r4, #0x10]
0c0e0ae2 vldr s15, [r4, #0x18]
0c0e0ae6 vldr s14, [r4, #0x20]
0c0e0aea vsub.f32 s15, s15, s0
0c0e0aee ldr r3, [r4, #0xc]
0c0e0af0 vfma.f32 s0, s14, s15
0c0e0af4 b #0xc0e0a24
0c0e0936 ldr r2, [r0, #0x2c]
0c0e0938 ldr r3, [r0, #0x24]
0c0e0944 vldr s13, [pc, #0x50]
0c0e0962 cmp r1, #3
0c0e096c bne #0xc0e0996
0c0e0972 vmov.f32 s12, #1.000000e+00
0c0e097e vdiv.f32 s11, s14, s13
0c0e098a vfma.f32 s14, s15, s11
0c0e098e vdiv.f32 s15, s12, s14
0c0e0992 vstr s15, [r0, #0x20]
0c0e0b52 vldr s13, [pc, #0xc8]
0c0e0b9e ldrb r2, [r5, #0x14]
0c0e0ba0 cmp r2, #3
0c0e0ba2 beq #0xc0e0bda
0c0e0ba4 cmp r2, #4
0c0e0ba6 beq #0xc0e0bac
0c0e0bda vldr s15, [r5, #0xc]
0c0e0bde vmov.f32 s12, #1.000000e+00
0c0e0bea vdiv.f32 s11, s14, s13
0c0e0bf6 vfma.f32 s14, s15, s11
0c0e0bfa vdiv.f32 s15, s12, s14
0c0e0bfe vstr s15, [r3, #0x20]
0c0e09ce vldr s15, [r4, #0x3c]
0c0e09d2 vldr s0, [r4, #0x48]
0c0e09d6 vldr s14, [r4, #0x18]
0c0e09da vldr s7, [r4, #0x44]
0c0e09de vmul.f32 s0, s15, s0
0c0e09e2 vldr s9, [r4, #0x40]
0c0e09e6 vldr s8, [r4, #0x4c]
0c0e09ea vfma.f32 s0, s14, s7
0c0e09ee vldr s13, [r4, #0x60]
0c0e09f2 vldr s10, [r4, #0x54]
0c0e09f6 vfma.f32 s0, s8, s9
0c0e09fa vldr s12, [r4, #0x64]
0c0e09fe vldr s11, [r4, #0x58]
0c0e0a02 vfms.f32 s0, s10, s13
0c0e0a06 vfms.f32 s0, s11, s12
0c0e0a0a vstr s15, [r4, #0x40]
0c0e0a0e vstr s14, [r4, #0x38]
0c0e0a12 vstr s14, [r4, #0x3c]
0c0e0a16 vstr s13, [r4, #0x64]
0c0e0a1a vstr s0, [r4, #0x5c]
0c0e0a1e vstr s0, [r4, #0x60]
0c0e0a22 ldr r3, [r4, #0xc]
0c0e0bac ldr r1, [pc, #0x70]
0c0e0bae ldr r2, [pc, #0x74]
0c0e0bb0 str r1, [r3, #0x44]
0c0e0bb2 str r2, [r3, #0x48]
0c0e0bb4 ldr r0, [pc, #0x70]
0c0e0bb6 ldr r2, [pc, #0x74]
0c0e0bb8 ldr r1, [pc, #0x74]
0c0e0bba str r0, [r3, #0x4c]
0c0e0bbc str r1, [r3, #0x54]
0c0e0bbe str r2, [r3, #0x58]
0c0e0bc0 ldr r2, [r5, #0x10]
0c0e0bc4 str r2, [r3, #0x40]
0c0e0bc6 str r2, [r3, #0x3c]
0c0e0bc8 str r2, [r3, #0x38]
0c0e0bca ldr r2, [r5, #0x10]
0c0e0bcc str r2, [r3, #0x64]
0c0e0bce str r2, [r3, #0x60]
0c0e0bd0 str r2, [r3, #0x5c]
"""


def need(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        pc, op, args = line.split(maxsplit=2)
        addr = int(pc, 16)
        p = addr - XIP if addr >= XIP else 0x00B5A8 + addr - RAM2
        ins = next(md.disasm(data[p:p+4], addr, count=1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (op, args), line)
    table = data[0x0C89BE:0x0C89C3]
    need(tuple(XIP + 0x0C89BE + 2*x for x in table) == (
        0x0C0E0A32, 0x0C0E0A5A, 0x0C0E0AA2, 0x0C0E0ADE, 0x0C0E09CE), "curve targets")

    for offset, words in (
        (0x0C8B00, (0x358637BD,)),
        (0x0C8C1C, (0x447A0000, 0x383DBF11, 0x39463B23, 0x38C63B23, 0x3F762420, 0xBFFB05AC)),
        (0x19E15C, (0x002BA83D,)),
        (0x19D88C, (0x002B9E61,)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"literal pool {offset:#x}")

    need(isclose(exp((log(0.25)+log(1.0))*0.5), 0.5), "mode 1 midpoint")
    t = 0.25
    need(0.25+t*t*(3-2*t)*(1.0-0.25) == 0.3671875, "mode 2 quarter")
    alpha = 1/(1+1000*(1/1000))
    y = 0.25+alpha*(1.0-0.25)
    need((y, y+alpha*(1.0-y)) == (0.625, 0.8125), "mode 3 independent of step limit")
    b0, b1, _, _, a1 = unpack_from("<5f", data, 0x0C8C20)
    need(isclose(b0, 4.523906e-5, rel_tol=1e-6)
         and isclose(b0+b1-a1*b0, 0.0003230057, rel_tol=1e-6), "mode 4 unit-step example")
    print("PCM gain curves 1–4, fallback, transition arithmetic and 36 data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
