#!/usr/bin/env python3
"""Verify local capture and playback gain setup, factors and quantization."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
LITERALS = (
    (0x0C09C524, 0x110, 0x0C09C638, 0x200D8D1C),
    (0x0C09C536, 0x104, 0x0C09C63C, 0x200D8CFC),
    (0x0C09C54C, 0xF0, 0x0C09C640, 0),
    (0x0C09C550, 0xF0, 0x0C09C644, 0x42480000),
    (0x0C09C628, 0x18, 0x0C09C644, 0x42480000),
    (0x0C09C554, 0xF0, 0x0C09C648, 0x200D8CCC),
    (0x0C09C556, 0xF4, 0x0C09C64C, 0x200D8CD8),
    (0x0C09C53E, 0x110, 0x0C09C650, 0x200D8CD4),
    (0x0C09C65C, 0xAC, 0x0C09C70C, 0x200D8D24),
    (0x0C09C66A, 0xA4, 0x0C09C710, 0x200D8CFE),
    (0x0C09C6D0, 0x44, 0x0C09C718, 0x42480000),
    (0x0C09C6DC, 0x3C, 0x0C09C71C, 0x200D8D04),
    (0x0C09C6DE, 0x40, 0x0C09C720, 0x200D8CD8),
    (0x0C09C704, 0x1C, 0x0C09C724, 0),
    (0x0C09C752, 0x48, 0x0C09C79C, 0x42480000),
    (0x0C09C75E, 0x40, 0x0C09C7A0, 0x200D8D04),
    (0x0C09C760, 0x40, 0x0C09C7A4, 0x200D8CD8),
    (0x0C09DE5C, 0x2CC, 0x0C09E12C, 0x200D8CD8),
    (0x0C09E00C, 0x144, 0x0C09E154, 0x200D8D04),
    (0x0C09E00E, 0x11C, 0x0C09E12C, 0x200D8CD8),
)
OPS = """
0c09c524 ldr r7, [pc, #0x110]
0c09c52a tst r2, r4
0c09c52c it ne
0c09c52e strb r5, [r3, r7]
0c09c532 cmp r3, #5
0c09c536 ldr r3, [pc, #0x104]
0c09c538 ldrb r3, [r3, #1]
0c09c53c bne #0xc09c5d4
0c09c53e ldr.w sb, [pc, #0x110]
0c09c546 ands.w sl, r3, r4
0c09c54c vldr s16, [pc, #0xf0]
0c09c550 vldr s17, [pc, #0xf0]
0c09c554 ldr r7, [pc, #0xf0]
0c09c556 ldr r6, [pc, #0xf4]
0c09c55e cmn.w r3, #0x62
0c09c562 blt #0xc09c5e4
0c09c564 cmp r3, #0x32
0c09c566 itet le
0c09c568 vmov s15, r3
0c09c56c vmov.f32 s0, s17
0c09c570 vcvt.f32.s32 s0, s15
0c09c574 bl #0xc0b3924
0c09c578 vldr s14, [r6]
0c09c57c vdiv.f32 s15, s0, s14
0c09c580 vcvt.s32.f32 s15, s15, #0xc
0c09c584 vmov r3, s15
0c09c588 ssat r1, #0x14, r3
0c09c5a2 ldrb r3, [r7, r0]
0c09c5a8 add r3, r8
0c09c5aa ands r3, r3, #0xff
0c09c5b2 sxtb r3, r3
0c09c5b4 bne #0xc09c55e
0c09c5b6 vmov.f32 s0, #1.000000e+00
0c09c5e4 vmov.f32 s0, s16
0c09c5ec cmn.w r5, #0x62
0c09c5f2 vldr s0, [pc, #0x4c]
0c09c5fc ldr r3, [pc, #0x4c]
0c09c602 vdiv.f32 s15, s0, s14
0c09c606 vcvt.s32.f32 s15, s15, #0xc
0c09c60e ssat r1, #0x14, r3
0c09c620 cmp r5, #0x32
0c09c622 itet le
0c09c624 vmov s15, r5
0c09c628 vldr s0, [pc, #0x18]
0c09c62c vcvt.f32.s32 s0, s15
0c09c630 bl #0xc0b3924
0c09c65a itt ne
0c09c65c ldr r3, [pc, #0xac]
0c09c65e strb r1, [r3]
0c09c664 itt ne
0c09c666 ldr r3, [pc, #0xa4]
0c09c668 strb r1, [r3, #1]
0c09c66a ldr r3, [pc, #0xa4]
0c09c66c ldrb r3, [r3]
0c09c66e cbz r3, #0xc09c6c0
0c09c6c2 cmn.w r1, #0x62
0c09c6c6 blt #0xc09c704
0c09c6c8 cmp r1, #0x32
0c09c6ca itet le
0c09c6cc vmov s15, r1
0c09c6d0 vldr s0, [pc, #0x44]
0c09c6d4 vcvt.f32.s32 s0, s15
0c09c6d8 bl #0xc0b3924
0c09c6dc ldr r2, [pc, #0x3c]
0c09c6de ldr r3, [pc, #0x40]
0c09c6e0 vldr s14, [r2]
0c09c6e4 vldr s15, [r3]
0c09c6e8 vmul.f32 s0, s0, s14
0c09c6ec vmul.f32 s0, s0, s15
0c09c6f0 vcvt.s32.f32 s0, s0, #0xe
0c09c6f4 vmov r3, s0
0c09c6f8 ssat r5, #0x14, r3
0c09c6fe vmov.f32 s0, #1.000000e+00
0c09c704 vldr s0, [pc, #0x1c]
0c09c730 cbz r3, #0xc09c740
0c09c734 vldr s0, [pc, #0x60]
0c09c73c bx r3
0c09c742 cbz r0, #0xc09c77e
0c09c744 cmn.w r0, #0x62
0c09c748 blt #0xc09c786
0c09c74a cmp r0, #0x32
0c09c74c itet le
0c09c74e vmov s15, r0
0c09c752 vldr s0, [pc, #0x48]
0c09c756 vcvt.f32.s32 s0, s15
0c09c75a bl #0xc0b3924
0c09c75e ldr r2, [pc, #0x40]
0c09c760 ldr r3, [pc, #0x40]
0c09c762 vldr s14, [r2]
0c09c766 vldr s15, [r3]
0c09c76a vmul.f32 s0, s0, s14
0c09c770 vmul.f32 s0, s0, s15
0c09c77c bx r3
0c09c77e vmov.f32 s0, #1.000000e+00
0c09c786 vldr s0, [pc, #0x10]
0c09de56 mov.w r1, #0x3f800000
0c09de5c ldr r2, [pc, #0x2cc]
0c09de60 str r1, [r2]
0c09e00c ldr r2, [pc, #0x144]
0c09e00e ldr r3, [pc, #0x11c]
0c09e010 vldr s15, [r2]
0c09e014 vldr s14, [r3]
0c09e018 vmul.f32 s15, s15, s14
0c09e01c vcvt.s32.f32 s15, s15, #0xe
0c09e020 vmov r3, s15
0c09e024 ssat r1, #0x14, r3
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def word(x):
    return unpack("<I", pack("<f", x))[0]


def quantize(f, bits):
    n = int(f * (1 << bits))
    return max(-(1 << 19), min((1 << 19)-1, n))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, 1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)
    for addr, displacement, pool, expected in LITERALS:
        need(((addr+4) & ~3) + displacement == pool, f"PC-relative reference {addr:#x}")
        need(unpack_from("<I", data, pool-XIP) == (expected,), f"word at {pool:#x}")

    # The existing reduction breaks a -20 dB step into 9, 9, 1, 1.
    a = unpack_from("<f", data, 0x09BA94)[0]
    b = unpack_from("<f", data, 0x09BA8C)[0]
    g = 1.0
    for v in (a, a, b, b):
        g = f32(g*v)
    need(word(g) == 0x3DCCCCCD, "existing base gain at -20")
    need(quantize(f32(g/1.0), 12) == 409, "capture Q12, shared factor 1")
    need(quantize(f32(g/0.5), 12) == 819, "capture synthetic shared factor 0.5")
    p = f32(f32(g*0.75) * 1.0)
    need(word(p) == 0x3D99999A and quantize(p, 14) == 1228, "two playback forms")
    p2 = f32(f32(g*0.75) * 0.5)
    need(word(p2) == 0x3D19999A and quantize(p2, 14) == 614, "synthetic shared factor effect")
    need((quantize(1.0, 12), quantize(1.0, 14)) == (4096, 16384), "unity codes")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("verified: shared gain factor, +50 dB argument cap and distinct Q12/Q14/float routes")


if __name__ == "__main__":
    main()
