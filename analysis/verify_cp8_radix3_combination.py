#!/usr/bin/env python3
"""Verify the ordinary 240-pair CP8 radix-3 combination on the pinned image."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x039888, 0x042168, 0x00200B80
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
THIRD = 0x2AAAAAAA
OPS = """
0020197c ldr r3, [sp, #0x74]
0020197e cmp r3, #4
00201980 beq.w #0x2021ee
0020198c ldr r3, [sp]
00201990 adds r3, #0x28
00201992 str r3, [sp]
002019a8 ldr r3, [sp, #0x28]
002019ae adds r3, #1
002019b0 str r3, [sp, #0x28]
00201f72 ldr r3, [sp, #0x28]
00201f74 cmp r3, #3
00201f76 bne.w #0x20197c
00201f7a mvn r2, #0xfb
00201f7e ldr r3, [sp, #0xc]
00201f80 add.w r7, r7, #0x528
00201f84 ldr.w r3, [r3, #0x108]
00201f88 rsb.w r1, r3, #-0xff0100
00201f8c add.w r1, r1, #0xff0000
00201f90 str r1, [sp, #0x3c]
00201f92 ldr.w r1, [r3, #0x284]
00201f96 str r1, [sp, #0x34]
00201f98 add.w r1, r3, #0x80
00201f9c str r1, [sp, #8]
00201f9e add.w r1, r3, #0x300
00201fa2 subs r3, r2, r3
00201fa4 str r1, [sp, #0x38]
00201fa6 str r3, [sp, #0x40]
00201fa8 mov.w r3, #0x40000000
00201fac ldrd r6, r5, [r7, #0x48]
00201fb0 mov.w ip, #0
00201fb4 ldr r1, [r7, #0x20]
00201fb6 ldr r0, [pc, #0x264]
00201fba smlal r3, ip, r1, r0
00201fc2 ldr r2, [r7, #0x24]
00201fc8 smlal r1, r4, r2, r0
00201fcc lsrs r2, r1, #0x1f
00201fce orr.w r2, r2, r4, lsl #1
00201fd8 smlal r4, lr, r6, r0
00201fdc lsr.w r8, r3, #0x1f
00201fe8 str r2, [r7, #0x24]
00201fea orr.w r8, r8, ip, lsl #1
00201ffa mov.w r4, #0x40000000
00201ffe smlal r4, ip, r5, r0
00202006 orr.w sl, sl, lr, lsl #1
00202018 ldr r0, [r7, #-0x8]
0020201c orr.w lr, lr, ip, lsl #1
00202020 smlal r5, r4, r0, r6
00202026 orr.w r0, r5, r4, lsl #1
00202032 ldr r5, [r7, #-0x4]
00202036 str r0, [r7, #-0x8]
0020203a smlal r4, ip, r5, r6
00202040 orr.w r4, r5, ip, lsl #1
00202048 str.w r8, [r7, #0x20]
0020204c str.w sl, [r7, #0x48]
00202050 str.w lr, [r7, #0x4c]
00202054 str r4, [r7, #-0x4]
0020205c ldrd r4, r0, [r0, #-0x80]
00202060 asrs r6, r4, #0x1f
0020206c mla fp, r4, r3, fp
00202070 mla r4, r4, r1, r6
00202078 asr.w ip, r0, #0x1f
00202086 mla ip, r0, r3, ip
0020208a ldr r3, [sp, #0x3c]
00202090 ldr.w r6, [r3, r5, lsl #1]
00202094 ldr r3, [sp, #0x40]
00202096 asr.w sb, r6, #0x1f
0020209a ldr.w r1, [r3, r5, lsl #1]
002020a6 adds r3, #0x80
002020a8 str r3, [sp, #8]
002020be asrs r5, r1, #0x1f
002020de umull r6, r5, r8, r2
002020e4 umull r8, r5, r8, r0
002020ec adds r7, #8
002020ee umull r0, r5, r5, r0
002020f8 subs r0, r6, r0
002020fa umull r5, r2, r2, r5
002020fe sbc.w fp, fp, r4
00202104 adds.w r0, r0, #0x40000000
0020210a adc fp, fp, #0
0020210e adds.w r5, r8, r5
00202112 adc.w ip, ip, r2
00202116 adds.w r5, r5, #0x40000000
0020211a adc ip, ip, #0
00202120 orr.w r5, r5, ip, lsl #1
0020212a umull r2, r4, sl, r4
00202130 orr.w r0, r0, fp, lsl #1
00202138 umull r4, r6, sl, r1
0020213c umull r1, r8, lr, r1
00202144 subs r1, r2, r1
00202146 umull r6, r3, lr, r6
0020214e sbc.w sl, fp, r8
00202152 adds.w r1, r1, #0x40000000
00202158 adc sl, sl, #0
0020215c adds r4, r4, r6
0020215e adc.w lr, ip, r3
00202162 adds.w r4, r4, #0x40000000
00202166 adc lr, lr, #0
0020216c orr.w r4, r4, lr, lsl #1
0020217a orr.w r1, r1, sl, lsl #1
0020217e ldr r6, [sp, #0x34]
00202180 subs r2, r0, r1
00202182 smlal ip, lr, r2, r6
0020218e add r0, r1
00202190 subs r1, r5, r4
00202192 smlal ip, r2, r1, r6
00202196 ldr r1, [sp, #0x28]
00202198 lsr.w ip, ip, #0x1f
0020219c orr.w ip, ip, r2, lsl #1
002021a0 sub.w r2, r1, r0, asr #1
002021a4 add r0, r1
002021a6 str r0, [r7, #-0x10]
002021aa ldr r0, [sp, #0x2c]
002021ac add r5, r4
002021ae lsrs r3, r3, #0x1f
002021b0 sub.w r1, r0, r5, asr #1
002021b4 orr.w r3, r3, lr, lsl #1
002021b8 add r5, r0
002021ba add.w r0, r2, ip
002021be sub.w r2, r2, ip
002021c2 str r2, [r7, #0x18]
002021c4 subs r2, r1, r3
002021c6 add r3, r1
002021c8 str r2, [r7, #0x44]
002021ca str r3, [r7, #0x1c]
002021cc ldr r2, [sp, #0x38]
002021ce ldr r3, [sp, #8]
002021d0 str r5, [r7, #-0xc]
002021d4 cmp r3, r2
002021d6 str r0, [r7, #0x40]
002021d8 bne.w #0x201fa8
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def s32(x):
    return ((x & MASK32) ^ (1 << 31)) - (1 << 31)


def h(x):
    return s32(((x + 0x40000000) & MASK64) >> 31)


def scale(pair):
    return tuple(h(word * THIRD) for word in pair)


def multiply(a, t):
    real, imag = a
    c, s = t
    return h(real * c - imag * s), h(real * s + imag * c)


def add32(a, b):
    return tuple(s32(x + y) for x, y in zip(a, b, strict=True))


def sub32(a, b):
    return tuple(s32(x - y) for x, y in zip(a, b, strict=True))


def butterfly(a, b, c, t1, t2, e, *, shift=True):
    a, b, c = scale(a), scale(b), scale(c)
    u, v = multiply(b, t1), multiply(c, t2)
    s, d = add32(u, v), sub32(u, v)
    half = tuple(n >> 1 if shift else int(n / 2) for n in s)
    mid = sub32(a, half)
    q_r, q_i = (h(word * e) for word in d)
    return (add32(a, s), add32(mid, (-q_i, q_r)), add32(mid, (q_i, -q_r)))


def synthetic():
    # Address arithmetic as 32-bit operations, using an invented aligned base.
    tw_base = 0x20210000
    first = tw_base + 0x80
    stop = tw_base + 0x300
    second_real = (-0xFF0100 - tw_base + 0xFF0000) & MASK32
    second_imag = (~0xFB - tw_base) & MASK32
    out = []
    for p in range(first, stop, 0x80):
        a = p - 0x80 - tw_base
        b = ((second_real + 2 * p) & MASK32) - tw_base
        i = ((second_imag + 2 * p) & MASK32) - tw_base
        require(i - b == 4, "second twiddle pair spacing")
        out.append((a // 8, b // 8))
    require(out == [(0, 0), (16, 32), (32, 64), (48, 96), (64, 128)], "five twiddle positions")
    require((0x284 - 4) // 8 == 80, "rotary scalar offset")
    r7 = 2 * 40 - 0x48
    require((r7 - 8, r7 + 0x20, r7 + 0x48) == (0, 40, 80), "same-position lanes")
    a, b, c = (3, -3), (3, -3), (-3, 3)
    t1, t2, e = (0x7FFFFFFF, 0), (0x40000000, 0x40000000), -0x40000000
    require(scale(a) == (1, -1) and multiply(scale(b), t1) == (1, -1)
            and multiply(scale(c), t2) == (-1, 0), "scaled base and rotated lanes")
    require(butterfly(a, b, c, t1, t2, e) == ((1, -2), (0, -1), (2, 1)), "signed odd half")
    require(butterfly(a, b, c, t1, t2, e, shift=False) == ((1, -2), (0, -2), (2, 0)),
            "contrast with signed division toward zero")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def off(addr):
        p = addr - EXEC + FILE_START
        require(FILE_START <= p < FILE_END, "CP8 overlay address")
        return p

    def ins(a):
        p = off(a)
        return next(cs.disasm(data[p:p+4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    a = 0x201FB6
    i = ins(a)
    require(i is not None and i.mnemonic == "ldr", "third-scale literal load")
    src = i.operands[1]
    require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, "PC-relative third-scale load")
    file_off = off(((a + 4) & ~3) + src.mem.disp)
    require(file_off == 0x03AF24 and unpack_from("<I", data, file_off)[0] == THIRD,
            "third-scale literal location and value")
    block = cs.disasm(data[off(0x201FA8):off(0x20205C)], 0x201FA8)
    require(sum(i.mnemonic == "smlal" for i in block) == 6, "six separate input scaling products")
    synthetic()
    print("CP8 radix-3: next-stage pointers, two rounded twiddle products and signed odd half verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
