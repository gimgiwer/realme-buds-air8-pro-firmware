#!/usr/bin/env python3
"""Verify RAM2 rate-up group repetition and its format-specific filter handoff."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
RAM2 = 0x002B9B20 - 0x00B5A8

OPS = """
002c3006 ldr r5, [sp, #0x68]
002c3008 ldrd r4, ip, [sp, #0x60]
002c300c cmp r4, #0x10
002c3016 beq #0x2c302a
002c3018 cmp r4, #0x18
002c301a beq.w #0x2c3132
002c301e cmp r4, #0x20
002c3020 beq.w #0x2c324a
002c302a mov r1, r3
002c302c ldrsh.w r3, [sp, #0xc]
002c3030 sub.w r1, r1, ip
002c3034 mul r4, r3, r1
002c3042 mul r5, ip, r3
002c306a add.w r3, r2, r4, lsl #1
002c3072 lsl.w r3, ip, #1
002c308c add.w sl, r0, r1, lsl #1
002c3096 mov.w r8, #0
002c30bc ldr r0, [r1], #4
002c30c0 str r0, [r3], #4
002c30c8 cmp ip, r4
002c30cc ldrsh.w r1, [r7]
002c30d2 strh.w r1, [r2, r3, lsl #1]
002c30d8 add.w r8, r8, #1
002c30dc add lr, r3
002c30e0 add r5, ip
002c30e2 cmp r3, r8
002c30e4 bne #0x2c30a8
002c30ec subs r3, r3, r1
002c30f4 add sl, r3
002c30fe subs.w r3, r3, ip
002c3106 bpl #0x2c3096
002c3108 mov r1, r2
002c3110 mul r2, r3, r2
002c311a b.w #0x2c47d0
002c311e mov r3, sl
002c3124 ldrsh r0, [r3], #2
002c3128 cmp r3, sb
002c312a strh r0, [r1, #2]!
002c312e bne #0x2c3124
002c3132 sub.w r1, r3, ip
002c3136 ldr r3, [sp, #0xc]
002c313a mul r4, r1, r3
002c3144 mul r5, ip, r3
002c3172 add.w r3, r2, r4, lsl #2
002c3178 lsl.w r3, ip, #2
002c3186 add.w sl, r0, r1, lsl #2
002c3198 mov.w sb, #0
002c31c4 vldr d7, [lr, #8]
002c31d0 vstmia r7!, {d7}
002c31d6 cmp ip, r1
002c31da ldr r7, [r5]
002c31de str.w r7, [r2, r0, lsl #2]
002c31e4 add.w sb, sb, #1
002c31e8 add r4, r0
002c31ec add r3, ip
002c31ee cmp r0, sb
002c31f0 bne #0x2c31aa
002c31f8 subs r3, r3, r0
002c3202 add sl, r3
002c320e subs.w r3, r3, ip
002c3216 bpl #0x2c3198
002c3218 mov r1, r2
002c3220 mul r2, r3, r2
002c322a b.w #0x2c4640
002c3238 ldr r3, [lr, #4]!
002c323e cmp ip, r0
002c3240 str r3, [r7, #4]!
002c3244 bne #0x2c3238
002c324a sub.w r7, r3, ip
002c324e ldr r3, [sp, #0xc]
002c3252 mul lr, r7, r3
002c325a mul r8, ip, r3
002c326c add.w r6, r1, r7, lsl #2
002c3274 mov sl, lr
002c3276 movs r5, #0
002c3278 mov r0, r6
002c327c add.w r1, r2, sl, lsl #2
002c3280 ldr r4, [r0], #4
002c3286 cmp ip, r3
002c3288 str r4, [r1], #4
002c328c bne #0x2c3280
002c328e adds r5, #1
002c3290 cmp fp, r5
002c3292 add sl, ip
002c3294 bne #0x2c3278
002c3296 subs.w r7, r7, ip
002c329a sub.w lr, lr, r8
002c329e add r6, sb
002c32a0 bpl #0x2c3274
002c32a2 mov r1, r2
002c32aa mul r2, r3, r2
002c32b4 b.w #0x2c48b0
002c32ba ldr r4, [r0, #0x10]
002c32be str r4, [sp, #8]
002c32c0 ldr r4, [r0, #0xc]
002c32c2 str r4, [sp, #4]
002c32c4 ldr r4, [r0, #8]
002c32c6 str r4, [sp]
002c32c8 ldrd r0, r4, [r0, #0x14]
002c32cc blx r4
002c4642 ldr r0, [pc, #8]
002c4648 bx ip
002c47d2 ldr r0, [pc, #8]
002c47d8 bx ip
002c48b2 ldr r0, [pc, #8]
002c48b8 bx ip
0c1b58d2 ldr r0, [pc, #8]
0c1b58d8 bx ip
0c0ffbba mov r1, r4
0c0ffbbc mov r2, r5
0c0ffbbe ldr r3, [sp, #4]
0c0ffbc0 bl #0xc1b58d0
0c0ffbfc mov r2, r4
0c0ffbfe mov r1, r4
0c0ffc00 ldr r3, [sp, #4]
0c0ffc02 bl #0xc1b58d0
0c0e1c3e ldrsh r3, [r1, #2]!
0c0e1d14 vldr s15, [r0, #4]
0c0e1d1c vcvt.f32.s32 s15, s15
0c0e1de2 vldr s14, [r2]
0c0e1dea vmul.f32 s15, s15, s14
0c0e1dce cmp r2, r8
0c0e1dd0 bne #0xc0e1e46
0c0e1e48 ldr r0, [pc, #4]
0c0e1e4a bl #0xc1b60c0
0c1b60c2 ldr r0, [pc, #8]
0c1b60c8 bx ip
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def expand(src, dst, n, c, f):
    """Expand aligned positive complete groups without performing the filter."""
    for k in range(n-c, -1, -c):
        for j in range(f):
            p = k*f + j*c
            # One complete group, no arithmetic or physical-channel assumption.
            for lane in range(c):
                dst[p+lane] = src[k+lane]
    return n*f


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - (XIP if addr >= XIP else RAM2)
        inst = next(md.disasm(data[p:p+4], addr, count=1), None)
        need(inst is not None and (inst.mnemonic, inst.op_str) == (mnemonic, operands), line)

    for offset, word in (
        (0x19D8DC, 0x002C32B9),
        (0x0C9E50, 0x2C1BFC10),
        (0x19E0CC, 0x002B4A49),
        (0x0160D4, 0x0C0E1CF5),
        (0x016264, 0x0C0E1C19),
        (0x016344, 0x0C0E1DC5),
    ):
        need(unpack_from("<I", data, offset)[0] == word, f"exact word at {offset:#x}")

    need(data[0x1A7C10:0x1A7C3B] == b"frame size not matched with init, %d != %d\0",
         "filter frame-count diagnostic string")

    source = [10, -20, 30, -40]
    expected = [10, -20, 10, -20, 10, -20, 30, -40, 30, -40, 30, -40]
    copied = [0] * 12
    inplace = source + [0] * 8
    for src, dst in ((source, copied), (inplace, inplace)):
        need(expand(src, dst, 4, 2, 3) == 12 and dst == expected,
             "pair repetition and expanded count with separate or shared buffers")
    # Three 32-bit lane words, including the bit pattern of float -0.0.
    words = [0x80000000, 0x3F800000, 0xC0000000, 0x40400000, 0x00000000, 0x40A00000]
    dst = [0] * 12
    need(expand(words, dst, 6, 3, 2) == 12
         and dst == words[:3]*2 + words[3:]*2, "three-lane exact word copies")
    print("RAM2 rate-up group repetition, width-specific handoff and 59 new literal and label bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
