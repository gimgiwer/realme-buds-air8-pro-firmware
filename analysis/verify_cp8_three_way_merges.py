#!/usr/bin/env python3
"""Verify the two CP8 three-way merge schedules, wide products and five local examples."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_cp8_r240_twiddle_replay as factory
import verify_cp8_radix3_combination as r3
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
OPS = """
00202b68 ldr r3, [sp, #0x34]
00202b6a subs r2, r7, r2
00202b6c sub.w r4, lr, r4
00202b70 cmp r3, #3
00202b72 str r6, [r0, #0x58]
00202b74 str r1, [r0, #0x5c]
00202b76 str r5, [r0, #0x74]
00202b78 str r2, [r0, #0x68]
00202b7a str r4, [r0, #0x6c]
00202b7c bne.w #0x2025d4
00202b80 mvn r2, #0x7f
00202b84 mvn r1, #0x7b
00202b88 ldr r3, [sp, #0xc]
00202b8a ldr r7, [sp, #0x44]
00202b8c ldr.w r3, [r3, #0x108]
00202b90 ldr.w r0, [r3, #0x144]
00202b94 subs r2, r2, r3
00202b96 str r0, [sp, #0x2c]
00202b98 add.w r0, r3, #0x40
00202b9c str r0, [sp]
00202b9e add.w r0, r3, #0x180
00202ba2 subs r3, r1, r3
00202ba4 str r0, [sp, #0x30]
00202ba6 str r2, [sp, #0x34]
00202ba8 str r3, [sp, #0x3c]
00202baa mov.w r3, #0x40000000
00202bae mov.w ip, #0
00202bb2 ldr r1, [r7, #0x20]
00202bb4 ldr r2, [pc, #0x314]
00202bb6 movs r4, #0
00202bb8 smlal r3, ip, r1, r2
00202bbc lsrs r6, r3, #0x1f
00202bbe orr.w r6, r6, ip, lsl #1
00202bc2 asr.w r3, ip, #0x1f
00202bc6 mov.w ip, #0x40000000
00202bca ldr r1, [r7, #0x24]
00202bcc mov.w lr, #0
00202bd0 smlal ip, r4, r1, r2
00202bd4 mov r1, ip
00202bd6 ldr r2, [r7, #0x48]
00202bd8 mov.w ip, #0x40000000
00202bdc mov r8, r2
00202bde str r3, [sp, #0x14]
00202be0 lsrs r3, r1, #0x1f
00202be2 orr.w r3, r3, r4, lsl #1
00202be6 asrs r1, r4, #0x1f
00202be8 ldr r4, [pc, #0x2e0]
00202bea ldr r5, [r7, #0x4c]
00202bec smlal ip, lr, r8, r4
00202bf0 mov.w r8, #0
00202bf4 lsr.w sl, ip, #0x1f
00202bf8 mov.w ip, #0x40000000
00202bfc smlal ip, r8, r5, r4
00202c00 mov.w r5, #0x40000000
00202c04 lsr.w fp, ip, #0x1f
00202c08 mov.w ip, #0
00202c0c ldr r0, [r7, #-0x8]
00202c10 mov.w sb, #0
00202c14 smlal r5, ip, r0, r4
00202c18 lsrs r2, r5, #0x1f
00202c1a orr.w r0, r2, ip, lsl #1
00202c1e mov.w ip, #0x40000000
00202c22 ldr r2, [r7, #-0x4]
00202c26 ldr r5, [pc, #0x2a4]
00202c28 orr.w sl, sl, lr, lsl #1
00202c2c smlal ip, sb, r2, r5
00202c30 mov r4, ip
00202c32 lsrs r2, r4, #0x1f
00202c34 orr.w r2, r2, sb, lsl #1
00202c38 str r2, [r7, #-0x4]
00202c3c orr.w fp, fp, r8, lsl #1
00202c40 str r2, [sp, #0x28]
00202c42 ldr r2, [sp]
00202c44 str r6, [r7, #0x20]
00202c46 str r3, [r7, #0x24]
00202c48 str.w sl, [r7, #0x48]
00202c4c str.w fp, [r7, #0x4c]
00202c50 str r0, [r7, #-0x8]
00202c54 ldr r4, [r2, #-0x40]
00202c58 str r0, [sp, #0x24]
00202c5a ldr r0, [r2, #-0x3c]
00202c5e mov r2, r4
00202c60 asrs r4, r4, #0x1f
00202c62 str r3, [sp, #8]
00202c64 mul r5, r6, r4
00202c68 mul r4, r3, r4
00202c6c mov r3, r2
00202c6e mla r4, r3, r1, r4
00202c72 ldr r2, [sp, #0x14]
00202c74 str r4, [sp, #0x1c]
00202c76 ldr r4, [sp, #8]
00202c78 asr.w ip, r0, #0x1f
00202c7c mla r5, r3, r2, r5
00202c80 mul r4, r4, ip
00202c84 str r5, [sp, #0x18]
00202c86 mla r4, r0, r1, r4
00202c8a ldr r5, [sp, #0x3c]
00202c8c ldr r1, [sp]
00202c8e mov sb, r5
00202c90 mov r5, r1
00202c92 str r3, [sp, #0x10]
00202c94 ldr r3, [sp, #0x34]
00202c96 mul ip, r6, ip
00202c9a ldr.w r3, [r3, r1, lsl #1]
00202c9e ldr.w r1, [sb, r1, lsl #1]
00202ca2 add.w sb, r5, #0x40
00202ca6 str.w sb, [sp]
00202caa asr.w sb, r3, #0x1f
00202cae mla ip, r0, r2, ip
00202cb2 mul r2, sl, sb
00202cb6 mul sb, fp, sb
00202cba asr.w r8, r8, #0x1f
00202cbe mla sb, r3, r8, sb
00202cc2 asr.w lr, lr, #0x1f
00202cc6 mla r2, r3, lr, r2
00202cca asrs r5, r1, #0x1f
00202ccc str.w sb, [sp, #0x20]
00202cd0 mul sb, fp, r5
00202cd4 mul r5, sl, r5
00202cd8 str r2, [sp, #0x14]
00202cda ldr r2, [sp, #0x10]
00202cdc mla r8, r1, r8, sb
00202ce0 mla lr, r1, lr, r5
00202ce4 umull sb, r5, r6, r2
00202ce8 ldr r2, [sp, #0x18]
00202cea adds r7, #8
00202cec adds r5, r2, r5
00202cee mov r2, r5
00202cf0 umull r6, r5, r6, r0
00202cf4 add ip, r5
00202cf6 ldr r5, [sp, #8]
00202cf8 umull r0, r5, r5, r0
00202cfc subs.w r0, sb, r0
00202d00 add r4, r5
00202d02 sbc.w r4, r2, r4
00202d06 ldr r2, [sp, #0x10]
00202d08 str r4, [sp, #0x18]
00202d0a mov sb, r2
00202d0c ldr r2, [sp, #8]
00202d0e ldr r4, [sp, #0x1c]
00202d10 umull r5, r2, r2, sb
00202d14 add r2, r4
00202d16 ldr r4, [sp, #0x18]
00202d18 adds.w r0, r0, #0x40000000
00202d1c adc r4, r4, #0
00202d20 adds r5, r6, r5
00202d22 adc.w r2, ip, r2
00202d26 adds.w r5, r5, #0x40000000
00202d2a adc r2, r2, #0
00202d2e lsrs r0, r0, #0x1f
00202d30 lsrs r5, r5, #0x1f
00202d32 orr.w r0, r0, r4, lsl #1
00202d36 orr.w r5, r5, r2, lsl #1
00202d3a umull r4, r2, sl, r3
00202d3e ldr r6, [sp, #0x14]
00202d40 add.w ip, r6, r2
00202d44 umull r2, r6, sl, r1
00202d48 add lr, r6
00202d4a umull r1, r6, fp, r1
00202d4e subs r1, r4, r1
00202d50 add r8, r6
00202d52 sbc.w sl, ip, r8
00202d56 umull ip, r3, fp, r3
00202d5a ldr r4, [sp, #0x20]
00202d5c adds.w r1, r1, #0x40000000
00202d60 add r3, r4
00202d62 adc sl, sl, #0
00202d66 adds.w r2, r2, ip
00202d6a adc.w lr, lr, r3
00202d6e adds.w r2, r2, #0x40000000
00202d72 adc lr, lr, #0
00202d76 lsrs r2, r2, #0x1f
00202d78 orr.w r2, r2, lr, lsl #1
00202d7c mov.w ip, #0x40000000
00202d80 mov.w lr, #0
00202d84 lsrs r1, r1, #0x1f
00202d86 ldr r6, [sp, #0x2c]
00202d88 orr.w r1, r1, sl, lsl #1
00202d8c subs r4, r0, r1
00202d8e smlal ip, lr, r4, r6
00202d92 mov.w r4, #0x40000000
00202d96 mov r3, ip
00202d98 mov.w ip, #0
00202d9c add r1, r0
00202d9e subs r0, r5, r2
00202da0 smlal r4, ip, r0, r6
00202da4 ldr r0, [sp, #0x24]
00202da6 add r5, r2
00202da8 lsrs r4, r4, #0x1f
00202daa sub.w r2, r0, r1, asr #1
00202dae add r1, r0
00202db0 ldr r0, [sp, #0x28]
00202db2 orr.w r4, r4, ip, lsl #1
00202db6 lsrs r3, r3, #0x1f
00202db8 orr.w r3, r3, lr, lsl #1
00202dbc str r1, [r7, #-0x10]
00202dc0 sub.w r1, r0, r5, asr #1
00202dc4 add r5, r0
00202dc6 adds r0, r2, r4
00202dc8 subs r2, r2, r4
00202dca str r2, [r7, #0x18]
00202dcc subs r2, r1, r3
00202dce add r3, r1
00202dd0 str r5, [r7, #-0xc]
00202dd4 str r3, [r7, #0x1c]
00202dd6 ldr r5, [sp]
00202dd8 ldr r3, [sp, #0x30]
00202dda str r0, [r7, #0x40]
00202ddc cmp r3, r5
00202dde str r2, [r7, #0x44]
00202de0 bne.w #0x202baa
0020365a ldr r3, [sp, #0x28]
0020365c sub.w r1, lr, r1
00203660 sub.w r6, ip, r6
00203664 cmp r3, #3
00203666 str r4, [r0, #0x58]
00203668 str r2, [r0, #0x5c]
0020366a str r5, [r0, #0x74]
0020366c str r1, [r0, #0x68]
0020366e str r6, [r0, #0x6c]
00203670 bne.w #0x2030a4
00203674 movs r3, #0
00203676 str r3, [sp, #4]
00203678 ldr r3, [sp, #0xc]
0020367a ldr r7, [sp, #0x48]
0020367c ldr.w r3, [r3, #0x108]
00203680 ldr.w r2, [r3, #0x504]
00203684 str r3, [sp, #0x38]
00203686 adds r3, #4
00203688 str r2, [sp, #0x14]
0020368a str r3, [sp, #0x18]
0020368c mov.w r3, #0x40000000
00203690 ldrd r6, r5, [r7, #0x48]
00203694 mov.w ip, #0
00203698 ldr r1, [r7, #0x20]
0020369a ldr r0, [pc, #0x308]
0020369c movs r4, #0
0020369e smlal r3, ip, r1, r0
002036a2 mov.w r1, #0x40000000
002036a6 ldr r2, [r7, #0x24]
002036a8 mov.w lr, #0
002036ac smlal r1, r4, r2, r0
002036b0 lsrs r2, r1, #0x1f
002036b2 orr.w r2, r2, r4, lsl #1
002036b6 asrs r1, r4, #0x1f
002036b8 mov.w r4, #0x40000000
002036bc lsr.w r8, r3, #0x1f
002036c0 str r2, [r7, #0x24]
002036c2 orr.w r8, r8, ip, lsl #1
002036c6 asr.w r3, ip, #0x1f
002036ca str r2, [sp, #8]
002036cc mov.w ip, #0
002036d0 mov.w r2, #0x40000000
002036d4 smlal r4, lr, r6, r0
002036d8 lsr.w sl, r4, #0x1f
002036dc asr.w r4, lr, #0x1f
002036e0 smlal r2, ip, r5, r0
002036e4 mov r6, r0
002036e6 str r4, [sp, #0x10]
002036e8 mov.w r5, #0x40000000
002036ec movs r4, #0
002036ee orr.w sl, sl, lr, lsl #1
002036f2 lsr.w lr, r2, #0x1f
002036f6 ldr r2, [r7, #-0x8]
002036fa mov r0, ip
002036fc smlal r5, r4, r2, r6
00203700 lsrs r2, r5, #0x1f
00203702 orr.w r2, r2, r4, lsl #1
00203706 movs r5, #0
00203708 mov.w r4, #0x40000000
0020370c str r2, [r7, #-0x8]
00203710 str r2, [sp, #0x2c]
00203712 ldr r2, [r7, #-0x4]
00203716 asrs r0, r0, #0x1f
00203718 smlal r4, r5, r2, r6
0020371c lsrs r2, r4, #0x1f
0020371e orr.w r2, r2, r5, lsl #1
00203722 str r2, [r7, #-0x4]
00203726 orr.w lr, lr, ip, lsl #1
0020372a str r0, [sp, #0x28]
0020372c str r2, [sp, #0x30]
0020372e ldr r0, [sp, #4]
00203730 ldr r2, [sp, #0x38]
00203732 str.w r8, [r7, #0x20]
00203736 str.w sl, [r7, #0x48]
0020373a str.w lr, [r7, #0x4c]
0020373e ldr r5, [sp, #0x18]
00203740 ldr.w r4, [r2, r0, lsl #2]
00203744 ldr.w r0, [r5, r0, lsl #2]
00203748 ldr r5, [sp, #8]
0020374a asrs r6, r4, #0x1f
0020374c mul fp, r8, r6
00203750 mul r6, r5, r6
00203754 mla fp, r4, r3, fp
00203758 str r4, [sp, #0x1c]
0020375a mla r4, r4, r1, r6
0020375e str r4, [sp, #0x20]
00203760 ldr r4, [sp, #8]
00203762 asr.w ip, r0, #0x1f
00203766 mul r4, r4, ip
0020376a mul ip, r8, ip
0020376e ldr r5, [sp, #4]
00203770 mla ip, r0, r3, ip
00203774 ldr.w r3, [r2, r5, lsl #3]
00203778 ldr r2, [sp, #0x18]
0020377a mla r4, r0, r1, r4
0020377e ldr.w r1, [r2, r5, lsl #3]
00203782 mov r2, r5
00203784 asr.w sb, r3, #0x1f
00203788 adds r2, #0x40
0020378a str r2, [sp, #4]
0020378c mul r2, sl, sb
00203790 ldr r6, [sp, #0x10]
00203792 mul sb, lr, sb
00203796 mla r2, r3, r6, r2
0020379a str r2, [sp, #0x24]
0020379c ldr r6, [sp, #0x28]
0020379e asrs r5, r1, #0x1f
002037a0 mla sb, r3, r6, sb
002037a4 str.w sb, [sp, #0x28]
002037a8 mul sb, lr, r5
002037ac mul r5, sl, r5
002037b0 mla sb, r1, r6, sb
002037b4 ldr r6, [sp, #0x10]
002037b6 ldr r2, [sp, #0x1c]
002037b8 mla r6, r1, r6, r5
002037bc str r6, [sp, #0x10]
002037be umull r6, r5, r8, r2
002037c2 add fp, r5
002037c4 umull r8, r5, r8, r0
002037c8 add ip, r5
002037ca ldr r5, [sp, #8]
002037cc adds r7, #8
002037ce umull r0, r5, r5, r0
002037d2 add r4, r5
002037d4 mov r5, r2
002037d6 ldr r2, [sp, #8]
002037d8 subs r0, r6, r0
002037da umull r5, r2, r2, r5
002037de sbc.w fp, fp, r4
002037e2 ldr r4, [sp, #0x20]
002037e4 adds.w r0, r0, #0x40000000
002037e8 adc fp, fp, #0
002037ec add r2, r4
002037ee adds.w r5, r8, r5
002037f2 adc.w ip, ip, r2
002037f6 umull r4, r2, sl, r3
002037fa adds.w r5, r5, #0x40000000
002037fe ldr r6, [sp, #0x24]
00203800 adc ip, ip, #0
00203804 lsrs r0, r0, #0x1f
00203806 lsrs r5, r5, #0x1f
00203808 orr.w r0, r0, fp, lsl #1
0020380c orr.w r5, r5, ip, lsl #1
00203810 add.w fp, r6, r2
00203814 umull r2, ip, sl, r1
00203818 ldr r6, [sp, #0x10]
0020381a umull r1, r8, lr, r1
0020381e add ip, r6
00203820 umull r6, r3, lr, r3
00203824 subs r1, r4, r1
00203826 add r8, sb
00203828 ldr r4, [sp, #0x28]
0020382a sbc.w sl, fp, r8
0020382e adds.w r1, r1, #0x40000000
00203832 add.w sb, r4, r3
00203836 adc sl, sl, #0
0020383a adds r2, r2, r6
0020383c adc.w lr, ip, sb
00203840 adds.w r2, r2, #0x40000000
00203844 adc lr, lr, #0
00203848 lsrs r2, r2, #0x1f
0020384a orr.w r2, r2, lr, lsl #1
0020384e mov.w ip, #0x40000000
00203852 mov.w lr, #0
00203856 lsrs r1, r1, #0x1f
00203858 orr.w r1, r1, sl, lsl #1
0020385c ldr r6, [sp, #0x14]
0020385e subs r4, r0, r1
00203860 smlal ip, lr, r4, r6
00203864 mov r3, ip
00203866 lsrs r6, r3, #0x1f
00203868 orr.w r6, r6, lr, lsl #1
0020386c mov.w ip, #0x40000000
00203870 mov.w lr, #0
00203874 ldr r3, [sp, #0x14]
00203876 add r0, r1
00203878 subs r1, r5, r2
0020387a smlal ip, lr, r1, r3
0020387e add r5, r2
00203880 mov r2, ip
00203882 ldr r3, [sp, #0x2c]
00203884 ldr r1, [sp, #0x30]
00203886 lsrs r2, r2, #0x1f
00203888 sub.w ip, r3, r0, asr #1
0020388c orr.w r2, r2, lr, lsl #1
00203890 add r0, r3
00203892 sub.w r3, r1, r5, asr #1
00203896 add r5, r1
00203898 add.w r1, ip, r2
0020389c sub.w r2, ip, r2
002038a0 str r2, [r7, #0x18]
002038a2 subs r2, r3, r6
002038a4 str r2, [r7, #0x44]
002038a6 ldr r2, [sp, #4]
002038a8 add r3, r6
002038aa cmp.w r2, #0x140
002038ae str r0, [r7, #-0x10]
002038b2 str r5, [r7, #-0xc]
002038b6 str r1, [r7, #0x40]
002038b8 str r3, [r7, #0x1c]
002038ba bne.w #0x20368c
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def wide(a, b):
    # Signed high word recovered from the unsigned product and the two
    # sign-mask terms. The low word needs no correction.
    x, y = a & 0xFFFFFFFF, b & 0xFFFFFFFF
    raw = x * y
    hi = r3.s32((raw >> 32) + x * (b >> 31) + y * (a >> 31))
    p = (hi << 32) + (raw & 0xFFFFFFFF)
    need(p == a * b, "two's-complement product correction")
    return p


def local(a, b, c, t1, t2, e):
    def q(product):
        return r3.s32((product + (1 << 30)) >> 31)

    def third(pair):
        return tuple(q(x * 0x2AAAAAAA) for x in pair)

    def rotate(z, t):
        x, y = third(z)
        r, i = t
        return (q(wide(x, r) - wide(y, i)), q(wide(x, i) + wide(y, r)))

    x, y = third(a)
    p, r = rotate(b, t1)
    u, v = rotate(c, t2)
    s, t = r3.s32(p + u), r3.s32(r + v)
    f, g = q(r3.s32(p - u) * e), q(r3.s32(r - v) * e)
    m, n = r3.s32(x - (s >> 1)), r3.s32(y - (t >> 1))
    return (
        (r3.s32(x + s), r3.s32(y + t)),
        (r3.s32(m - g), r3.s32(n + f)),
        (r3.s32(m + g), r3.s32(n - f)),
    )


def stage(work, tw):
    step = len(work) // 15
    for block in range(0, len(work), 15):
        for k in range(5):
            pos = [block + k + 5 * j for j in range(3)]
            args = (*(work[i] for i in pos), tw[step * k], tw[2 * step * k], tw[len(work) // 3][1])
            y = local(*args)
            need(y == r3.butterfly(*args), "direct signed calculation")
            for i, z in zip(pos, y, strict=True):
                work[i] = z


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True
    for line in OPS.strip().splitlines():
        anchor, text = line.split(" ", 1)
        pc = int(anchor, 16)
        i = next(cs.disasm(data[pc - VIEW : pc - VIEW + 4], pc, count=1))
        need(f"{i.mnemonic} {i.op_str}" == text, line)
        if "[pc," in text:
            target = ((pc + 4) & ~3) + i.operands[1].mem.disp
            need(
                target - VIEW in (0x03BBD4, 0x03C6AC)
                and unpack_from("<I", data, target - VIEW)[0] == r3.THIRD,
                "one-third literal load",
            )
    for a in (-(1 << 31), -23, 0, 9, (1 << 31) - 1):
        for b in (-(1 << 31), -2, 0, 1, (1 << 31) - 1):
            wide(a, b)
    refs = []
    for size, delta in ((120, 0x144), (480, 0x504)):
        if size == 120:
            keys = [((p - 64) // 8, (2 * p - 128) // 8) for p in range(64, 384, 64)]
        else:
            keys = [((j << 2) // 8, (j << 3) // 8) for j in range(0, 320, 64)]
        need(keys == [(size * k // 15, 2 * size * k // 15) for k in range(5)], "root subscripts")
        need(delta == 8 * (size // 3) + 4, "rotation component")
        seen = []
        for g in range(size // 15):
            cursor = -72 + 40 * (3 * g + 2)
            for k in range(5):
                p = cursor + k * 8
                before = [p - 8, p + 32, p + 72]
                after = [p + 8 - 16, p + 8 + 24, p + 8 + 64]
                need(before == after, "same input and output slots")
                seen.extend(after)
        need(sorted(seen) == list(range(0, 8 * size, 8)), "address census")
        tw, _ = factory.roots(data, size)
        need(factory.signature(tw) == factory.CHECKS[size][1], "twiddle sequence")
        roots = [(tw[l], tw[h], tw[size // 3][1]) for l, h in keys]
        refs.append(roots)
        a, b, c = (51, -21), (110, -77), (-128, 117)
        work = ([a] * 5 + [b] * 5 + [c] * 5) * (size // 15)
        stage(work, tw)
        need(work[3::5] == [(62, -56), (-37, 79), (27, -43)] * (size // 15), "k=3 results")
        need(
            r3.butterfly(a, b, c, *roots[3], shift=False) == ((62, -56), (-37, 78), (27, -44)),
            "truncate-towards-zero control",
        )
        print(f"R={size}: {size // 15} groups of 15, rotations {keys}")
    need(refs[0] == refs[1] and refs[0][0][2] == -1859775330, "common rotations")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
