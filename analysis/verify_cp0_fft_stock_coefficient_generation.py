#!/usr/bin/env python3
"""Check CP0 FFT weight generation through pinned finite sine/cosine arithmetic."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from pathlib import Path
from struct import unpack_from

import verify_cp0_real_fft_forward_inverse as fft
import verify_xip_f32_eq_trig_kernels as trig
import verify_xip_f32_medium_angle_reduction as reduction
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

CP0 = 0x00200000 - 0x01D128
XIP = 0x0C018000
MID = 0x3F490FDB
LIMIT = 0x3F490FD8
LITERALS = (
    (0x00203B18, 0x020CC8, MID),
    (0x00203BB8, 0x020D50, MID),
    (0x0020E162, 0x02B294, 0x0C1B2F29),
    (0x0020E1A2, 0x02B2D4, 0x0C1B2FB1),
    (0x0C1B2F2C, 0x19AFA8, LIMIT),
    (0x0C1B2F6E, 0x19AFAC, 0),
    (0x0C1B2FB4, 0x19B034, LIMIT),
    (0x0C1B2FFA, 0x19B038, 0),
)
CASES = (
    (256, 92, 0x3CC90FDB, (8, 8, 185, 182), Q(11, 2**25), (
        "9b04e0dcfc8937aab4756d30af13bc5ff74044af756b8af641de775be93f0195",
        "1bb50c2c1939ca406617f6e509cdf5bc4c6cdd563cde09fd0c2d6522daa0ab63",
        "9b1d427a6a0e258002b160c2f7fdaba515e03b236e58daaddaab57a6d0b23103",
        "1622aa20b2e75a2bee2c4b067bbc5c0311a0fdf5b8b904bcb810eae87e9956a0",
    )),
    (512, 188, 0x3C490FDB, (16, 15, 431, 429), Q(7, 2**24), (
        "c3c97031c61805b32e1d3dd8754d38b68c087cfff09f929818cca2229b67207b",
        "2866707d2cd4c2b9b83a8699ff18717ac4158b4c08561a902dbe75822a626892",
        "6d31c71916eca068edcb97c3a4037b888f38bc2f9f62b4bd438a298ef8ba25da",
        "d64cbe3714a6b8b5755fd84936bae1622bb6a087c80a2394217c44290e30cb32",
    )),
)

OPS = """
00203af0 push.w {r4, r5, r6, r7, r8, sb, sl, lr}
00203af4 movs r3, #1
00203af6 cmp r0, #2
00203af8 vpush {d8, d9}
00203afc mov r8, r1
00203afe str r0, [r1]
00203b00 str r3, [r1, #4]
00203b02 bgt #0x203b0c
00203b04 vpop {d8, d9}
00203b08 pop.w {r4, r5, r6, r7, r8, sb, sl, pc}
00203b0c asr.w sl, r0, r3
00203b10 vmov s15, sl
00203b14 vcvt.f32.s32 s0, s15
00203b18 vldr s15, [pc, #0x84]
00203b1c vdiv.f32 s18, s15, s0
00203b20 mov.w r3, #0x3f800000
00203b24 str r3, [r2]
00203b26 movs r3, #0
00203b28 str r3, [r2, #4]
00203b2a add.w r5, r2, sl, lsl #2
00203b2e mov r4, r0
00203b30 mov sb, r2
00203b32 vmul.f32 s0, s0, s18
00203b36 bl #0x2081f4
00203b3a cmp.w sl, #2
00203b3e vstr s0, [r5]
00203b42 vstr s0, [r5, #4]
00203b46 ble #0x203b04
00203b48 mov r7, sb
00203b4a add.w r6, sb, r4, lsl #2
00203b4e movs r5, #2
00203b50 vmov s15, r5
00203b54 vcvt.f32.s32 s17, s15
00203b58 adds r5, #2
00203b5a vmul.f32 s17, s17, s18
00203b5e subs r6, #8
00203b60 vmov.f32 s0, s17
00203b64 bl #0x2081f4
00203b68 vmov.f32 s16, s0
00203b6c vmov.f32 s0, s17
00203b70 bl #0x2081f0
00203b74 cmp sl, r5
00203b76 vstr s16, [r7, #8]
00203b7a vstr s0, [r7, #0xc]
00203b7e vstr s0, [r6]
00203b82 vstr s16, [r6, #4]
00203b86 add.w r7, r7, #8
00203b8a bgt #0x203b50
00203b8c vpop {d8, d9}
00203b90 mov r2, sb
00203b92 add.w r1, r8, #8
00203b96 mov r0, r4
00203b98 pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
00203b9c b.w #0x20313c
00203ba4 cmp r0, #1
00203ba6 str r0, [r1, #4]
00203ba8 bgt #0x203bac
00203baa bx lr
00203bac push {r3, r4, r5, r6, r7, lr}
00203bae asrs r7, r0, #1
00203bb0 vmov s15, r7
00203bb4 vcvt.f32.s32 s0, s15
00203bb8 vldr s15, [pc, #0x6c]
00203bbc vpush {d8, d9}
00203bc0 vdiv.f32 s18, s15, s0
00203bc4 mov r5, r2
00203bc6 mov r4, r0
00203bc8 vmov.f32 s17, #5.000000e-01
00203bcc vmul.f32 s0, s0, s18
00203bd0 bl #0x2081f4
00203bd4 vmul.f32 s15, s0, s17
00203bd8 add.w r3, r5, r7, lsl #2
00203bdc cmp r7, #1
00203bde vstr s0, [r5]
00203be2 vstr s15, [r3]
00203be6 beq #0x203c22
00203be8 adds r6, r5, #4
00203bea add.w r5, r5, r4, lsl #2
00203bee movs r4, #1
00203bf0 vmov s15, r4
00203bf4 vcvt.f32.s32 s16, s15
00203bf8 adds r4, #1
00203bfa vmul.f32 s16, s16, s18
00203bfe vmov.f32 s0, s16
00203c02 bl #0x2081f4
00203c06 vmul.f32 s15, s0, s17
00203c0a vmov.f32 s0, s16
00203c0e vstmia r6!, {s15}
00203c12 bl #0x2081f0
00203c16 vmul.f32 s0, s0, s17
00203c1a cmp r7, r4
00203c1c vstmdb r5!, {s0}
00203c20 bne #0x203bf0
00203c22 vpop {d8, d9}
00203c26 pop {r3, r4, r5, r6, r7, pc}
002081f0 b.w #0x20e1a0
002081f4 b.w #0x20e160
0020e160 push {r0}
0020e162 ldr r0, [pc, #8]
0020e164 mov ip, r0
0020e166 pop {r0}
0020e168 bx ip
0020e1a0 push {r0}
0020e1a2 ldr r0, [pc, #8]
0020e1a4 mov ip, r0
0020e1a6 pop {r0}
0020e1a8 bx ip
002041d8 mov r2, r5
002041da mov r1, r0
002041dc mov r0, fp
002041de bl #0x203af0
002041e2 add.w r2, r5, sl
002041e6 mov r1, r8
002041e8 mov r0, fp
002041ea bl #0x203ba4
002041f0 mov.w sl, #0x100
002041f4 mov.w fp, #0x40
002041f8 mov.w sb, #0x400
002041fc mov.w r1, #0x200
00204204 mov.w sl, #0x200
00204208 mov.w fp, #0x80
0020420c mov.w sb, #0x800
00204210 mov.w r1, #0x400
0c1b2f28 vmov r3, s0
0c1b2f2c ldr r2, [pc, #0x78]
0c1b2f2e bic r3, r3, #0x80000000
0c1b2f32 cmp r3, r2
0c1b2f34 ble #0xc1b2f6e
0c1b2f36 cmp.w r3, #0x7f800000
0c1b2f3a blt #0xc1b2f42
0c1b2f3c vsub.f32 s0, s0, s0
0c1b2f40 bx lr
0c1b2f42 push {lr}
0c1b2f44 sub sp, #0xc
0c1b2f46 mov r0, sp
0c1b2f48 bl #0xc1b303c
0c1b2f6e vldr s1, [pc, #0x3c]
0c1b2f72 b.w #0xc1b3af0
0c1b2f76 vldr s1, [sp, #4]
0c1b2f7a vldr s0, [sp]
0c1b2f7e bl #0xc1b4270
0c1b2f82 vneg.f32 s0, s0
0c1b2f86 b #0xc1b2f68
0c1b2fb0 vmov r3, s0
0c1b2fb4 ldr r2, [pc, #0x7c]
0c1b2fb6 bic r3, r3, #0x80000000
0c1b2fba cmp r3, r2
0c1b2fbc ble #0xc1b2ff8
0c1b2fbe cmp.w r3, #0x7f800000
0c1b2fc2 blt #0xc1b2fca
0c1b2fc4 vsub.f32 s0, s0, s0
0c1b2fc8 bx lr
0c1b2fca push {lr}
0c1b2fcc sub sp, #0xc
0c1b2fce mov r0, sp
0c1b2fd0 bl #0xc1b303c
0c1b2ff8 movs r0, #0
0c1b2ffa vldr s1, [pc, #0x3c]
0c1b2ffe b.w #0xc1b4270
0c1b3002 vldr s1, [sp, #4]
0c1b3006 vldr s0, [sp]
0c1b300a bl #0xc1b3af0
"""

def verify(image):
    pi4 = fft.verify(image)
    trig.verify(image)
    reduction.verify(image)
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(a):
        base = CP0 if a < XIP else XIP
        p = a - base
        return next(md.disasm(image[p:p+4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = insn(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else None
        fft.need(actual == expected, f"{anchor}: {expected}")
    for a, p, w in LITERALS:
        i = insn(a)
        fft.need(i, f"literal instruction {a:#x}")
        op = i.operands[-1]
        base = CP0 if a < XIP else XIP
        fft.need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
                 ((a+4) & ~3) + op.mem.disp - base == p and
                 unpack_from("<I", image, p)[0] == w, f"loaded word {p:#x}")

    sine = unpack_from("<7f", image, 0x19C2E4)
    cosine = unpack_from("<6f", image, 0x19BBD4)
    lo, hi = unpack_from("<II", image, 0x19BBEC)
    lim0, lim1, p1, near, t1, lim2 = unpack_from("<6I", image, 0x19B270)
    p2, t2, inv, _, p3, t3 = unpack_from("<6I", image, 0x19B290)
    f = trig.f
    const = (lim0, lim1, f(p1), near, f(t1), lim2, f(p2), f(t2), f(inv), f(p3), f(t3))
    table = unpack_from("<32I", image, 0x0180BC)

    def evaluate(a, kind):
        x = float(a)
        raw = trig.bits(x)
        if raw <= LIMIT:
            y = (trig.sine_kernel(x, 0.0, False, sine) if kind == "sin"
                 else trig.cosine_kernel(x, 0.0, cosine, lo, hi))
            return Q(y), False
        fft.need(raw == MID and kind == "cos", "only stock midpoint cosines reduce")
        q, high, low, count = reduction.reduce_finite(x, const, table)
        fft.need((q, trig.bits(high), trig.bits(low), count) ==
                 (1, 0xBF490FDA, 0xB2888600, 1), "one split and quadrant one")
        y = -trig.sine_kernel(high, low, True, sine)
        # Equality here does not permit omitting the range-reduction instructions.
        direct = trig.cosine_kernel(x, 0.0, cosine, lo, hi)
        fft.need(trig.bits(y) == trig.bits(direct) == 0x3F3504F3, "midpoint rounded result")
        return Q(y), True

    return pi4, evaluate


def rows(n, pi4, evaluate, step_word, direct_count):
    m, h = n//4, n//8
    delta = fft.f32(pi4/h)
    fft.need(fft.bits_of(delta) == step_word, "rounded radian step")
    counts = [0, 0]

    def at(j, kind):
        y, reduced = evaluate(fft.f32(j*delta), kind)
        counts[reduced] += 1
        return y

    w = [None]*m
    w[0], w[1] = Q(1), Q(0)
    w[h] = w[h+1] = at(h, "cos")
    for j in range(2,h,2):
        cos, sin = at(j, "cos"), at(j, "sin")
        w[j], w[j+1] = cos, sin
        w[m-j], w[m-j+1] = sin, cos
    wp = [v for pair in fft.bitrev(list(zip(w[::2],w[1::2],strict=True))) for v in pair]
    c = [None]*m
    c[0] = at(h, "cos")
    c[h] = fft.f32(c[0]/2)
    for j in range(1,h):
        c[j] = fft.f32(at(j, "cos")/2)
        c[m-j] = fft.f32(at(j, "sin")/2)
    fft.need(counts == [direct_count, 2], "wrapper branch census across two constructors")
    fft.need(wp[2] == wp[3] == c[0] and fft.bits_of(c[h]) == 0x3EB504F3,
             "row endpoints survive permutation/scaling")
    return wp, c


def replay(n, w, c):
    pcm = [fft.f32(Q((37*k+3*n)%109-54,43)) for k in range(n)]
    bins = fft.forward(pcm,w,c)
    rec = fft.inverse(bins,w,c)
    error = max(abs(a-b) for a,b in zip(pcm,rec,strict=True))
    return ([w,c,[x for pair in bins for x in pair],rec],error)


def examples(pi4, evaluate):
    a = fft.from_bits(0x3EC90FDB)
    c, reduced = evaluate(a,"cos")
    fft.need(not reduced and fft.bits_of(c) == 0x3F6C835F and
             fft.bits_of(fft.host_sincos(a)[1]) == 0x3F6C835E, "one-ULP interior witness")
    for n, direct_count, step_word, expected_changes, expected_error, signatures in CASES:
        w,c = rows(n,pi4,evaluate,step_word,direct_count)
        actual,error = replay(n,w,c)
        control,ideal_error = replay(n,*fft.weights(n,pi4))
        fft.need(error == expected_error and ideal_error == Q(3,2**23), "exact fixture residual")
        diffs = []
        for output, ref, expected in zip(actual,control,signatures,strict=True):
            words = list(map(fft.bits_of,output))
            rwords = list(map(fft.bits_of,ref))
            fft.need(fft.signature(words) == expected, "complete staged output signature")
            diffs.append(sum(x!=y for x,y in zip(words,rwords,strict=True)))
        fft.need(tuple(diffs) == expected_changes, "word differences versus ideal-angle replay")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(*verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Verified: both nominal CP0 FFT row builders and stock-trig staged forward/inverse fixtures")


if __name__ == "__main__":
    main()
