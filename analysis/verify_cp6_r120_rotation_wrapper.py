#!/usr/bin/env python3
"""Verify the finite CP6 R=120 pre/post rotations and output word placement."""

from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from math import pi, sqrt
from pathlib import Path
from struct import pack, unpack

import verify_cp6_r120_joined_transform as core
from verify_cp6_radix8_butterfly import f32, word

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02D13C
OPS = """
00200be0 add.w r8, r4, #0x2f0
00200bea add.w r3, r4, #0xf70
00200bee str r3, [sp, #4]
00200bf0 add.w r3, r4, #0x7f0
00200bf4 str r3, [sp]
00200bf6 mov r0, r8
00200bf8 add.w r3, r4, #0xbb0
00200bfc ldr r2, [r5, #0x48]
00200bfe ldr r1, [r5, #0x20]
00200c00 bl #0x2064d0
002039a8 push.w {r4, r5, r6, r7, r8, sb, lr}
002039ac vpush {d8}
002039b0 cmp r1, r2
002039b2 sub sp, #0xc
002039b4 beq.w #0x2064b6
002039b8 ldrd r3, r6, [r0, #4]
002039bc mov sb, r1
002039be ldr r1, [r0]
002039c0 mov r5, r2
002039c2 asrs r7, r1, #1
002039c4 vmov s15, r7
002039c8 vcvt.f32.s32 s0, s15
002039cc vcmp.f32 s0, #0
002039d0 vmrs apsr_nzcv, fpscr
002039d4 ldr r2, [r0, #0x10]
002039d6 ldr r4, [r2, #0x10]
002039d8 bmi.w #0x2064a2
002039dc vsqrt.f32 s15, s0
002039e0 vmov.f32 s14, #1.000000e+00
002039e4 cmp r7, #0
002039e6 vdiv.f32 s16, s14, s15
002039ea ble #0x203a88
002039ec mov ip, sb
002039ee mov r0, r5
002039f0 mov.w lr, #0
002039f4 lsl.w r8, r1, #2
002039f8 add.w r2, sb, r1, lsl #2
002039fc vldr s15, [r3, #4]
00203a00 vldr s12, [r2, #-4]
00203a04 vldr s14, [r3]
00203a08 vldr s13, [ip]
00203a0c vnmul.f32 s15, s15, s12
00203a10 vfma.f32 s15, s13, s14
00203a14 vstr s15, [r0]
00203a18 vldr s12, [r3, #4]
00203a1c vldr s15, [ip]
00203a20 vldr s13, [r2, #-4]
00203a24 vldr s14, [r3]
00203a28 vmul.f32 s15, s15, s12
00203a2c vfma.f32 s15, s13, s14
00203a30 vstr s15, [r0, #4]
00203a34 vldr s12, [r2, #-0xc]
00203a38 vldr s15, [r3, #0xc]
00203a3c vldr s13, [ip, #8]
00203a40 vldr s14, [r3, #8]
00203a44 vnmul.f32 s15, s15, s12
00203a48 vfma.f32 s15, s13, s14
00203a4c vstr s15, [r0, #8]
00203a50 vldr s15, [ip, #8]
00203a54 vldr s12, [r3, #0xc]
00203a58 vldr s13, [r2, #-0xc]
00203a5c vldr s14, [r3, #8]
00203a60 vmul.f32 s15, s15, s12
00203a64 vfma.f32 s15, s13, s14
00203a68 add.w lr, lr, #2
00203a6c cmp r7, lr
00203a6e add.w r3, r3, #0x10
00203a72 add.w r0, r0, #0x10
00203a76 add.w ip, ip, #0x10
00203a7a sub.w r2, r2, #0x10
00203a7e vstr s15, [r0, #-4]
00203a82 bgt #0x2039fc
00203a84 cmp r1, #0xdc
00203a86 beq #0x203b1e
00203a88 cmp r1, #0xf0
00203a8a beq.w #0x204ee6
00203a96 mov r1, sb
00203a98 mov r3, r6
00203a9a movs r2, #0
00203a9c add r8, sb
00203a9e vldr s11, [r4]
00203aa2 vldr s13, [r4, #4]
00203aa6 vldr s15, [r3, #4]
00203aaa vldr s12, [r3]
00203aae vnmul.f32 s14, s15, s13
00203ab2 vmul.f32 s15, s11, s15
00203ab6 vfma.f32 s14, s11, s12
00203aba vfma.f32 s15, s12, s13
00203abe vmul.f32 s14, s16, s14
00203ac2 vnmul.f32 s15, s15, s16
00203ac6 sub.w r8, r8, #0x10
00203aca vstr s14, [r1]
00203ace vstr s15, [r8, #0xc]
00203ad2 vldr s11, [r4, #8]
00203ad6 vldr s13, [r4, #0xc]
00203ada vldr s15, [r3, #0xc]
00203ade vldr s12, [r3, #8]
00203ae2 vnmul.f32 s14, s15, s13
00203ae6 vmul.f32 s15, s11, s15
00203aea vfma.f32 s14, s11, s12
00203aee vfma.f32 s15, s12, s13
00203af2 vmul.f32 s14, s16, s14
00203af6 vnmul.f32 s15, s15, s16
00203afa adds r2, #2
00203afc cmp r7, r2
00203afe add.w r4, r4, #0x10
00203b02 add.w r3, r3, #0x10
00203b06 add.w r1, r1, #0x10
00203b0a vstr s14, [r1, #-8]
00203b0e vstr s15, [r8, #4]
00203b12 bgt #0x203a9e
00203b14 add sp, #0xc
00203b16 vpop {d8}
00204ee6 ldr r3, [r5]
00204ee8 mov r0, r4
00204eea str r3, [r4]
00204eec ldr r3, [r5, #4]
00204eee mov.w r8, #0x3c0
00204ef2 str r3, [r4, #4]
002064d0 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
002064d4 mov r6, r0
002064d6 mov r4, r1
002064d8 sub sp, #0xc
002064da ldrd sl, r0, [sp, #0x30]
002064de mov r8, r2
002064e0 mov r1, r6
002064e2 mov r2, sl
002064e4 mov sb, r3
002064e6 bl #0x2039a8
002064ea cmp r4, #0xdc
002064ec beq.w #0x206760
002064f0 cmp r4, #0xf0
002064f2 beq #0x2064fa
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def rotate(x, coeff):
    u, v = x
    a, b = coeff
    return core.fused32(-f32(v*b), u, a), core.fused32(f32(u*b), v, a)


def wrapper(x, pre, post, data):
    pairs = [rotate((x[2*i], x[239-2*i]), pre[i]) for i in range(120)]
    natural = core.join(pairs, data)
    scale = f32(1 / f32(sqrt(120.0)))
    result = [None] * 240
    for i, p in enumerate(natural):
        re, im = rotate(p, post[i])
        result[2*i], result[239-2*i] = f32(re*scale), -f32(im*scale)
    return result


def parity_walks():
    pairs = []
    end = 240*4
    for base in range(0, end, 16):
        # The pre-loop increments its forward source by 16 and retreats the
        # reverse source by 16. The post-loop retreats before its two stores.
        pre = [(base, end-base-4), (base+8, end-base-12)]
        reverse = end-base-16
        post = [(base, reverse+12), (base+8, reverse+4)]
        need(pre == post, "same two forward/even and reverse/odd slots")
        pairs.extend(pre)
    need(pairs == [(8*i, 4*(239-2*i)) for i in range(120)], "full pair order")
    need(sorted(q for pair in pairs for q in pair) == list(range(0, end, 4)), "240 unique word offsets")


def host_examples(data):
    parity_walks()
    root = f32(sqrt(120.0))
    scale = f32(1/root)
    need((word(root), word(scale)) == (0x412F456F, 0x3DBAF4BA), "two distinct scale operations")
    x = [0.0]*240
    x[-1] = 1.0
    exact = [(1.0, 0.0)]*120
    result = wrapper(x, exact, exact, data)
    need(result[::2] == [0]*120 and result[1::2] == [-scale]*120,
         "every even zero and every reversed odd imaginary minus scale")

    near_one, g = (unpack("<f", pack("<I", i))[0] for i in (0x3F800001, 0x3F3504F3))
    need(word(rotate((near_one, 1.0), (g, g))[0]) == 0x33B504F3, "fused real cancellation")
    need(word(f32(f32(near_one*g)-g)) == 0x33800000, "premature rounding differs")

    mixed = [f32(((63*i*i+13*i+9) % 137-68)/8) for i in range(240)]

    def coefficients(j):
        values = [exp(-1j*pi*(i+j)/240) for i in range(120)]
        return [(f32(z.real), f32(z.imag)) for z in values]

    pre, post = coefficients(0.25), coefficients(0)
    result = wrapper(mixed, pre, post, data)
    # Independent reference, with the same supplied binary32 rotation pairs,
    # but not the staged FFT, the exact FMA path, or the rounded scale word.
    before = [complex(mixed[2*i], mixed[239-2*i])*complex(*pre[i]) for i in range(120)]
    after = core.direct([(a.real, a.imag) for a in before])
    diff = []
    for i in range(120):
        r = (complex(*after[i])*complex(*post[i]))/sqrt(120.0)
        diff.extend((abs(result[2*i]-r.real), abs(result[239-2*i]+r.imag)))
    need(max(diff) < 3.07e-6, "240-word mixed comparison")
    print(f"CP6 R120 rotations: parity census and 240-word mixed difference {max(diff):.12g}")


def verify(data):
    from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        pc = int(anchor, 16)
        p = pc - VIEW
        need(0x02D13C <= p < 0x039884, "CP6 alias extent")
        i = next(cs.disasm(data[p:p+4], pc, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}".rstrip() == expected, f"instruction {anchor}")
    core.verify(data)
    host_examples(data)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
