#!/usr/bin/env python3
"""Check CP8 mixed-precision synthesis rotations and compare the real scratch to DCT-IV."""

from argparse import ArgumentParser
from hashlib import sha256
from math import cos, fsum, pi, sin
from pathlib import Path
from struct import pack, unpack, unpack_from

import verify_cp8_joined_transforms as merged
import verify_cp8_r240_numeric_check as stages
import verify_cp8_r240_twiddle_replay as factory
import verify_cp8_synthesis_rotations as turns
import verify_ram2_f64_medium_angle_reduction as reduction
import verify_ram2_f64_trig_kernels as kernels
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
RAM = 0x002B9B20 - 0x00B5A8
OPS = """
0020704c cmp r1, #0
0020704e sub sp, #0x2c
00207050 it ge
00207052 movge r2, r1
00207054 ldrd fp, r6, [sp, #0x70]
00207058 add.w r5, r1, r1, lsr #31
00207064 ldrd sl, r4, [sp, #0x78]
00207068 str r3, [sp, #0x14]
0020706a asr.w r3, r5, #1
0020706e mov.w r5, #0
00207072 it lt
00207074 addlt r2, r1, #3
00207076 str r4, [sp, #0x18]
00207078 add.w r8, r7, r7, lsr #31
0020707c ldr r4, [sp, #0x80]
0020707e str r3, [sp, #0x10]
00207080 asr.w r8, r8, #1
00207084 asrs r3, r2, #2
00207086 str r4, [sp, #0x1c]
00207088 mov sb, r1
0020708a mov r4, r0
0020708c rsb r8, r8, r2, asr #2
00207090 str r3, [sp, #0xc]
00207092 str r5, [sp, #0x20]
002070a0 ldr r3, [sp, #0x18]
002070a2 ldr r2, [sp, #0xc]
002070a4 str r3, [r4, #0x20]
002070a6 ldr r3, [sp, #0x10]
002070a8 cmp.w sb, #3
002070ac strd sb, r7, [r4]
002070b0 str.w r8, [r4, #0x10]
002070b4 str.w fp, [r4, #0x28]
002070b8 str.w sl, [r4, #0x1c]
002070bc str r3, [r4, #8]
002070be str r2, [r4, #0xc]
002070c0 str r6, [r4, #0x18]
002070c2 ble.w #0x20724e
002070c6 vmov s15, r3
002070ca vmov.f32 s23, #2.500000e-01
002070ce vcvt.f32.s32 s22, s15
002070d2 vldr s21, [pc, #0x2c0]
002070d6 vldr s20, [pc, #0x2c0]
002070da mvn sb, #0x80000000
002070de mov r8, r5
002070e0 mov sl, r2
002070e2 str r7, [sp, #0x10]
002070e4 b #0x207110
002070e6 ldr r3, [r4, #0x1c]
002070e8 cmp.w r0, #-0x80000000
002070ec str.w sb, [r3, r5]
002070f0 sbcs r3, r1, #0
002070f4 blt.w #0x207226
002070f8 ldr r3, [r4, #0x1c]
002070fa add.w r8, r8, #1
002070fe add r3, r5
00207100 cmp sl, r8
00207102 str.w sb, [r3, #4]
00207106 add.w r5, r5, #8
0020710a ble.w #0x20724c
0020710e ldr r6, [r4, #0x18]
00207110 vmov s15, r8
00207114 vcvt.f32.s32 s16, s15
00207118 vadd.f32 s15, s16, s23
0020711c vmul.f32 s15, s15, s21
00207120 vdiv.f32 s15, s15, s22
00207124 vmov r0, s15
00207128 bl #0x2bba1c
0020712c vmov d0, r0, r1
00207130 vmov d9, r0, r1
00207134 bl #0x2c05d0
00207138 vmov r0, r1, d0
0020713c bl #0x2bc090
00207140 vmov s15, r0
00207144 vmul.f32 s15, s15, s20
00207148 vmov r0, s15
0020714c bl #0x2bc41c
00207150 vmov.f32 s0, s18
00207154 vmov.f32 s1, s19
00207158 mov fp, r0
0020715a mov r7, r1
0020715c bl #0x209370
00207160 vmov r0, r1, d0
00207164 bl #0x2bc090
00207168 vmov s15, r0
0020716c vmul.f32 s15, s15, s20
00207170 vmov r0, s15
00207174 bl #0x2bc41c
00207178 cmp.w fp, #-0x80000000
0020717c sbcs r3, r7, #0
00207180 blt.w #0x207364
00207184 str.w sb, [r6, r5]
00207188 cmp.w r0, #-0x80000000
0020718c sbcs r3, r1, #0
00207190 blt.w #0x20734a
00207194 ldr r3, [r4, #0x18]
00207196 add r3, r5
00207198 str.w sb, [r3, #4]
0020719c vmul.f32 s16, s16, s21
002071a0 vdiv.f32 s15, s16, s22
002071a4 vmov r0, s15
002071a8 bl #0x2bba1c
002071ac vmov d0, r0, r1
002071b0 vmov d8, r0, r1
002071b4 bl #0x2c05d0
002071b8 vmov r0, r1, d0
002071bc bl #0x2bc090
002071c0 vmov s15, r0
002071c4 vmul.f32 s15, s15, s20
002071c8 vmov r0, s15
002071cc bl #0x2bc41c
002071d0 vmov.f32 s0, s16
002071d4 vmov.f32 s1, s17
002071d8 mov r6, r0
002071da mov fp, r1
002071dc bl #0x209370
002071e0 vmov r0, r1, d0
002071e4 bl #0x2bc090
002071e8 vmov s15, r0
002071ec vmul.f32 s15, s15, s20
002071f0 vmov r0, s15
002071f4 bl #0x2bc41c
002071f8 cmp.w r6, #-0x80000000
002071fc sbcs r3, fp, #0
00207200 bge.w #0x2070e6
00207204 cmp.w r6, #-0x80000000
00207208 sbcs r3, fp, #-1
0020720c it lt
0020720e movlt.w r2, #-0x80000000
00207212 ldr r3, [r4, #0x1c]
00207214 ite lt
00207216 strlt r2, [r3, r5]
00207218 strge r6, [r3, r5]
0020721a cmp.w r0, #-0x80000000
0020721e sbcs r3, r1, #0
00207222 bge.w #0x2070f8
00207226 cmp.w r0, #-0x80000000
0020722a sbcs r3, r1, #-1
0020722e it lt
00207230 movlt.w r2, #-0x80000000
00207234 ldr r3, [r4, #0x1c]
00207236 add.w r8, r8, #1
0020723a add r3, r5
0020723c ite lt
0020723e strlt r2, [r3, #4]
00207240 strge r0, [r3, #4]
00207242 cmp sl, r8
00207244 add.w r5, r5, #8
00207248 bgt.w #0x20710e
0020734a cmp.w r0, #-0x80000000
0020734e sbcs r3, r1, #-1
00207352 it lt
00207354 movlt.w r2, #-0x80000000
00207358 ldr r3, [r4, #0x18]
0020735a add r3, r5
0020735c ite lt
0020735e strlt r2, [r3, #4]
00207360 strge r0, [r3, #4]
00207362 b #0x20719c
00207364 cmp.w fp, #-0x80000000
00207368 sbcs r3, r7, #-1
0020736c itet lt
0020736e movlt.w r3, #-0x80000000
00207372 strge.w fp, [r6, r5]
00207376 strlt r3, [r6, r5]
00207378 b #0x207188
002bba1c lsls r2, r0, #1
002bba1e asr.w r1, r2, #3
002bba22 rrx r1, r1
002bba26 lsl.w r0, r2, #0x1c
002bba2a itttt ne
002bba2c andsne r3, r2, #0xff000000
002bba30 teqne.w r3, #-0x1000000
002bba34 eorne r1, r1, #0x38000000
002bba38 bxne lr
002bba3a bics r2, r2, #0xff000000
002bba3e it eq
002bba40 bxeq lr
002bc050 lsls r2, r1, #1
002bc052 bhs #0x2bc078
002bc054 adds.w r2, r2, #0x200000
002bc058 bhs #0x2bc07e
002bc05a bpl #0x2bc078
002bc05c mvn r3, #0x3e0
002bc060 subs.w r2, r3, r2, asr #21
002bc064 bmi #0x2bc084
002bc066 lsl.w r3, r1, #0xb
002bc06a orr r3, r3, #0x80000000
002bc06e orr.w r3, r3, r0, lsr #21
002bc072 lsr.w r0, r3, r2
002bc076 bx lr
002bc078 mov.w r0, #0
002bc07c bx lr
002bc090 lsl.w r2, r1, #1
002bc094 subs.w r3, r2, #0x70000000
002bc098 itt hs
002bc09a subshs.w ip, r3, #0x200000
002bc09e rsbshs.w ip, ip, #0x1fc00000
002bc0a2 bls #0x2bc0c0
002bc0a4 and ip, r1, #0x80000000
002bc0a8 lsl.w r2, r0, #3
002bc0ac orr.w r0, ip, r0, lsr #29
002bc0b0 cmp.w r2, #-0x80000000
002bc0b4 adc.w r0, r0, r3, lsl #2
002bc0b8 it eq
002bc0ba biceq r0, r0, #1
002bc0be bx lr
002bc41c vmov s15, r0
002bc420 vcmpe.f32 s15, #0
002bc424 vmrs apsr_nzcv, fpscr
002bc428 bmi #0x2bc42e
002bc42a b.w #0x2bc474
002bc42e vneg.f32 s15, s15
002bc432 push {r3, lr}
002bc434 vmov r0, s15
002bc438 bl #0x2bc474
002bc43c rsbs r0, r0, #0
002bc43e sbc.w r1, r1, r1, lsl #1
002bc442 pop {r3, pc}
002bc474 push {r4, r6, r7, lr}
002bc476 bl #0x2bba1c
002bc47a movs r2, #0
002bc47c ldr r3, [pc, #0x2c]
002bc47e mov r6, r0
002bc480 mov r7, r1
002bc482 bl #0x2bbacc
002bc486 bl #0x2bc050
002bc48a mov r4, r0
002bc48c bl #0x2bb9d8
002bc490 movs r2, #0
002bc492 ldr r3, [pc, #0x1c]
002bc494 bl #0x2bbacc
002bc498 mov r2, r0
002bc49a mov r3, r1
002bc49c mov r0, r6
002bc49e mov r1, r7
002bc4a0 bl #0x2bb75c
002bc4a4 bl #0x2bc050
002bc4a8 mov r1, r4
002bc4aa pop {r4, r6, r7, pc}
"""
TABLES = {
    120: (
        "e4558f44ef5e8203f648f76e787d15ba906a88dfc9b6cf8266ccbdfdaacac889",
        "bfd069143375ce109faa50b8863d132a8a766057687b6aa465d8ce55933b964f",
    ),
    240: (
        "c701c5df5178acaf9ee822d8f5988e34b29108c4caf78eed8a29e0020c68fecf",
        "49688a7b7cc54bd34933bec220f19847bfb62fcbc7a358551b19575beb3e8099",
    ),
    480: (
        "1fe869e1a84f5c553387b00929873343bb589a7a34ab6f41fbd08be2ac539b94",
        "4b9ae020a17d5e27466325fe0d30ed8c2c979534756ec50fd612e2f4d6efece2",
    ),
}
ERRORS = {
    120: (169.29739, 480.14419, 55275.60977),
    240: (345.83252, 1061.07672, 40298.12086),
    480: (727.38301, 3017.01114, 33396.44953),
}


def need(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def f(x):
    return unpack("<f", pack("<f", x))[0]


def coefficients(d, size, offset):
    const = (*unpack_from("<5d", d, 0x12738), *unpack_from("<2d", d, 0x1294C))
    table = unpack_from("<32I", d, 0x17F1C)
    sc, cc = kernels.load_kernel_constants(d)
    ns, scale = unpack_from("<2f", d, 0x4009C)

    def clamp(z):
        return min(2147483647, max(-2147483648, int(f(f(z) * scale))))

    pairs = []
    for j in range(size):
        x = f(f(f(j + offset) * ns) / (2 * size))
        n, a, b, passes = reduction.reduce_finite(x, const, table)
        s, c = (
            kernels.trig_direct(x, sc, cc) if not passes else kernels.trig_reduced(n, a, b, sc, cc)
        )
        pair = clamp(c), clamp(s)
        need(pair == (clamp(cos(x)), clamp(sin(x))), "coefficient versus host library")
        pairs.append(pair)
    return pairs


def synth(x, tables, perm):
    pre, post, tw = tables
    size = len(tw)
    v = [turns.pre_rotate(x[2 * k], x[-1 - 2 * k], *pre[k]) for k in range(size)]
    y = stages.joined(v, perm, tw) if size == 240 else merged.join(v, tw, perm)
    u = [None] * len(x)
    for k in range(size):
        u[2 * k], u[-1 - 2 * k] = turns.post_rotate(*y[k], *post[k], size)
    return u


def direct(x):
    p = len(x)
    c = [cos(pi / (4 * p) * j) for j in range(8 * p)]
    return [
        fsum(x[i] * c[((2 * i + 1) * (2 * j + 1)) % (8 * p)] for i in range(p)) for j in range(p)
    ]


def test(d):
    for size, off in ((120, 0x5A6C0), (240, 0x5A6D8), (480, 0x5A708)):
        pre = coefficients(d, size, 0.25)
        post = coefficients(d, size, 0)
        tw = factory.roots(d, size)[0]
        tables = (pre, post, tw)
        perm = d[off : off + size // 5]

        need(
            (factory.signature(pre), factory.signature(post)) == TABLES[size], "coefficient tables"
        )
        need(factory.signature(tw) == factory.CHECKS[size][1], "FFT table")
        need(post[0] == (2147483647, 0), "saturated +1")
        print(f"R={size}: first pre and post pairs {pre[0]}, {post[0]}")
        p = 2 * size
        imp = [0] * p
        imp[17] = 1 << 22
        mixed = [(7919 * n * n + 23 * n + 17) % 2000003 - 1000001 for n in range(p)]
        for j, x in enumerate((imp, mixed)):
            u = synth(x, tables, perm)
            ref = direct(x)
            diffs = [abs(a - b) for a, b in zip(u, ref, strict=True)]
            peak = max(diffs)
            need(abs(peak - ERRORS[size][j]) < 0.0001, "DCT-IV comparison")
            print(f"R={size}: input {j}, max {peak:.5f} at index {diffs.index(peak)}")
            if j:
                wrong = synth(x, (post, post, tw), perm)
                control = max(abs(a - b) for a, b in zip(wrong, ref, strict=True))
                need(abs(control - ERRORS[size][2]) < 0.0001, "no quarter-step offset control")
                print(f"R={size}: no pre-rotation offset, max {control:.5f}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True
    literals = {
        0x2070D2: (0x04009C, 0xC0490FDB),
        0x2070D6: (0x0400A0, 0x4F000000),
        0x2BC47C: (0xDF34, 0x3DF00000),
        0x2BC492: (0xDF38, 0x41F00000),
    }
    # Decode each contiguous block as a unit so Thumb IT conditions are preserved.
    blocks = [
        [28748, 28764],
        [28772, 28820],
        [28832, 29260],
        [29514, 29562],
        [768540, 768578],
        [770128, 770174],
        [770192, 770240],
        [771100, 771140],
        [771188, 771244],
    ]
    instructions = {}
    for lo, hi in blocks:
        view = VIEW if lo < 0x10000 else RAM
        start = 0x200000 + lo
        for item in cs.disasm(d[start - view : start - view + hi - lo], start):
            instructions[item.address] = item
    for line in OPS.strip().splitlines():
        anchor, text = line.split(" ", 1)
        pc = int(anchor, 16)
        view = VIEW if pc < 0x2B0000 else RAM
        i = instructions[pc]
        need(f"{i.mnemonic} {i.op_str}" == text, line)
        if pc in literals:
            off, word = literals[pc]
            need(
                ((pc + 4) & ~3) + i.operands[1].mem.disp - view == off
                and unpack_from("<I", d, off)[0] == word,
                line,
            )
    hi0, hi1 = unpack_from("<2I", d, 0xDF34)
    need(
        [unpack("<d", pack("<II", 0, hi))[0] for hi in (hi0, hi1)] == [2**-32, 2**32], "limb scales"
    )
    turns.verify(d)
    test(d)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
