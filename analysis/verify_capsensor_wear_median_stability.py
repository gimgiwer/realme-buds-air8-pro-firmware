#!/usr/bin/env python3
"""Verify the nominal short/long wear medians and local deviation gates."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CONFIG = 0x2C21F4F0
A = 0x20102A04
B = 0x20102A58
MAGIC = 0x30C30C31
W_NEW = 0x3EB33333
W_OLD = 0x3F266666
LITERALS = (
    (0x0C10C14A, 0x0C10C1F0, 0x201029A0),
    (0x0C10C150, 0x0C10C1F4, 0x2010298C),
    (0x0C10C22C, 0x0C10C454, 0x2010290C),
    (0x0C10C370, 0x0C10C454, 0x2010290C),
    (0x0C10C230, 0x0C10C458, 0x201029A0),
    (0x0C10C264, 0x0C10C45C, 0x20102910),
    (0x0C10C3AA, 0x0C10C45C, 0x20102910),
    (0x0C10C26A, 0x0C10C460, B+20*4),
    (0x0C10C382, 0x0C10C460, B+20*4),
    (0x0C10C286, 0x0C10C464, B),
    (0x0C10C2E8, 0x0C10C464, B),
    (0x0C10C2CA, 0x0C10C468, MAGIC),
    (0x0C10C318, 0x0C10C468, MAGIC),
    (0x0C10C332, 0x0C10C46C, A+4),
    (0x0C10C378, 0x0C10C470, B-4),
    (0x0C10C3B6, 0x0C10C474, 0x20102ADE),
    (0x0C10C3C0, 0x0C10C478, CONFIG),
    (0x0C10C3FC, 0x0C10C478, CONFIG),
    (0x0C10C3D6, 0x0C10C47C, W_NEW),
    (0x0C10C416, 0x0C10C47C, W_NEW),
    (0x0C10C3E2, 0x0C10C480, W_OLD),
    (0x0C10C41A, 0x0C10C480, W_OLD),
    (0x0C10C3EE, 0x0C10C484, 0x20102AB0),
    (0x0C10C42A, 0x0C10C484, 0x20102AB0),
    (0x0C10C266, 0x0C10C48C, A),
    (0x0C10CC50, 0x0C10CDF8, W_NEW),
    (0x0C10CC5C, 0x0C10CDFC, W_OLD),
    (0x0C10CC68, 0x0C10CDC0, 0x20102AB0),
)
OPS = """
0c10c14e ldr r1, [r3, #0xc]
0c10c152 ldr r0, [r3, #8]
0c10c154 ldr r4, [r3, #4]
0c10c156 ldr r6, [r2, #0xc]
0c10c158 ldr.w ip, [r2, #8]
0c10c15c str r1, [r3, #0x10]
0c10c160 str r4, [r3, #8]
0c10c162 ldr r0, [r2, #4]
0c10c164 ldr r4, [r2]
0c10c166 ldr r1, [r7, #0xc]
0c10c168 str r6, [r2, #0x10]
0c10c16a strd r1, r4, [r2]
0c10c16e str.w ip, [r2, #0xc]
0c10c172 str r0, [r2, #8]
0c10c174 ldr r2, [r3]
0c10c176 str r2, [r3, #4]
0c10c178 ldr r2, [r7, #0x24]
0c10c17a str r2, [r3]
0c10c180 cmp r6, #0
0c10c182 beq.w #0xc10c490
0c10c186 strd r4, r0, [r7, #0x38]
0c10c18c strd ip, r6, [r7, #0x40]
0c10c190 str r1, [r7, #0x34]
0c10c192 add.w r6, r7, #0x34
0c10c196 add.w r4, r7, #0x44
0c10c19a mov r3, r6
0c10c19c b #0xc10c20c
0c10c20c ldr r2, [r3]
0c10c20e ldr r1, [r3, #4]!
0c10c212 cmp r2, r1
0c10c214 it gt
0c10c216 strd r1, r2, [r3, #-0x4]
0c10c21a cmp r3, r4
0c10c21c bne #0xc10c20c
0c10c21e subs r4, r3, #4
0c10c220 cmp r6, r4
0c10c222 bne #0xc10c19a
0c10c224 ldr r3, [r7, #0x3c]
0c10c228 str r3, [r7, #4]
0c10c22e str r3, [r1]
0c10c232 add.w r4, r3, #0x14
0c10c236 ldr r1, [r3], #4
0c10c23a cmp r3, r4
0c10c23c str r1, [r2], #4
0c10c240 bne #0xc10c236
0c10c242 add.w r4, r6, #0x10
0c10c246 mov r3, r6
0c10c248 ldr r2, [r3]
0c10c24a ldr r1, [r3, #4]!
0c10c24e cmp r2, r1
0c10c250 it gt
0c10c252 strd r1, r2, [r3, #-0x4]
0c10c256 cmp r4, r3
0c10c258 bne #0xc10c248
0c10c25a subs r4, #4
0c10c25c cmp r6, r4
0c10c25e bne #0xc10c246
0c10c260 ldr r2, [r7, #0x3c]
0c10c26c str r2, [r3]
0c10c26e add.w r3, ip, #0x50
0c10c272 ldr r0, [r1, #-0x4]!
0c10c276 mov lr, r3
0c10c278 str r0, [r1, #4]
0c10c27a ldr r0, [r3, #-0x4]!
0c10c27e cmp ip, r3
0c10c280 str r0, [r3, #4]
0c10c282 bne #0xc10c272
0c10c284 ldr r6, [r7, #4]
0c10c288 ldr.w r0, [ip, #0x50]
0c10c28c str.w r6, [ip]
0c10c290 str r2, [r1]
0c10c292 cmp r0, #0
0c10c294 beq.w #0xc10c4b4
0c10c29c str.w r8, [r7]
0c10c2a0 mov sb, r3
0c10c2a2 mov r8, r1
0c10c2a4 mov r0, ip
0c10c2a8 mov r3, r2
0c10c2ac add.w sl, lr, #0x4c
0c10c2b2 ldr r1, [r0, #4]!
0c10c2b6 ldr r3, [r8, #4]!
0c10c2ba cmp sl, r0
0c10c2bc add r6, r1
0c10c2be add r4, r3
0c10c2c0 bne #0xc10c2b2
0c10c2d0 asr.w sl, r6, #0x1f
0c10c2d4 smull r1, r6, sb, r6
0c10c2d8 smull r1, sb, sb, r4
0c10c2dc asrs r4, r4, #0x1f
0c10c2de rsb sl, sl, r6, asr #2
0c10c2e2 rsb r4, r4, sb, asr #2
0c10c2f0 ldr r1, [r3, #4]!
0c10c2f4 ldr r2, [sb, #4]!
0c10c2f8 sub.w r1, sl, r1
0c10c2fc subs r2, r4, r2
0c10c2fe cmp r1, #0
0c10c300 it lt
0c10c302 rsbs r1, r1, #0
0c10c304 cmp r2, #0
0c10c306 it lt
0c10c308 rsbs r2, r2, #0
0c10c30a cmp r0, r3
0c10c30c add r6, r1
0c10c30e add r8, r2
0c10c310 bne #0xc10c2f0
0c10c31a asrs r1, r6, #0x1f
0c10c31c smull r0, r6, r2, r6
0c10c320 rsb r6, r1, r6, asr #2
0c10c324 smull r1, r2, r2, r8
0c10c328 asr.w r8, r8, #0x1f
0c10c32c rsb r8, r8, r2, asr #2
0c10c330 ldr r0, [r7, #4]
0c10c334 add.w lr, lr, #0x50
0c10c33c ldr r0, [r2], #4
0c10c340 cmp lr, r2
0c10c342 str r0, [r1, #4]!
0c10c346 bne #0xc10c33c
0c10c348 add.w r4, r3, #0x50
0c10c34e ldr r1, [r2]
0c10c350 ldr r0, [r2, #4]!
0c10c354 cmp r1, r0
0c10c356 it gt
0c10c358 strd r0, r1, [r2, #-0x4]
0c10c35c cmp r4, r2
0c10c35e bne #0xc10c34e
0c10c360 subs r4, #4
0c10c362 cmp r3, r4
0c10c364 bne #0xc10c34c
0c10c366 ldr.w lr, [r3, #0x28]
0c10c374 str.w lr, [r3]
0c10c37a ldr r1, [r3, #4]!
0c10c37e str r1, [r2, #4]!
0c10c384 cmp r3, r1
0c10c386 bne #0xc10c37a
0c10c388 add.w r4, r0, #0x50
0c10c38e ldr r2, [r3]
0c10c390 ldr r1, [r3, #4]!
0c10c394 cmp r2, r1
0c10c396 it gt
0c10c398 strd r1, r2, [r3, #-0x4]
0c10c39c cmp r3, r4
0c10c39e bne #0xc10c38e
0c10c3a0 subs r4, r3, #4
0c10c3a2 cmp r0, r4
0c10c3a4 bne #0xc10c38c
0c10c3a6 ldr r1, [r0, #0x28]
0c10c3a8 ldr r2, [r7, #0x14]
0c10c3ac cmp r2, lr
0c10c3b0 str r1, [r3]
0c10c3b2 ble.w #0xc10cb3a
0c10c3b8 ldrb r3, [r3]
0c10c3ba cmp r3, #0
0c10c3bc beq.w #0xc10cc44
0c10c3c2 ldrsh.w r3, [r3, #0x38]
0c10c3c6 cmp r3, r6
0c10c3c8 ble #0xc10c3f4
0c10c3d2 vcvt.f32.s32 s15, s15
0c10c3da vcvt.f32.s32 s13, s14
0c10c3de vmul.f32 s15, s15, s12
0c10c3e6 vfma.f32 s15, s13, s14
0c10c3ea vcvt.s32.f32 s15, s15
0c10c3f0 vstr s15, [r3]
0c10c3f4 ldr r3, [r7, #0x18]
0c10c3f6 cmp r3, r1
0c10c3f8 ble.w #0xc10cb7c
0c10c3fe ldrsh.w r3, [r3, #0x3a]
0c10c402 cmp r3, r8
0c10c404 ble #0xc10c496
0c10c40e vcvt.f32.s32 s13, s14
0c10c412 vcvt.f32.s32 s15, s15
0c10c41e vmul.f32 s15, s15, s12
0c10c422 vfma.f32 s15, s13, s14
0c10c426 vcvt.s32.f32 s15, s15
0c10c42c vstr s15, [r3, #4]
0c10cc44 vmov s15, lr
0c10cc48 vmov s14, r2
0c10cc4c vcvt.f32.s32 s15, s15
0c10cc54 vcvt.f32.s32 s13, s14
0c10cc58 vmul.f32 s15, s15, s12
0c10cc60 vfma.f32 s15, s13, s14
0c10cc64 vcvt.s32.f32 s15, s15
0c10cc6a vstr s15, [r3]
0c10cc6e ldr r3, [r7, #0x18]
0c10cc70 cmp r3, r1
0c10cc72 ble #0xc10cb7c
0c10cc74 b.w #0xc10c406
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def as_float(bits):
    return Fraction(unpack("<f", pack("<I", bits))[0])


def rn(v):
    if v < 0:
        return -rn(-v)
    approx = unpack("<I", pack("<f", float(v)))[0]
    best = min(range(max(0, approx-1), approx+2), key=lambda k: (abs(as_float(k)-v), k & 1))
    return as_float(best)


def div21(n):
    return (n*MAGIC >> 34) - (n >> 31)


def median(words):
    ordered = words.copy()
    for length in range(len(ordered)-1, 0, -1):
        for i in range(length):
            if ordered[i] > ordered[i+1]:
                ordered[i], ordered[i+1] = ordered[i+1], ordered[i]
    return ordered[len(words)//2]


def analyze21(words):
    avg = div21(sum(words))
    return avg, div21(sum(abs(v-avg) for v in words)), median(words)


def baseline_step(old, recent):
    product = rn(rn(recent)*as_float(W_NEW))
    return int(rn(rn(old)*as_float(W_OLD)+product))


def armed_lower_update(old, mean_deviation, recent, limit):
    return baseline_step(old, recent) if old > recent and mean_deviation < limit else old


def fixture(limit_a, limit_b):
    assert (limit_a, limit_b) == (200, 200)
    assert median([900, -20, 700, 10, 0]) == 10
    for v in (-2**31, -22, -21, -20, -1, 0, 20, 21, 22, 2**31-1):
        assert div21(v) == int(Fraction(v, 21))
    a = [-2000, *([200]*19), 8000]
    b = [100]*11+[500]*10
    e = [100]*11+[502]*10
    assert analyze21(a) == (466, 716, 200)
    assert analyze21(b) == (290, 199, 100)
    assert analyze21(e) == (291, 200, 100)
    assert armed_lower_update(300, 199, 100, limit_a) == 230
    assert armed_lower_update(300, 200, 100, limit_a) == 300
    assert baseline_step(300, 100) == 230  # Same arithmetic on the observed unarmed branch.


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        op = ins.operands[1]
        must(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+op.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, literal-XIP)[0] == expected, f"word at {literal:#x}")
    must(A+21*4 == B, "exact separation of the two 21-word histories")
    fixture(*unpack_from("<hh", image, 0x207528))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"capsensor wear median verification failed: {error}\n")
    print("ok: 5/21-word wear medians, integer dispersion and strict armed baseline update")


if __name__ == "__main__":
    main()
