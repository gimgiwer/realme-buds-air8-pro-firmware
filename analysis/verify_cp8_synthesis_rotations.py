#!/usr/bin/env python3
"""Verify ordinary CP8 synthesis rotations and real-scratch expansion."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x039888, 0x042168, 0x00200B80
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
OPS = """
0020489a movs r1, #6
002048a0 bl #0x208c70
002048a4 movs r1, #7
002048a6 str.w r0, [r4, #0x990]
002048ac bl #0x208c70
002048b0 movs r1, #8
002048b2 str.w r0, [r4, #0x994]
002048b8 bl #0x208c70
002048bc movs r1, #9
002048be str.w r0, [r4, #0x98c]
002048c4 bl #0x208c70
002048ca str.w r0, [r4, #0x998]
002049ee addw r6, r4, #0x98c
002049f8 str r6, [sp]
002049fe bl #0x207040
00208b78 ldr r2, [sp, #8]
00208b98 add r2, r1
00208b9e str r2, [r4, #0x1c]
00208bb0 str r1, [r4, #0x18]
00208bb2 str r1, [r4, #0x20]
00208be4 str r2, [r4, #0x24]
00208c70 ldr.w r0, [r0, r1, lsl #2]
00201944 ldr r3, [r0]
00201948 cmp r3, #0xf0
0020194e beq #0x201964
00201950 cmp.w r3, #0x1e0
00201954 beq.w #0x203084
00201958 cmp r3, #0x78
0020195a beq.w #0x2025b6
00203d50 movs r3, #1
00203d52 b.w #0x201940
002058c6 movs r2, #1
002058c8 ldr r1, [sp, #0x34]
002058ca ldr.w r0, [fp, #0x180]
002058d6 bl #0x2073a0
002070a6 ldr r3, [sp, #0x10]
002070ac strd sb, r7, [r4]
002070b4 str.w fp, [r4, #0x28]
002070b8 str.w sl, [r4, #0x1c]
002070bc str r3, [r4, #8]
002070be str r2, [r4, #0xc]
002070c0 str r6, [r4, #0x18]
00207316 str r2, [r4, #0x14]
0020731c ldr r0, [sp, #0xc]
00207320 bl #0x201680
002073a0 mov ip, r1
002073aa ldr r2, [r0, #0x28]
002073ac ldr r4, [r0, #8]
002073ae ldr r3, [r2]
002073b0 ldr r5, [r2, #4]
002073b2 str r3, [sp, #0xc]
002073b6 str r5, [sp, #0x34]
002073c0 ldr r5, [r2, #0xc]
002073c2 str r1, [sp, #8]
002073c4 str r5, [sp, #4]
002073c6 ldr r5, [r2, #8]
002073cc ldr r7, [r0, #0xc]
002073ce ldr.w r8, [r0, #0x18]
002073dc add.w r3, r4, #0x40000000
002073ee subs r3, #1
002073fc str r2, [sp, #0x2c]
002073fe add.w r3, ip, r3, lsl #2
00207402 and r2, r7, #3
0020740c str r3, [sp, #0x18]
00207410 ble.w #0x207ed4
00207414 mov r2, sb
0020741a add.w r1, r8, #0x20
0020741e adds r2, #0x20
00207420 add.w ip, ip, #0x20
00207424 sub.w r7, r3, #0x20
00207428 ldr fp, [r1, #-0x1c]
0020742c ldr r3, [ip, #-0x20]
00207430 ldr r6, [r1, #-0x20]
00207434 smull r0, sb, r3, fp
00207438 ldr.w sl, [r7, #0x20]
0020743e smlal r0, sb, r6, sl
00207442 smull r3, r6, r3, r6
00207446 smull fp, sl, sl, fp
0020744a subs.w r3, r3, fp
0020744e sbc.w sl, r6, sl
00207452 lsrs r3, r3, #0x1f
00207454 lsrs r0, r0, #0x1f
00207456 orr.w r3, r3, sl, lsl #1
0020745a orr.w r0, r0, sb, lsl #1
0020745e str r0, [r2, #-0x3c]
00207462 str r3, [r2, #-0x40]
00207466 ldr r3, [ip, #-0x18]
0020746e ldr.w sl, [r7, #0x18]
002074f4 add.w ip, ip, #0x20
00207518 cmp r4, lr
0020751a sub.w r7, r7, #0x20
00207526 bgt.w #0x207428
0020754e cmp r2, #0
00207550 beq #0x207608
00207608 ldr r3, [sp, #0x1c]
0020760a mov r2, r5
0020760c ldr r0, [r3, #0x14]
0020760e ldr r1, [sp, #0x34]
00207610 bl #0x203d50
00207614 ldr r3, [sp, #0x14]
0020761a mov r0, r3
0020761e adds r1, r5, #4
00207620 ldr.w r2, [r5, r3, lsl #3]
00207624 mul r2, r0, r2
00207628 str.w r2, [r5, r3, lsl #3]
0020762c ldr.w r2, [r1, r3, lsl #3]
00207630 mul r2, r0, r2
00207634 str.w r2, [r1, r3, lsl #3]
00207638 adds r3, #1
0020763a cmp r0, r3
0020763c bne #0x207620
0020763e ldr r3, [sp, #0x1c]
00207640 ldr r2, [sp, #0x2c]
00207642 ldr.w lr, [r3, #0x1c]
00207646 ldr r3, [sp, #4]
0020764a add r3, r2
0020764e str r3, [sp, #0x18]
0020765a add.w r0, r5, #0x20
0020765e add.w r7, r3, #0x20
00207662 ldr r3, [sp, #0x18]
00207664 add.w r1, lr, #0x20
00207668 sub.w r6, r3, #0x20
0020766c ldr sl, [r0, #-0x20]
00207670 ldr fp, [r1, #-0x1c]
00207674 ldr r2, [r0, #-0x1c]
00207678 smull r3, sb, sl, fp
0020767c ldr r8, [r1, #-0x20]
00207682 smlal r3, sb, r8, r2
00207686 smull r8, sl, sl, r8
0020768a smull r2, fp, r2, fp
0020768e subs.w r2, r8, r2
00207692 sbc.w sl, sl, fp
00207696 rsbs r3, r3, #0
00207698 sbc.w sb, sb, sb, lsl #1
0020769c lsrs r2, r2, #0x1f
0020769e lsrs r3, r3, #0x1f
002076a2 orr.w r2, r2, sl, lsl #1
002076a6 orr.w r3, r3, sb, lsl #1
002076aa str r2, [r7, #-0x40]
002076ae adds r0, #0x20
002076b0 str r3, [r6, #0x40]
002076b2 ldr sl, [r0, #-0x38]
0020776e str r2, [r7, #-0x28]
00207772 str r3, [r6, #0x28]
00207774 bgt.w #0x20766c
00207798 cmp r2, #0
0020779a beq.w #0x207e2a
00207870 ldr r3, [sp, #4]
00207872 ldr r5, [sp, #0xc]
00207874 add.w r2, r6, #0x10
00207878 add r2, r3
002078a4 lsls r5, r0, #0x1d
002078a6 bne.w #0x207e96
002078ba ldrd sl, fp, [r2, #-0x20]
002078be ldrd r8, sb, [r2, #-0x18]
002078c2 strd sl, fp, [r1, #-0x20]
002078c6 strd r8, sb, [r1, #-0x18]
002078da ldr r0, [sp]
002078de beq.w #0x207e52
00207914 ldr r2, [sp, #0x18]
00207916 sub.w r0, r2, #0x10
0020791a add.w r2, r7, #0x10
0020791e ldr r1, [r0, #0x10]
00207922 rsbs r1, r1, #0
00207924 str r1, [r2, #-0x10]
00207928 ldr r1, [r0, #0xc]
0020792c rsb.w r1, r1, #0
00207930 str r1, [r2, #-0xc]
00207944 sub.w r0, r0, #0x10
00207950 bgt #0x20791e
00207972 ldr r3, [sp]
0020797a beq.w #0x207e3c
002079b6 movs r0, #0
002079b8 sub.w r2, r6, #0x10
002079bc add.w r3, r5, #0x10
002079c0 ldr r1, [r2, #0x10]
002079c4 rsbs r1, r1, #0
002079c6 str r1, [r3, #-0x10]
002079ca ldr r1, [r2, #0xc]
002079ce rsb.w r1, r1, #0
002079d2 str r1, [r3, #-0xc]
002079e6 sub.w r2, r2, #0x10
002079f2 bgt #0x2079c0
00207a06 ldr r3, [sp]
00207a0a beq.w #0x207e14
00207a32 ldr r3, [sp, #0x14]
00207a34 ldr r1, [sp, #0x28]
00207a38 add.w r5, r3, r1
00207a3c ldr r3, [sp, #0xc]
00207a3e add.w r5, r3, r5, lsl #2
00207a46 ldr r3, [sp, #4]
00207a48 add.w r2, r3, #0x10
00207a4c add.w r3, r5, #0x10
00207a50 ldr r1, [r2, #-0x10]
00207a56 rsbs r1, r1, #0
00207a58 str r1, [r3, #-0x10]
00207a5c ldr r1, [r2, #-0xc]
00207a62 rsb.w r1, r1, #0
00207a66 str r1, [r3, #-0xc]
00207a7e add.w r2, r2, #0x10
00207a8a bgt #0x207a50
00207a98 ldr r3, [sp]
00207a9a cbz r3, #0x207abe
00207abe ldr r3, [sp, #0x3c]
00207ac0 cmp r3, #0
00207ac2 beq.w #0x207d9e
00207e2a ldr r3, [sp, #0x14]
00207e2c ldr r2, [sp, #4]
00207e30 lsl.w r6, r3, #2
00207e34 add.w ip, r2, r3, lsl #2
00207e3c ldr r5, [sp, #0x2c]
00207e40 adds r5, #4
00207e42 add r5, r3
00207e44 ldr r3, [sp, #4]
00207e46 subs r6, #4
00207e4a add r6, r3
00207e4c bgt.w #0x2079b6
00207e52 ldr r2, [sp, #0xc]
00207e54 adds r7, r2, r6
00207e56 b #0x207912
00207e98 ldr r5, [r2, #-0x10]
00207e9e str r5, [r1, #-0x10]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def s32(x):
    return ((x & MASK32) ^ (1 << 31)) - (1 << 31)


def q31(x):
    return s32((x & MASK64) >> 31)


def pre_rotate(a, b, c, s):
    return q31(a * c - b * s), q31(a * s + b * c)


def post_rotate(zr, zi, c, s, r):
    a, b = s32(zr * r), s32(zi * r)
    return q31(a * c - b * s), q31(-(a * s + b * c))


def expand(u):
    r = len(u) // 2
    p = 2 * r
    t = [None] * (4 * r)
    for k in range(r):
        t[k] = u[r + k]
        t[r + k] = s32(-u[p - 1 - k])
        t[p + k] = s32(-u[r - 1 - k])
        t[p + r + k] = s32(-u[k])
    return t


def synthetic():
    r = 120
    c, s = 0x40000000, 0x20000001
    require(pre_rotate(7, -3, c, s) == (4, 0), "paired pre-rotation difference and sum")
    require(post_rotate(1, 0, c, s, r) == (60, -31), "post-rotation negation before extraction")
    require(-q31(r * s) == -30, "distinguish negating after extraction")
    require(s32(c * r) == 0 and post_rotate(c, c, c, s, r) == (0, 0), "low-word FFT scale")
    require(q31((1 << 63) - 1) == -1 and q31(1 << 63) == 0, "64-bit sum-extract boundary")
    for r in (120, 240, 480):
        u = list(range(2 * r))
        u[r - 1] = -1 << 31
        t = expand(u)
        require(len(t) == 4 * r and t[:r] == u[r:], "upper half forward")
        require(t[r:2*r] == list(range(1 - 2*r, -r + 1)), "upper half reversed and negated")
        require(t[2*r] == -1 << 31 and t[2*r + 1:3*r] == list(range(2 - r, 1)),
                "lower half reversed and negated with signed-min wrap")
        require(t[3*r:4*r - 1] == list(range(0, 1 - r, -1)) and t[-1] == -1 << 31,
                "lower half directly negated")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        p = addr - EXEC + FILE_START
        require(FILE_START <= p < FILE_END, f"CP8 overlay address {anchor}")
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    synthetic()
    print("CP8 synthesis: signed rotations, FFT low-word scaling and four-way scratch expansion verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
