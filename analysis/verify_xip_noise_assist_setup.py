#!/usr/bin/env python3
"""Verify the MCU noise assist setup, band reset and first result source."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = ((0x0DF0E4, 0x0DF0E8), (0x205904, 0x205908), (0x20590C, 0x205914),
         (0x20591C, 0x205928), (0x241C48, 0x241C50))
WORDS = (
    (0x205904, (0,)),
    (0x20590C, (0, 0x0C0F7B45)),
    (0x20591C, (0x0C0F7B4D, 0x0C0F7BAD, 0)),
    (0x241C48, (0x2C21D920, 0x2C21D900)),
)
LITERALS = (
    (0x0C0F6EB8, 0x0DEF04, 0x200CBCCC),
    (0x0C0F701C, 0x0DF0C0, 0x200F0F4C),
    (0x0C0F70D6, 0x0DF0E4, 0x200CBCCC),
    (0x0C0F70F6, 0x0DF104, 0x200CBCCC),
    (0x0C0F719A, 0x0DF1C4, 0x200F1040),
    (0x0C0F719E, 0x0DF1CC, 0x2C1B98E4),
    (0x0C0F71A0, 0x0DF1D0, 0x200F0F4C),
    (0x0C0F71A2, 0x0DF1D4, 0x200CBCCC),
    (0x0C0F7B4E, 0x0DFB98, 0x2C1B98E4),
    (0x0C0F7BBE, 0x0DFBE0, 0x200CBCC4),
    (0x0C0F7BCE, 0x0DFBE8, 0x200F6CAC),
    (0x0C1B5712, 0x19D71C, 0x002B0299),
)
OPS = """
0c0e2066 ldr r4, [r0, #0x30]
0c0e206a beq #0xc0e20d6
0c0e2078 str r1, [r0, #0x20]
0c0e21c8 str.w r1, [r3, #0x5ec]
0c0e2202 ldr r2, [r4, #0x20]
0c0e2204 ldr r3, [r5, #0x20]
0c0e2206 cmp r2, r3
0c0e2208 bne #0xc0e22a4
0c0e2280 movw r2, #0x5ec
0c0e2284 mov r1, r5
0c0e2286 mov r0, r4
0c0e2288 bl #0xc1b5710
0c0e228e bl #0xc0e2064
0c0e22a4 add.w r3, r4, #0xe4
0c0e22a8 add.w r1, r5, #0xe4
0c0e22ac movs r2, #0xb4
0c0e22ae mov r0, r3
0c0e22b0 bl #0xc1b5710
0c0e22b4 ldr.w r2, [r4, #0x608]
0c0e22b8 mov r3, r0
0c0e22ba ldr.w r1, [r4, #0x5f8]
0c0e22be ldr.w r0, [r4, #0x6cc]
0c0e22c2 bl #0xc0e25bc
0c0e22e0 ldr.w r3, [r1, #0x5f4]
0c0e22e8 cmp sl, r3
0c0e22f0 bne.w #0xc0e24be
0c0e22f4 ldr.w r1, [r1, #0x5ec]
0c0e22fc cbz r1, #0xc0e230a
0c0e2300 bl #0xc0e21d0
0c0e2304 movs r3, #0
0c0e2306 str.w r3, [r4, #0x5ec]
0c0e2324 movs r2, #0xe0
0c0e2326 mov r0, r8
0c0e2328 add.w r1, r4, #0x7d8
0c0e232c bl #0xc1b5710
0c0e23ae ldr r3, [r4, #0x20]
0c0e23b0 cbz r3, #0xc0e23f6
0c0e23b2 cbz r5, #0xc0e23f6
0c0e23c0 add.w r5, r4, #0x6c8
0c0e23cc ldr r0, [r5, #4]!
0c0e23d2 bl #0xc0e2708
0c0e23dc cmp r0, #1
0c0e23de ldr.w r2, [r3, #0x114]
0c0e23e2 str.w r2, [r5, #0x194]
0c0e23e6 beq #0xc0e24aa
0c0e23e8 movs r3, #0
0c0e23ec str.w r3, [r5, #0x190]
0c0e24ae str.w r0, [r5, #0x190]
0c0e25b4 movw r0, #0x5ec
0c0e25ca str r5, [r0, #8]
0c0e25cc str.w ip, [r0, #0x110]
0c0e25d0 str.w r6, [r0, #0x118]
0c0e25d4 ldr r3, [r3, #4]
0c0e25d6 movs r2, #0x64
0c0e25d8 strd r3, r3, [r4, #0xc]
0c0e25dc mov r1, r6
0c0e25de adds r0, #0x90
0c0e25e0 bl #0xc1b5ce0
0c0e25e4 vmov s15, r7
0c0e25e8 vcvt.f32.u32 s12, s15
0c0e25ec vmov s15, r5
0c0e25f0 vcvt.f32.u32 s13, s15
0c0e25f4 ldr r3, [r4, #4]
0c0e25f6 vdiv.f32 s15, s13, s12
0c0e25fa vldr s14, [r3, #0x98]
0c0e25fe vmul.f32 s14, s15, s14
0c0e2602 vcvt.u32.f32 s14, s14
0c0e2606 vstr s14, [r4, #0x14]
0c0e260e vldr s14, [r3, #0x9c]
0c0e2612 vmul.f32 s14, s15, s14
0c0e2616 vcvt.u32.f32 s14, s14
0c0e261a vstr s14, [r4, #0x18]
0c0e2622 vldr s14, [r3, #0xa0]
0c0e2626 vmul.f32 s14, s15, s14
0c0e262a vcvt.u32.f32 s14, s14
0c0e262e vstr s14, [r4, #0x1c]
0c0e2636 vldr s14, [r3, #0xa4]
0c0e263a vmul.f32 s15, s15, s14
0c0e263e vcvt.u32.f32 s15, s15
0c0e2642 cmp r2, r0
0c0e2644 vstr s15, [r4, #0x20]
0c0e2648 bhi #0xc0e2670
0c0e264a cmp r0, r5
0c0e264c bhi #0xc0e2670
0c0e2652 cmp r3, r5
0c0e2654 blo #0xc0e2670
0c0e2656 cmp.w r3, r7, lsr #1
0c0e265a bhi #0xc0e2670
0c0e265c cmp r2, #1
0c0e265e it hs
0c0e2660 movs r2, #1
0c0e2662 cmp r3, #0x20
0c0e2664 it lo
0c0e2666 movs r3, #0x20
0c0e2668 strd r2, r3, [r4, #0x24]
0c0e2674 bl #0xc1b60c0
0c0e2684 sub sp, #0xc
0c0e2698 ldr r2, [sp, #4]
0c0e269a mov r1, r7
0c0e269c mov r3, r5
0c0e269e strd r6, r5, [r0]
0c0e26a2 bl #0xc0e25bc
0c0e2724 ldrd r3, r2, [r0, #0x24]
0c0e2728 cmp r3, r2
0c0e272a bhi.w #0xc0e2b44
0c0e279e vstr s13, [r3]
0c0e27a2 ldr r3, [r4, #0x28]
0c0e27a4 adds r2, #1
0c0e27a6 cmp r2, r3
0c0e27a8 bls #0xc0e2770
0c0f55e2 ldr r3, [r3]
0c0f55e6 blx r3
0c0f55e8 orrs r7, r0
0c0f55f0 ubfx r0, r7, #0, #0x14
0c0f561a ldr r3, [r3, #4]
0c0f561c cbz r3, #0xc0f5622
0c0f5654 ldr r3, [r3, #0xc]
0c0f5656 cbz r3, #0xc0f565c
0c0f5ab0 ldr r3, [r3, #4]
0c0f5ab2 cbz r3, #0xc0f5ab6
0c0f61fa ldr r2, [r2, #4]
0c0f61fe str.w r2, [r3, r1, lsl #2]
0c0f64da ldr r3, [r3, #0x10]
0c0f64de blx r3
0c0f64e0 cmp.w r0, #0x3e80
0c0f64e4 bne #0xc0f64ee
0c0f64ea ldr r3, [r3, #0x1c]
0c0f64ec blx r3
0c0f6ec0 str r0, [sp]
0c0f6ec2 movs r3, #0x78
0c0f6ec6 mov.w r0, #0x3e80
0c0f6ece bl #0xc1b49c4
0c0f701e str r3, [sp, #0xc]
0c0f7022 add r0, sp, #0x20
0c0f702e ldrb r3, [r4, #4]
0c0f7032 bl #0xc0e22d0
0c0f7036 movs r2, #0xe0
0c0f7038 mov r0, r5
0c0f703a add r1, sp, #0x20
0c0f703c bl #0xc1b5710
0c0f70d8 b.w #0xc0e21c4
0c0f70ea bl #0xc0e25b4
0c0f70ee movw r3, #0x5ec
0c0f70f2 cmp r0, r3
0c0f70f4 bne #0xc0f70fa
0c0f71a6 strd r1, r3, [r2]
0c0f71ac bl #0xc0f621c
0c0f71ba bl #0xc0f61f4
0c0f7b44 mov.w r0, #0x3e80
0c0f7b48 bx lr
0c0f7b50 bl #0xc0f61c4
0c0f7b54 ldr r3, [r0, #4]
0c0f7b58 ldr.w r2, [r3, #0x84]
0c0f7b5e vldr s15, [r3, #0x88]
0c0f7bae bl #0xc0f70e8
0c0f7bb2 movs r3, #1
0c0f7bb4 str r3, [r0, #0x20]
0c0f7bb6 mov r0, r3
0c0f7bbe ldr r5, [pc, #0x20]
0c0f7bc0 ldr r4, [pc, #0x20]
0c0f7bc8 bl #0xc0f621c
0c0f7bce ldr r0, [pc, #0x18]
0c0f7bd4 str r3, [r0]
0c0f7bd6 bl #0xc0f61f4
0c1b49c4 push.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c1b49ca mov sl, r3
0c1b49cc mov sb, r0
0c1b49e4 str.w sb, [r0, #0x5f8]
0c1b49f4 str.w sl, [r0, #0x5f4]
0c1b4a0a cmp.w sl, #0x78
0c1b4a0e bne.w #0xc1b4d1e
0c1b4a12 mov.w r6, #0x100
0c1b4a1c mov fp, r6
0c1b4a2e str.w fp, [r4, #0x608]
0c1b4c0c ldr r0, [sp, #0x28]
0c1b4c0e ldr.w r3, [r4, #0x608]
0c1b4c12 ldr.w r2, [r4, #0x5f8]
0c1b4c22 adds r0, #0xe4
0c1b4c24 bl #0xc0e2680
0c1b4c38 str.w lr, [r4, #0x6cc]
0c1b5712 ldr r0, [pc, #8]
0c1b5718 bx ip
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def f32(n):
    n = Fraction(n)
    if not n:
        return n
    m = abs(n)
    e = m.numerator.bit_length() - m.denominator.bit_length()
    if m < Fraction(2)**e:
        e -= 1
    ulp = Fraction(2)**max(e - 23, -149)
    return round(n / ulp) * ulp


def bin_limits(freq, size, rate):
    scale = f32(Fraction(size, rate))
    indices = tuple(int(f32(scale * x)) for x in freq)
    require(tuple(sorted(indices)) == indices and indices[-1] <= rate // 2, "nominal bin checks")
    return indices, (min(1, indices[0]), max(32, indices[-1]))


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(a):
        p = a - XIP
        return next(cs.disasm(data[p:p+4], a, count=1), None)

    def words(p, n):
        return unpack_from(f"<{n}I", data, p)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    for addr, expected_off, expected_word in LITERALS:
        i = ins(addr)
        require(i is not None and i.mnemonic.startswith("ldr"), f"literal load at {addr:#x}")
        src = i.operands[1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        p = ((addr + 4) & ~3) + src.mem.disp - XIP
        require(p == expected_off and words(p, 1) == (expected_word,), f"literal word at {addr:#x}")
    for off, expected in WORDS:
        require(words(off, len(expected)) == expected, f"table cells at {off:#x}")
    require(sum(end - start for start, end in SPANS) == 36, "new data byte count")
    require(data.startswith(b"noise_adapt_anc\0", 0x2C1C06E8 - 0x2C018000), "registered assist name")
    require(data.startswith(b"anc\0", 0x2C1B98E4 - 0x2C018000), "separate result registry name")
    require(data.startswith(b"assist_noise_reset\0", 0x2C1B6C0C - 0x2C018000), "noise reset diagnostic name")
    require(words(0x241C70, 1) == (0,) and words(0x241D38, 1) == (4,), "initialized enable and seed words")
    require(words(0x241DCC, 4) == (0x42C80000, 0x43C80000, 0x447A0000, 0x44FA0000),
            "initialized four band frequencies")
    freq = unpack_from("<4f", data, 0x241DCC)
    require(bin_limits(freq, 256, 16000) == ((1, 6, 16, 32), (1, 32)), "stock setup arithmetic")
    require(bin_limits((10, 100, 200, 300), 256, 16000) == ((0, 1, 3, 4), (0, 32)), "nominal bounds")
    require((0x85C - 0x7D8, 0x860 - 0x7D8, 0x6CC + 0x190, 0x6CC + 0x194) ==
            (0x84, 0x88, 0x85C, 0x860), "first result slot offsets")
    print("Noise assist: setup mask, four reset bins and first counter status/metric verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
