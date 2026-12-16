#!/usr/bin/env python3
"""Verify finite CP8 transform factor records, independently of hardcoded DSP sizes."""

from argparse import ArgumentParser
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import unpack_from

import verify_xip_f32_eq_trig_kernels as fp
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
OPS = """
002016b0 strd r0, r1, [r8]
002016b4 str.w r3, [r8, #0x108]
00201784 cmp r3, r5
00201786 str.w r0, [sb, #4]
0020178a bne #0x2016d8
0020178c mov r4, r3
0020178e vmov s15, r4
00201792 vcvt.f32.s32 s0, s15
00201796 bl #0x209134
0020179a vmov.f32 s15, #5.000000e-01
0020179e vadd.f32 s0, s0, s15
002017a2 vcvt.s32.f32 s15, s0
002017a6 vmov r0, s15
002017aa cmp r0, #1
002017ac mov.w r2, #4
002017b0 add.w r3, r8, #8
002017b4 bgt #0x2017ec
002017ec cmp r0, #2
002017ee beq #0x20188a
002017f0 mov.w lr, #3
002017f4 mov.w ip, #2
002017f8 ldr r6, [pc, #0x124]
002017fa ldr r5, [pc, #0x128]
002017fc ldr.w sl, [pc, #0x13c]
00201800 sdiv r1, r4, r2
00201804 mls r7, r2, r1, r4
00201808 cbz r7, #0x201860
0020180a cmp r2, #2
0020180c beq #0x201830
0020180e cmp r2, #4
00201810 bne #0x2018ec
00201812 lsls r7, r4, #0x1f
00201814 bmi #0x201830
00201816 mov r2, r3
00201818 add.w r1, r4, r4, lsr #31
0020181c asrs r1, r1, #1
0020181e cmp r4, #3
00201820 str ip, [r2], #8
00201824 str r1, [r3, #4]
00201826 ble #0x20186e
00201828 lsls r4, r1, #0x1f
0020182a mov r3, r2
0020182c bpl #0x201912
0020182e mov r4, r1
00201830 mla r2, r6, r4, r5
00201834 cmp.w r2, #0x55555555
00201838 mov r7, r3
0020183a bhs #0x2018fa
0020183c smull r2, r1, sl, r4
00201840 cmp r4, #5
00201842 sub.w r1, r1, r4, asr #31
00201846 str lr, [r7], #8
0020184a str r1, [r3, #4]
0020184c ble #0x20186e
0020184e mla r3, r6, r1, r5
00201852 cmp.w r3, #0x55555555
00201856 bhs #0x201902
00201858 movs r2, #3
0020185a mov r3, r7
0020185c sdiv r1, r1, r2
00201860 mov r7, r3
00201862 cmp r1, #1
00201864 str r2, [r7], #8
00201868 mov r4, r1
0020186a str r1, [r3, #4]
0020186c bgt #0x2018f6
0020186e mov r0, r8
00201876 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
002018ec mov r7, r3
002018ee adds r2, #2
002018f0 cmp r0, r2
002018f2 it lt
002018f4 mov r2, r4
002018f6 mov r3, r7
002018f8 b #0x201800
002018fa movs r2, #5
002018fc b #0x2018f0
00201902 mov r4, r1
00201904 movs r2, #5
00201906 b #0x2018f0
00201912 movs r2, #2
00201914 sdiv r1, r1, r2
00201918 b #0x201860
00201940 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
00201944 ldr r3, [r0]
00201948 cmp r3, #0xf0
0020194e beq #0x201964
00201950 cmp.w r3, #0x1e0
00201954 beq.w #0x203084
00201958 cmp r3, #0x78
0020195a beq.w #0x2025b6
00203d52 b.w #0x201940
00207320 bl #0x201680
00207610 bl #0x203d50
00209134 vmov r2, s0
00209138 vmov.f32 s14, #5.000000e-01
0020913c ldr r3, [pc, #0x24]
0020913e vmul.f32 s14, s0, s14
00209142 sub.w r3, r3, r2, asr #1
00209146 vmov s15, r3
0020914a vmov.f32 s13, #1.500000e+00
0020914e vmul.f32 s14, s14, s15
00209152 vfms.f32 s13, s15, s14
00209156 vmov.f32 s12, #1.000000e+00
0020915a vmul.f32 s15, s15, s13
0020915e vdiv.f32 s0, s12, s15
00209162 bx lr
"""
EXPECTED = {
    120: (0x412F6AF4, 11, ((4, 30), (2, 15), (3, 5), (5, 1))),
    240: (0x41784D43, 16, ((4, 60), (4, 15), (3, 5), (5, 1))),
    480: (0x41AF6AF4, 22, ((4, 120), (4, 30), (2, 15), (3, 5), (5, 1))),
}


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def estimate(x, magic, fused=True):
    """The source is a supported converted positive integer or a finite fixture."""
    x = fp.rn(x)
    inv = fp.f(magic - (fp.bits(x) >> 1))
    v = fp.rn(fp.rn(x * 0.5) * inv)
    update = fp.fused(-inv, v, 1.5) if fused else fp.rn(1.5 - fp.rn(inv * v))
    return fp.rn(1.0 / fp.rn(inv * update))


def factorize(n, limit, times, add, divisor):
    """Replay the ordinary supported R paths, not other constructor branches."""
    result = []
    rem = n

    def append(f, q):
        nonlocal rem
        need(f * q == rem and f > 1, "checked quotient")
        result.append((f, q))
        rem = q

    # n is positive and below 481, so the two signed divide routes agree with //.
    while rem > 1:
        quotient, rest = divmod(rem, 4)
        if rest:
            break
        append(4, quotient)
    while rem > 1 and not rem & 1:
        append(2, rem >> 1)
    while rem > 1 and ((times * rem + add) & 0xFFFFFFFF) < 0x55555555:
        append(3, (divisor * rem) >> 32)
    test = 5
    while rem > 1:
        f = rem if limit < test else test
        quotient, rest = divmod(rem, f)
        if not rest:
            append(f, quotient)
        else:
            test += 2
    return tuple(result)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        pc = int(anchor, 16)
        p = pc - VIEW
        i = next(dis.disasm(d[p:p+4], pc, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}".rstrip() == expected, f"instruction {anchor}")
    magic = unpack_from("<I", d, 0x041E6C)[0]
    times, add = unpack_from("<2I", d, 0x03A628)
    divisor = unpack_from("<I", d, 0x03A644)[0]
    need((magic,times,add,divisor) == (0x5F3759DF,0xAAAAAAAB,0x2AAAAAAA,0x55555556),
         "existing seed and division pools")
    need(all((((times*i+add) & 0xFFFFFFFF) < 0x55555555) == (i%3 == 0) for i in range(1,481)),
         "ordinary positive modular divisibility test")
    need(all((i*divisor)>>32 == i//3 for i in range(1,481)), "ordinary positive divide by three")
    for n, (dest, bound, records) in EXPECTED.items():
        e = estimate(n, magic)
        limit = int(fp.rn(e+0.5))
        need((fp.bits(e), limit) == (dest,bound), f"R={n}: rounded positive bound")
        result = factorize(n, limit, times, add, divisor)
        need(result == records, f"R={n}: factor/remaining words")
        need(result[-1][1] == 1, "stops after writing factor with remaining count 1")
        need(factorize(n, int(sqrt(n)+0.5), times, add, divisor) == records,
             "ideal bound is a distinguishable input, not a changed factor fixture")
        addresses = [(8+8*j,12+8*j) for j in range(len(records))]
        need(addresses[-1][1]+4 in (0x28,0x30), "contiguous runtime state prefix")
        print(f"R={n}: estimate {fp.bits(e):08x} gives bound {limit}; {result}")
    need(int(sqrt(240)+0.5) == 15 and EXPECTED[240][1] == 16, "ideal sqrt control")
    need((fp.bits(estimate(66, magic)), fp.bits(estimate(66, magic, False)))
         == (0x41021F76, 0x41021F77), "finite helper-only fused/split contrast")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
