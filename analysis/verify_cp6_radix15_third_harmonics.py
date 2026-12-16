#!/usr/bin/env python3
"""Verify the CP6 radix-15 outputs 0, 5 and 10 using ordinary local arithmetic."""

from argparse import ArgumentParser
from cmath import exp
from fractions import Fraction
from hashlib import sha256
from math import tau
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x02D13C, 0x039884, 0x00200B80
OPS = """
00203458 vpush {d8, d9, d10, d11, d12, d13, d14, d15}
0020345c vldr s14, [r0, #0x68]
00203460 vldr s31, [r0, #8]
00203464 vldr s30, [r0, #0x10]
00203468 vldr s0, [r0, #0x20]
0020346c vldr s19, [r0, #0x40]
00203470 vldr s16, [r0, #0x38]
00203474 vldr s29, [r0, #0x58]
00203478 vldr s8, [r0, #0x24]
0020347c vldr s28, [r0, #0x14]
00203480 vldr s15, [r0, #0x6c]
00203484 vldr s22, [r0, #0x5c]
00203488 vldr s21, [r0, #0x28]
0020348c vldr s24, [r0, #0x2c]
00203490 vldr s10, [r0, #0x18]
00203494 vldr s23, [r0, #0x30]
00203498 vldr s11, [r0, #0x1c]
0020349c vldr s27, [r0, #0x34]
002034a0 vldr s1, [r0, #0x70]
002034a4 vldr s4, [r0, #0xc]
002034a8 vldr s2, [r0, #0x44]
002034ac vldr s3, [r0, #0x3c]
002034b0 vldr s5, [r0, #0x74]
002034b4 vldr s9, [r0, #0x50]
002034b8 vldr s7, [r0, #0x54]
002034bc vldr s12, [r0, #0x60]
002034c0 vldr s17, [r0, #0x48]
002034c4 vldr s13, [r0, #0x64]
002034c8 vldr s18, [r0, #0x4c]
002034cc vadd.f32 s6, s31, s0
002034d0 vsub.f32 s0, s31, s0
002034d4 vadd.f32 s31, s30, s19
002034d8 vsub.f32 s19, s30, s19
002034dc vadd.f32 s30, s16, s14
002034e0 vsub.f32 s16, s16, s14
002034e4 vadd.f32 s14, s29, s1
002034e8 vsub.f32 s1, s29, s1
002034ec vadd.f32 s29, s4, s8
002034f0 vsub.f32 s4, s4, s8
002034f4 vadd.f32 s8, s28, s2
002034f8 vsub.f32 s2, s28, s2
002034fc vadd.f32 s28, s3, s15
00203500 vsub.f32 s3, s3, s15
00203504 vadd.f32 s15, s22, s5
00203508 vsub.f32 s5, s22, s5
0020350c vadd.f32 s22, s21, s9
00203510 vsub.f32 s9, s21, s9
00203514 vadd.f32 s21, s24, s7
00203518 vsub.f32 s7, s24, s7
0020351c vadd.f32 s24, s10, s12
00203520 vsub.f32 s12, s10, s12
00203524 vadd.f32 s10, s23, s17
00203528 vsub.f32 s17, s23, s17
0020352c vadd.f32 s23, s11, s13
00203530 vsub.f32 s13, s11, s13
00203534 vadd.f32 s11, s27, s18
00203538 vsub.f32 s18, s27, s18
0020353c vadd.f32 s27, s6, s31
00203540 vsub.f32 s6, s6, s31
00203544 vadd.f32 s31, s19, s16
00203548 vsub.f32 s19, s19, s16
0020354c sub sp, #0x20
0020354e vstr s19, [sp, #0xc]
00203552 vadd.f32 s19, s0, s1
00203556 vsub.f32 s1, s0, s1
0020355a vadd.f32 s0, s2, s3
0020355e vsub.f32 s3, s2, s3
00203562 vadd.f32 s16, s30, s14
00203566 vadd.f32 s2, s4, s5
0020356a vsub.f32 s14, s30, s14
0020356e vstr s3, [sp, #4]
00203572 vsub.f32 s30, s4, s5
00203576 vadd.f32 s3, s28, s15
0020357a vsub.f32 s5, s13, s0
0020357e vsub.f32 s28, s28, s15
00203582 vadd.f32 s17, s17, s19
00203586 vsub.f32 s15, s12, s31
002035c6 vadd.f32 s1, s29, s8
002035ca vfma.f32 s13, s5, s12
002035ce vsub.f32 s8, s29, s8
002035d2 vnmul.f32 s18, s4, s18
002035d6 vadd.f32 s29, s27, s16
002035da vfma.f32 s17, s15, s26
002035de vsub.f32 s16, s27, s16
002035e2 vfma.f32 s18, s5, s12
002035e6 vmov.f32 s27, s13
002035ea vadd.f32 s5, s8, s28
002035ee vsub.f32 s15, s8, s28
002035fa vadd.f32 s4, s1, s3
002035fe vadd.f32 s22, s22, s29
00203602 vmul.f32 s8, s8, s13
00203606 vldr s13, [r0]
0020360a vstr s17, [sp, #0x1c]
0020360e vmov.f32 s26, s18
00203612 vadd.f32 s17, s21, s4
00203616 vadd.f32 s18, s24, s10
0020361a vsub.f32 s24, s24, s10
0020361e vadd.f32 s10, s22, s13
00203622 vldr s13, [r0, #4]
00203626 vsub.f32 s3, s1, s3
0020362a vadd.f32 s1, s23, s11
0020362e vsub.f32 s23, s23, s11
00203632 vadd.f32 s11, s17, s13
0020363a vadd.f32 s21, s6, s14
0020363e vsub.f32 s7, s5, s7
00203642 vsub.f32 s14, s6, s14
00203646 vmul.f32 s5, s5, s13
0020364a vldr s6, [pc, #0x320]
0020364e vldr s13, [pc, #0x320]
00203652 vsub.f32 s9, s21, s9
00203656 vsub.f32 s12, s15, s23
0020365a vmul.f32 s21, s21, s13
0020365e vmul.f32 s15, s15, s6
00203686 vadd.f32 s10, s10, s18
0020368a vadd.f32 s11, s11, s1
0020368e vmul.f32 s13, s13, s8
00203692 vmul.f32 s12, s12, s8
00203696 vldr s6, [pc, #0x2e8]
0020369a vsub.f32 s8, s19, s31
0020369e vadd.f32 s2, s18, s29
002036a2 vmul.f32 s8, s8, s6
002036a6 vmov.f32 s18, #-1.500000e+00
002036aa vmov.f32 s6, s10
002036ae vmov.f32 s0, s11
002036b2 vfma.f32 s6, s22, s18
002036b6 vfma.f32 s0, s17, s18
002036ba vldr s22, [pc, #0x2c8]
002036be vmov.f32 s18, s8
002036c2 vfma.f32 s18, s31, s22
002036c6 vldr s22, [pc, #0x2c0]
002036ca vldr s28, [pc, #0x2c0]
002036ce vfnms.f32 s8, s19, s22
002036d2 vmov.f32 s22, s6
002036d6 vfms.f32 s6, s7, s28
002036da vfma.f32 s22, s7, s28
002036de vldr s7, [pc, #0x2b0]
002036e2 vmov.f32 s28, s0
002036e6 vfms.f32 s0, s9, s7
002036ea vmov.f32 s25, #-1.250000e+00
002036ee vstr s0, [r0, #0x2c]
002036f2 vmov.f32 s0, s13
002036f6 vfma.f32 s0, s2, s25
002036fa vstr s18, [sp, #0x10]
002036fe vfnms.f32 s13, s2, s25
00203702 vmov.f32 s18, s0
00203706 vldr s2, [pc, #0x28c]
0020370a vmov.f32 s0, s14
0020370e vadd.f32 s1, s1, s4
00203712 vfma.f32 s0, s3, s2
00203716 vfms.f32 s14, s3, s2
0020371a vmov.f32 s3, s12
0020371e vmov.f32 s20, #1.875000e+00
00203722 vstr s6, [r0, #0x28]
00203726 vfma.f32 s3, s1, s25
0020372a vmov.f32 s6, s5
0020372e vfma.f32 s28, s9, s7
0020377e vldr s3, [r0, #0x28]
00203782 vldr s15, [sp, #0x18]
00203786 vstr s22, [r0, #0x50]
00203876 vadd.f32 s30, s10, s18
0020387a vstr s10, [r0]
0020387e vstr s11, [r0, #4]
00203912 vstr s28, [r0, #0x54]
00205d62 bl #0x203458
00205d66 add.w r0, r5, #0x78
00205d6a bl #0x203458
00205d6e add.w r0, r5, #0xf0
00205d72 bl #0x203458
00205d76 add.w r0, r5, #0x168
00205d7a bl #0x203458
00205d7e add.w r0, r5, #0x1e0
00205d82 bl #0x203458
00205d86 add.w r0, r5, #0x258
00205d8a bl #0x203458
00205d8e add.w r0, r5, #0x2d0
00205d92 bl #0x203458
00205d96 add.w r0, r5, #0x348
00205d9a bl #0x203458
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def word(x):
    return unpack("<I", pack("<f", x))[0]


def f32(x):
    return unpack("<f", pack("<I", word(x)))[0]


def fused(c, x, g):
    exact = Fraction(c) + Fraction(x) * Fraction(g)
    bridge = float(exact)
    require(Fraction(bridge) == exact, "binary64 bridge does not pre-round this finite fixture")
    return f32(bridge)


def padd(a, b):
    return tuple(f32(x+y) for x, y in zip(a, b, strict=True))


def psub(a, b):
    return tuple(f32(x-y) for x, y in zip(a, b, strict=True))


def subset(x, g, m):
    a0, a1 = padd(x[1], x[4]), padd(x[2], x[8])
    b0, b1 = padd(x[7], x[13]), padd(x[11], x[14])
    z = padd(padd(x[3], x[12]), padd(x[6], x[9]))
    p = padd(padd(x[5], x[10]), padd(padd(a0, a1), padd(b0, b1)))
    d = psub(padd(psub(a0, a1), psub(b0, b1)), psub(x[5], x[10]))
    y0 = padd(padd(p, x[0]), z)
    c = tuple(fused(o, q, -1.5) for o, q in zip(y0, p, strict=True))
    y5 = fused(c[0], d[1], -m), fused(c[1], d[0], -g)
    y10 = fused(c[0], d[1], m), fused(c[1], d[0], g)
    return y0, y5, y10


def host_examples(g, m):
    x = [(0, 0)] * 15
    x[1] = (1, 0)
    require(subset(x, g, m) == ((1, 0), (-0.5, -g), (-0.5, g)), "forward sign with residue-1 impulse")

    next_one = unpack("<f", pack("<I", 0x3F800001))[0]
    x[0], x[1] = (0.5, 0), (next_one, 0)
    y0, y5, _ = subset(x, g, m)
    require(word(y5[0]) == 0xB3800000, "fused center cancellation")
    require(word(f32(y0[0]+f32(next_one*-1.5))) == 0xB4000000, "unfused center differs")

    mixed = tuple(((19*j+3) % 13 - 6, (7*j+1) % 11 - 5) for j in range(15))
    ys = subset(mixed, g, m)
    for (real, imag), k in zip(ys, (0, 5, 10), strict=True):
        direct = sum(complex(*p) * exp(-1j*tau*n*k/15) for n, p in enumerate(mixed))
        require(max(abs(real-direct.real), abs(imag-direct.imag)) < 2e-6,
                f"same-bin direct DFT on mixed vector at {k}")


def off(addr):
    p = addr - EXEC + FILE_START
    require(FILE_START <= p < FILE_END, "CP6 instruction alias")
    return p


def insns(cs, data, lo, hi):
    return list(cs.disasm(data[off(lo):off(hi)], lo))


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        p = off(addr)
        insn = next(cs.disasm(data[p:p+4], addr, count=1), None)
        actual = f"{insn.mnemonic} {insn.op_str}".rstrip() if insn else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")

    calls = insns(cs, data, 0x205D62, 0x205D9E)
    require(len([i for i in calls if i.mnemonic == "bl" and i.op_str == "#0x203458"]) == 8,
            "eight second-stage calls")
    require([int(i.op_str.rsplit("#", 1)[-1], 0) for i in calls if i.mnemonic == "add.w"] ==
            [120*k for k in range(1, 8)], "consecutive 120-byte groups")
    require(unpack_from("<II", data, 0x02FF48) == (0xBF5DB3D7, 0x3F5DB3D7),
            "positive and negative binary32 skew operands")
    m, g = unpack_from("<ff", data, 0x02FF48)
    host_examples(g, m)
    print("CP6 radix-15: exact subset 0, 5 and 10, fused center and forward skew verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
