#!/usr/bin/env python3
"""Verify the ordinary CP6 binary32 eight-point butterfly and finite host examples."""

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
002032d8 vpush {d8, d9, d10}
002032dc vldr s7, [r0, #8]
002032e0 vldr s12, [r0, #0x20]
002032e4 vldr s13, [r0, #0x24]
002032e8 vldr s4, [r0, #0x38]
002032ec vldr s6, [r0, #0x3c]
002032f0 vldr s1, [r0, #0x30]
002032f4 vldr s14, [r0, #0x28]
002032f8 vldr s5, [r0, #0xc]
002032fc vldr s11, [r0, #0x2c]
00203300 vldr s18, [r0]
00203304 vldr s9, [r0, #4]
00203308 vldr s8, [r0, #0x18]
0020330c vldr s10, [r0, #0x1c]
00203310 vldr s15, [r0, #0x10]
00203314 vadd.f32 s3, s18, s12
00203318 vsub.f32 s17, s7, s14
0020331c vsub.f32 s18, s18, s12
00203320 vadd.f32 s14, s7, s14
00203324 vldr s12, [r0, #0x34]
00203328 vldr s7, [r0, #0x14]
0020332c vsub.f32 s16, s5, s11
00203330 vadd.f32 s5, s5, s11
00203334 vsub.f32 s11, s8, s4
00203338 vadd.f32 s8, s8, s4
0020333c vsub.f32 s4, s10, s6
00203340 vadd.f32 s10, s10, s6
00203344 vadd.f32 s6, s9, s13
00203348 vsub.f32 s9, s9, s13
0020334c vadd.f32 s13, s15, s1
00203350 vadd.f32 s21, s7, s12
00203354 vadd.f32 s20, s14, s8
00203358 vsub.f32 s7, s7, s12
0020335c vsub.f32 s15, s15, s1
00203360 vadd.f32 s12, s17, s11
00203364 vadd.f32 s1, s16, s4
00203368 vsub.f32 s17, s17, s11
0020336c vsub.f32 s16, s16, s4
00203370 vadd.f32 s4, s3, s13
00203374 vadd.f32 s19, s9, s15
00203378 vsub.f32 s11, s1, s17
0020337c vsub.f32 s8, s14, s8
00203380 vsub.f32 s13, s3, s13
00203384 vsub.f32 s14, s6, s21
00203388 vadd.f32 s3, s5, s10
0020338c vsub.f32 s15, s9, s15
00203390 vsub.f32 s10, s10, s5
00203394 vadd.f32 s9, s18, s7
00203398 vadd.f32 s5, s6, s21
0020339c vsub.f32 s6, s18, s7
002033a0 vadd.f32 s18, s17, s1
002033a4 vadd.f32 s1, s4, s20
002033a8 vsub.f32 s4, s4, s20
002033ac vstr s4, [r0, #0x20]
002033b0 vadd.f32 s4, s5, s3
002033b4 vldr s2, [pc, #0x98]
002033b8 vstr s4, [r0, #4]
002033bc vmov.f32 s4, s6
002033c0 vsub.f32 s7, s16, s12
002033c4 vldr s0, [pc, #0x8c]
002033c8 vadd.f32 s12, s12, s16
002033cc vsub.f32 s5, s5, s3
002033d0 vfma.f32 s4, s11, s2
002033d4 vsub.f32 s3, s14, s8
002033d8 vfms.f32 s6, s11, s2
002033dc vadd.f32 s14, s14, s8
002033e0 vmov.f32 s11, s19
002033e4 vmov.f32 s8, s19
002033e8 vstr s1, [r0]
002033ec vfma.f32 s8, s12, s0
002033f0 vsub.f32 s1, s13, s10
002033f4 vfms.f32 s11, s12, s0
002033f8 vadd.f32 s13, s13, s10
002033fc vmov.f32 s12, s15
00203400 vmov.f32 s10, s9
00203404 vfma.f32 s12, s7, s2
00203408 vfma.f32 s10, s18, s2
0020340c vfms.f32 s9, s18, s2
00203410 vfms.f32 s15, s7, s2
00203414 vstr s5, [r0, #0x24]
00203418 vstr s1, [r0, #0x10]
0020341c vstr s13, [r0, #0x30]
00203420 vstr s3, [r0, #0x14]
00203424 vstr s14, [r0, #0x34]
00203428 vstr s4, [r0, #0x18]
0020342c vstr s6, [r0, #0x38]
00203430 vstr s8, [r0, #0x1c]
00203434 vstr s11, [r0, #0x3c]
00203438 vstr s10, [r0, #8]
0020343c vstr s9, [r0, #0x28]
00203440 vstr s12, [r0, #0xc]
00203444 vstr s15, [r0, #0x2c]
00203448 vpop {d8, d9, d10}
0020344c bx lr
002055ec bl #0x2032d8
002055f0 add.w r0, r4, #0x40
002055f4 bl #0x2032d8
002055f8 add.w r0, r4, #0x80
002055fc bl #0x2032d8
00205600 add.w r0, r4, #0xc0
00205604 bl #0x2032d8
00205608 add.w r0, r4, #0x100
0020560c bl #0x2032d8
00205610 add.w r0, r4, #0x140
00205614 bl #0x2032d8
00205618 add.w r0, r4, #0x180
0020561c bl #0x2032d8
00205620 add.w r0, r4, #0x1c0
00205624 bl #0x2032d8
00205628 add.w r0, r4, #0x200
0020562c bl #0x2032d8
00205630 add.w r0, r4, #0x240
00205634 bl #0x2032d8
00205638 add.w r0, r4, #0x280
0020563c bl #0x2032d8
00205640 add.w r0, r4, #0x2c0
00205644 bl #0x2032d8
00205648 add.w r0, r4, #0x300
0020564c bl #0x2032d8
00205650 add.w r0, r4, #0x340
00205654 bl #0x2032d8
00205658 add.w r0, r4, #0x380
0020565c bl #0x2032d8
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


def butterfly(x, g, m):
    a = [padd(x[j], x[j+4]) for j in range(4)]
    b = [psub(x[j], x[j+4]) for j in range(4)]
    t0, t1, t2 = padd(a[0], a[2]), psub(a[0], a[2]), padd(a[1], a[3])
    dr, di = f32(a[1][0]-a[3][0]), f32(a[3][1]-a[1][1])
    y0, y4 = padd(t0, t2), psub(t0, t2)
    y2 = f32(t1[0]-di), f32(t1[1]-dr)
    y6 = f32(t1[0]+di), f32(t1[1]+dr)

    c1 = f32(b[0][0]+b[2][1]), f32(b[0][1]-b[2][0])
    c3 = f32(b[0][0]-b[2][1]), f32(b[0][1]+b[2][0])
    u, v = f32(b[1][0]-b[3][0]), f32(b[1][1]+b[3][1])
    p, q = f32(b[1][0]+b[3][0]), f32(b[1][1]-b[3][1])
    s1, s3 = (f32(u+v), f32(q-p)), (f32(v-u), f32(p+q))
    y1 = fused(c1[0], s1[0], g), fused(c1[1], s1[1], g)
    y5 = fused(c1[0], s1[0], -g), fused(c1[1], s1[1], -g)
    y3 = fused(c3[0], s3[0], g), fused(c3[1], s3[1], m)
    y7 = fused(c3[0], s3[0], -g), fused(c3[1], s3[1], -m)
    return y0, y1, y2, y3, y4, y5, y6, y7


def host_examples(g, m):
    y = butterfly(((0, 0), (1, 0), *((0, 0),)*6), g, m)
    require(y[2] == (0, -1) and y[6] == (0, 1), "forward signs, natural slots")

    next_one = unpack("<f", pack("<I", 0x3F800001))[0]
    y = butterfly(((-g, 0), (next_one, 0), *((0, 0),)*6), g, m)
    require(word(y[1][0]) == 0x33B504F3, "fused cancellation")
    require(word(f32(f32(next_one*g)-g)) == 0x33800000, "separate product is distinguishable")

    mixed = ((2, -3), (0, 1), (2, 0), (3, 5), (1, -2), (-4, 0), (-1, 2), (-2, -3))
    y = butterfly(mixed, g, m)
    ref = [sum(complex(*p) * exp(-1j*tau*n*k/8) for n, p in enumerate(mixed)) for k in range(8)]
    error = max(abs(a-b) for (a0, a1), z in zip(y, ref, strict=True) for a, b in ((a0,z.real), (a1,z.imag)))
    require(error < 1e-6, "all 16 components agree with direct forward DFT on the mixed fixture")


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

    calls = insns(cs, data, 0x2055EC, 0x205660)
    require(len([i for i in calls if i.mnemonic == "bl" and i.op_str == "#0x2032d8"]) == 15,
            "first-stage calls")
    require([int(i.op_str.rsplit("#", 1)[-1], 0) for i in calls if i.mnemonic == "add.w"] ==
            [64*k for k in range(1, 15)], "consecutive 64-byte groups")
    kernel = insns(cs, data, 0x2032D8, 0x20344E)
    pairs = [i for i in kernel if i.op_str.endswith("]") and "[r0" in i.op_str]
    require(len(pairs) == 32 and [i.mnemonic for i in pairs[:16]] == ["vldr"]*16,
            "sixteen source words read before in-place output")
    require(sum(i.mnemonic in ("vfma.f32", "vfms.f32") for i in kernel) == 8,
            "eight fused output components")
    require(unpack_from("<II", data, 0x02FA0C) == (0x3F3504F3, 0xBF3504F3), "two signed rotation operands")
    host_examples(*unpack_from("<ff", data, 0x02FA0C))
    print("CP6 radix-8: natural slots, fifteen group calls, forward signs and fused updates verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
