#!/usr/bin/env python3
"""Verify the MCU noise assist band, polling and output score on 1.1.0.90."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
PROMOTED = (
    (0x241D38, (4,)),
    (0x241D3C, (0x43A00000, 0x42700000, 0x40400000, 0x41880000,
                0x3FC00000, 0x3E4CCCCD, 0x3E800000, 0x3DCCCCCD)),
    (0x241D5C, (0x42C80000, 16, 5)),
    (0x241DCC, (0x42C80000, 0x43C80000, 0x447A0000, 0x44FA0000)),
    (0x241DDC, (0x3F333333, 0x3E99999A)),
)
LITERALS = (
    (0x0C0E27AA, 0x0CAB50, 0),
    (0x0C0E27FA, 0x0CAB50, 0),
    (0x0C0E2B44, 0x0CAB50, 0),
    (0x0C0E2D78, 0x0CABF0, 0x28800000),
    (0x0C0E2D84, 0x0CABF4, 0x3F19999A),
    (0x0C0E2D9C, 0x0CABF8, 0x43C80000),
)
OPS = """
0c0e25d4 ldr r3, [r3, #4]
0c0e25d8 strd r3, r3, [r4, #0xc]
0c0e25f4 ldr r3, [r4, #4]
0c0e25fa vldr s14, [r3, #0x98]
0c0e260e vldr s14, [r3, #0x9c]
0c0e2622 vldr s14, [r3, #0xa0]
0c0e2636 vldr s14, [r3, #0xa4]
0c0e2668 strd r2, r3, [r4, #0x24]
0c0e2708 push.w {r4, r5, r6, r7, r8, sb, lr}
0c0e2712 ldr.w r5, [r0, #0x134]
0c0e2716 strb.w r3, [r0, #0x138]
0c0e271a cmp r5, #4
0c0e2722 bhi #0xc0e27f4
0c0e27ae ldr.w r5, [r4, #0x134]
0c0e27b2 cmp r5, #6
0c0e27b4 bls.w #0xc0e2b48
0c0e27b8 vldr s15, [r4, #0x110]
0c0e27bc vcmpe.f32 s15, s10
0c0e27c6 vstr s10, [r4, #0x110]
0c0e27ca ldr.w r3, [r4, #0x118]
0c0e27ce ldr r1, [r4, #4]
0c0e27d0 add.w r3, r3, #1
0c0e27d4 str.w r3, [r4, #0x118]
0c0e27d8 ldr r2, [r1, #0x2c]
0c0e27e0 cmp r3, r2
0c0e27e2 beq.w #0xc0e2d62
0c0e290e vldr s12, [pc, #0x270]
0c0e2920 vldr s15, [r0]
0c0e2924 vmul.f32 s12, s14, s12
0c0e2928 vfma.f32 s12, s15, s18
0c0e292c vstr s12, [r0]
0c0e2930 ldr r0, [r4, #0x14]
0c0e2932 cmp r0, r2
0c0e2934 bhi #0xc0e2954
0c0e2936 ldr r0, [r4, #0x18]
0c0e2938 cmp r0, r2
0c0e293a bls.w #0xc0e2cc4
0c0e293e ldr.w r0, [r4, #0x120]
0c0e2942 vldr s15, [r4, #0xf4]
0c0e2948 vldr s12, [r0]
0c0e294c vadd.f32 s15, s15, s12
0c0e2950 vstr s15, [r4, #0xf4]
0c0e2b14 subs r0, r2, #1
0c0e2b16 cmp r0, #0x1f
0c0e2b20 bhi #0xc0e2b26
0c0e2b22 vmaxnm.f32 s10, s10, s14
0c0e2b48 adds r5, #1
0c0e2b4a str.w r5, [r4, #0x134]
0c0e2b4e b #0xc0e27b8
0c0e2cc4 ldr r0, [r4, #0x1c]
0c0e2cc6 cmp r0, r2
0c0e2cc8 bls #0xc0e2ce8
0c0e2cca ldr.w r0, [r4, #0x120]
0c0e2cce vldr s15, [r4, #0xf8]
0c0e2cd4 vldr s12, [r0]
0c0e2cd8 vadd.f32 s15, s15, s12
0c0e2cdc vstr s15, [r4, #0xf8]
0c0e2ce8 ldr r0, [r4, #0x20]
0c0e2cea cmp r0, r2
0c0e2cec bls.w #0xc0e2954
0c0e2cf0 ldr.w r0, [r4, #0x120]
0c0e2cf4 vldr s15, [r4, #0xfc]
0c0e2cfa vldr s12, [r0]
0c0e2cfe vadd.f32 s15, s15, s12
0c0e2d02 vstr s15, [r4, #0xfc]
0c0e2d62 ldrd r2, r0, [r4, #0x14]
0c0e2d66 subs r2, r0, r2
0c0e2d6c ldr r3, [r4, #0x1c]
0c0e2d6e vcvt.f32.u32 s11, s12
0c0e2d72 subs r3, r3, r0
0c0e2d74 vldr s9, [r4, #0xf4]
0c0e2d7c vldr s10, [r4, #0xf8]
0c0e2d88 vldr s13, [r4, #0x100]
0c0e2d8c vldr s14, [r4, #0x104]
0c0e2d90 vcvt.f32.u32 s12, s12
0c0e2d94 vmul.f32 s9, s9, s6
0c0e2d98 vmul.f32 s10, s10, s6
0c0e2da0 vmul.f32 s13, s13, s7
0c0e2da4 vmul.f32 s14, s14, s7
0c0e2da8 vdiv.f32 s7, s9, s11
0c0e2dac vdiv.f32 s11, s10, s12
0c0e2db0 vfma.f32 s13, s7, s8
0c0e2db4 vfma.f32 s14, s11, s8
0c0e2db8 movs r3, #0
0c0e2dba vstr s13, [r4, #0xf4]
0c0e2dbe vstr s13, [r4, #0x100]
0c0e2dc2 vstr s14, [r4, #0xf8]
0c0e2dc6 vstr s14, [r4, #0x104]
0c0e2dca str.w r3, [r4, #0x118]
0c0e2dce vldr s12, [r1, #0x28]
0c0e2dd2 vcmpe.f32 s12, s15
0c0e2dda bgt.w #0xc0e2f54
0c0e2dde ldr.w r2, [r4, #0x11c]
0c0e2de4 str.w r3, [r4, #0x110]
0c0e2de8 str.w r3, [r4, #0xf4]
0c0e2dec str.w r3, [r4, #0xf8]
0c0e2df0 str.w r3, [r4, #0xfc]
0c0e2df4 ldr r3, [r1, #0x30]
0c0e2df6 cmp r3, r2
0c0e2df8 bne.w #0xc0e27e6
0c0e2dfc vmov s15, r2
0c0e2e00 vldr s14, [r4, #0x108]
0c0e2e04 vcvt.f32.u32 s15, s15
0c0e2e08 vldr s12, [r4, #0x10c]
0c0e2e0c vdiv.f32 s13, s14, s15
0c0e2e10 vdiv.f32 s14, s12, s15
0c0e2e16 vstr s13, [r4, #0x108]
0c0e2e1a vstr s14, [r4, #0x10c]
0c0e2e1e str.w r3, [r4, #0x11c]
0c0e2e22 vldr s15, [r1, #0xac]
0c0e2e26 vldr s12, [r1, #0xa8]
0c0e2e2a vmul.f32 s15, s14, s15
0c0e2e2e vfma.f32 s15, s13, s12
0c0e2e32 ldr r5, [r4, #0xc]
0c0e2e34 vstr s15, [r4, #0x114]
0c0e2e38 cmp r5, #4
0c0e2e3a beq.w #0xc0e30f8
0c0e2e3e vldr s14, [r1, #8]
0c0e2e44 vcmpe.f32 s14, s15
0c0e2e48 beq.w #0xc0e31d2
0c0e2e4e beq.w #0xc0e2f78
0c0e2e54 bne.w #0xc0e3254
0c0e2e5c bmi.w #0xc0e3114
0c0e2e60 vldr s14, [r1, #0x20]
0c0e2e64 vcmpe.f32 s14, s15
0c0e2e6c ble.w #0xc0e3300
0c0e2f54 vldr s12, [r4, #0x108]
0c0e2f58 vldr s15, [r4, #0x10c]
0c0e2f5c vadd.f32 s13, s12, s13
0c0e2f60 vadd.f32 s14, s15, s14
0c0e2f64 ldr.w r2, [r4, #0x11c]
0c0e2f68 vstr s13, [r4, #0x108]
0c0e2f6c adds r2, #1
0c0e2f6e vstr s14, [r4, #0x10c]
0c0e2f72 str.w r2, [r4, #0x11c]
0c0e2f76 b #0xc0e2de2
0c0e2f80 vldr s14, [r1, #0x24]
0c0e2f84 vcmpe.f32 s14, s15
0c0e2f8c bgt.w #0xc0e3210
0c0e2f90 vldr s14, [r1, #0x18]
0c0e2f94 vcmpe.f32 s14, s15
0c0e2f9c ble.w #0xc0e331a
0c0e2fa8 str r5, [r4, #0x10]
0c0e30f8 vldr s14, [r1, #0xc]
0c0e30fc vcmpe.f32 s14, s15
0c0e3104 bpl.w #0xc0e321c
0c0e311c str r3, [r4, #0x10]
0c0e31d8 vldr s14, [r1, #0x24]
0c0e31e6 vldr s14, [r1, #0x1c]
0c0e31ea vcmpe.f32 s14, s15
0c0e31f2 bgt #0xc0e32f4
0c0e31f4 vldr s14, [r1, #0x14]
0c0e31f8 vcmpe.f32 s14, s15
0c0e3200 ble.w #0xc0e3334
0c0e3208 mov.w ip, #3
0c0e3210 movs r3, #0
0c0e3218 str r3, [r4, #0x10]
0c0e322a vldr s14, [r1, #0x1c]
0c0e3238 vldr s14, [r1, #0x10]
0c0e323c vcmpe.f32 s14, s15
0c0e3244 ite gt
0c0e3246 movs r3, #2
0c0e3248 movs r3, #3
0c0e3250 str r3, [r4, #0x10]
0c0e32f4 movs r3, #1
0c0e32fc str r3, [r4, #0x10]
0c0e331a vldr s14, [r1, #0x14]
0c0e331e vcmpe.f32 s14, s15
0c0e3326 ble #0xc0e3334
0c0e3328 movs r3, #2
0c0e3330 str r3, [r4, #0x10]
0c0e3334 movs r3, #3
0c0e333c str r3, [r4, #0x10]
0c0e3340 vldr s14, [r1, #0x10]
0c0e3344 vcmpe.f32 s14, s15
0c0e334c itete gt
0c0e334e movs r3, #2
0c0e3350 movs r3, #3
0c0e3356 mov.w ip, #4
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


def synthetic(data):
    keep = unpack_from("<f", data, 0x0CABF4)[0]
    scale = Fraction(unpack_from("<f", data, 0x0CABF0)[0])
    post = Fraction(unpack_from("<f", data, 0x0CABF8)[0])
    weight_a, weight_b = map(Fraction, unpack_from("<2f", data, 0x241DDC))
    limit, interval, needed = unpack_from("<fII", data, 0x241D5C)
    freq = unpack_from("<4f", data, 0x241DCC)
    bins = tuple(int(f32(f32(Fraction(256, 16000)) * Fraction(x))) for x in freq)
    widths = tuple(b - a for a, b in pairwise(bins))
    require(bins == (1, 6, 16, 32) and widths == (5, 10, 16), "checked band widths")

    def band(total, width, old):
        mean = f32(f32(total * scale) / width)
        return f32(f32(Fraction(keep) * old) + post * mean)

    a, b = band(5 * 2**46, widths[0], 0), band(20 * 2**46, widths[1], 0)
    require((a, b) == (400, 800), "two band recurrence results")
    raw_a = band(5 * 2**46, widths[0], 1)
    require(raw_a == Fraction(unpack_from("<f", bytes.fromhex("cd4cc843"))[0]), "retained term and FMA")

    count = 0
    peak = 0
    accepted = 0
    sums = [0, 0]
    scores = []
    acceptance_trace = []
    # Synthetic already-smoothed outputs, not calls into the image.
    for poll_peak in (99, 99, 100, 101, 99, 99, 99):
        for observed_peak in (poll_peak, *(0 for _ in range(interval - 1))):
            count += 1
            peak = max(peak, observed_peak)
            if count != interval:
                continue
            if peak < limit:
                sums = [f32(sums[0] + a), f32(sums[1] + b)]
                accepted += 1
            acceptance_trace.append(accepted)
            peak, count = 0, 0
            if accepted == needed:
                means = [f32(n / accepted) for n in sums]
                scores.append(f32(weight_a * means[0] + f32(weight_b * means[1])))
                accepted = 0
    require(acceptance_trace == [1, 2, 2, 2, 3, 4, 5], "below/equal/above peak admission")
    require(accepted == 0 and scores == [520], "strict admission and fifth accepted poll, one score")

    # Exact-equality gates do not fire on a synthetic post-count above the boundary.
    require(16 + 1 != interval and needed == 5, "literal equality boundaries")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(a):
        p = a - XIP
        return next(cs.disasm(data[p:p+4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    for addr, expected_off, expected_word in LITERALS:
        i = ins(addr)
        require(i is not None and i.mnemonic == "vldr", f"literal load at {addr:#x}")
        src = i.operands[1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        p = ((addr + 4) & ~3) + src.mem.disp - XIP
        require(p == expected_off and unpack_from("<I", data, p)[0] == expected_word,
                f"literal word at {addr:#x}")
    for off, expected in PROMOTED:
        require(unpack_from(f"<{len(expected)}I", data, off) == expected, f"configuration words at {off:#x}")
    require(sum(len(words) * 4 for _, words in PROMOTED) == 72, "promoted config byte count")
    require(len({off for _, off, _ in LITERALS}) * 4 == 16, "new XIP literal byte count")
    require(tuple(0x241D34 + o for o in (4, 8, 0x28, 0x98, 0xA8)) ==
            tuple(p for p, _ in PROMOTED), "configuration-relative word layout")
    synthetic(data)
    print("Noise assist score: 72 config bytes, 16 literals and accepted-poll arithmetic verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
