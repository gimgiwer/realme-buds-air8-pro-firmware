#!/usr/bin/env python3
"""Check enabled CP0 reference magnitude and its four-band input join."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from itertools import pairwise
from math import sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
WORDS = {
    0x023F04: 0x00000000,
    0x023F08: 0x3F666666,
    0x023F0C: 0x3D4CCCCD,
    0x023F10: 0x3F733333,
    0x023F24: 0x2EDBE6FF,
    0x0241E0: 0x3D4CCCCD,
    0x0241E4: 0x3F733333,
}

OPS = """
207398 ldr.w r2, [r4, #0x140]
20739e str.w sb, [sp]
2073a2 ldr.w r3, [r4, #0x124]
2073a6 ldr.w r0, [r4, #0xf0]
2073aa mov r1, r6
2073ac bl #0x206938
206942 strd r2, r1, [sp, #0x10]
206946 str r3, [sp, #0xc]
206968 ldr r2, [r0, #0x64]
20696a ldr.w sb, [r0]
20696e ldr r3, [r2]
206970 mov r5, r0
206972 cmp r3, #0
206974 beq.w #0x207036
206978 add.w r3, sb, #-1
20697c vmov s15, r3
206980 vcvt.f32.u32 s15, s15
206984 vmov.f32 s14, #1.000000e+00
206988 vdiv.f32 s18, s14, s15
206990 ldr r1, [r0, #0x1c]
20699a ldr r4, [sp, #0x14]
20699c mov r6, r1
20699e mov.w fp, #0
2069a2 mov r7, r1
2069a4 add.w fp, fp, #1
2069a8 adds r4, #8
2069aa vldr s0, [r4, #-4]
2069ae vldr s15, [r4, #-8]
2069b2 vmul.f32 s0, s0, s0
2069b6 vfma.f32 s0, s15, s15
2069ba bl #0x2081d8
2069be vmul.f32 s0, s18, s0
2069c2 cmp sb, fp
2069c4 vstmia r6!, {s0}
2069c8 bne #0x2069a4
2081d8 vcmp.f32 s0, #0
2081e4 bmi #0x2081ec
2081e6 vsqrt.f32 s0, s15
2069d0 subs r3, r4, #1
2069d4 lsls r3, r3, #1
2069da vldr s14, [r5, #4]
2069de vldr s9, [r2, #0x3c]
2069e2 vldr s10, [r2, #0x40]
2069e6 vldr s11, [r2, #0x44]
2069ec vcvt.f32.u32 s15, s15
2069f0 vcvt.f32.u32 s14, s14
2069f6 vdiv.f32 s12, s14, s15
206a12 vdiv.f32 s13, s9, s12
206a16 vdiv.f32 s14, s10, s12
206a1a vdiv.f32 s15, s11, s12
206a1e vcvt.u32.f32 s13, s13
206a22 vcvt.u32.f32 s14, s14
206a26 vcvt.u32.f32 s15, s15
206a36 ldr r3, [r5, #4]!
206a3a ldr.w r2, [sb, #0x30]
206a3e ldr r7, [r5, #4]
206a4c sub.w r2, r6, r3
206a58 add.w r6, r8, r3, lsl #2
206a66 vldmia lr!, {s15}
206a6e vfma.f32 s0, s15, s15
206a72 bhs #0x206a66
206a78 vdiv.f32 s0, s0, s17
206a7c bl #0x2081d8
206a80 ldr r3, [sp, #0xc]
206a82 add fp, r3
206a8e vstr s0, [sl]
206a92 vldmia fp!, {s15}
206a96 vldmia r6!, {s13}
206a9a vsub.f32 s15, s16, s15
206aa0 vmul.f32 s15, s15, s13
206aa4 vfma.f32 s14, s15, s15
206aaa vdiv.f32 s19, s14, s17
206aae ldr.w r2, [sb, #0x34]
206ab8 bl #0x2081d8
206ac0 vstr s0, [r4]
206acc ldr r1, [r5, #0x30]
206ace ldr r2, [r5, #0x34]
206ad8 ldr r3, [r5, #0x38]
206ae6 vdiv.f32 s12, s14, s15
206af2 vcmpe.f32 s12, s13
206afa ble #0x206b14
206b04 vmul.f32 s14, s14, s12
206b08 vfma.f32 s14, s15, s13
206b10 vstr s14, [r3]
206b56 vstr s14, [sp, #0x28]
206bb6 vstr s14, [sp, #0x2c]
206c16 vstr s14, [sp, #0x30]
206c1a bgt.w #0x20701c
20701c vldr s12, [pc, #0x98]
207020 vldr s14, [pc, #0x98]
207024 vmul.f32 s13, s13, s12
207028 vfma.f32 s13, s15, s14
207030 vstr s13, [r3, #0xc]
207034 b #0x206c1e
206c22 vldr s12, [r5, #0x60]
206c26 ldr r3, [r5, #0x28]
206c28 vadd.f32 s15, s15, s14
206c2c vldr s14, [r5, #0x50]
206c30 vdiv.f32 s13, s12, s15
206c34 add r0, sp, #0x28
206c36 mov r1, r4
206c38 mov r2, r5
206c48 vstr s14, [sp, #0x34]
206c4c bl #0x2065d8
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        p = a - CP0
        return next(md.disasm(image[p:p + 4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}" if i else "undecodable"
        need(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    for a, p in (
        (0x00206A5C, 0x023F04), (0x00206A8A, 0x023F04),
        (0x00206AD4, 0x023F08), (0x00206AFC, 0x023F0C), (0x00206B00, 0x023F10),
        (0x00206B14, 0x023F24), (0x0020701C, 0x0241E0), (0x00207020, 0x0241E4),
    ):
        i = ins(a)
        need(i and i.mnemonic == "vldr", f"{a:#x}: VFP literal load")
        m = i.operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        need(((a + 4) & ~3) + m.mem.disp - CP0 == p, f"{a:#x}: points to {p:#x}")
        need(unpack_from("<I", image, p)[0] == WORDS[p], f"{p:#x}: known stock scalar")
    return {p: from_bits(unpack_from("<I", image, p)[0]) for p in WORDS}


def sqrt32(x):
    # Check the candidate's exact rounding interval with squared rational midpoints.
    if not x:
        return Q(0)
    w = bits_of(sqrt(float(x)))
    lo, y, hi = map(from_bits, (w - 1, w, w + 1))
    need(((lo + y) / 2)**2 < x < ((y + hi) / 2)**2, "finite square-root rounding")
    return y


def examples(words):
    zero, threshold, feed, hold, eps = (
        words[p] for p in (0x023F04, 0x023F08, 0x023F0C, 0x023F10, 0x023F24)
    )
    pairs = ((3, 4), (1, 0), (0, 2), (0, 3), (6, 8))
    mask = (0, 0, 1, 1, 0)
    n = len(pairs)
    q = f32(Q(1) / f32(n - 1))
    power = [fma(re, re, f32(im * im)) for re, im in pairs]
    bins = [f32(sqrt32(p) * q) for p in power]
    need(bins[0] == Q(5, 4) and sqrt32(f32(power[0] * q)) == Q(5, 2), "scale after sqrt")
    weighted = [f32(f32(1 - m) * v) for m, v in zip(mask, bins, strict=True)]

    spacing = f32(f32(16000) / f32(2 * (n - 1)))
    edges = [0, *(int(f32(f32(hz) / spacing)) for hz in (2000, 4000, 6000)), n - 1]
    need(edges == [0, 1, 2, 3, 4], "synthetic band-edge indices")
    bands = list(pairwise(edges))

    def rms(items):
        total = zero
        for item in items:
            total = fma(item, item, total)
        return sqrt32(f32(total / len(items)))

    a = [rms(bins[i:j + 1]) for i, j in bands]
    b = [rms(weighted[i:j + 1]) for i, j in bands]
    gate = [f32(w / f32(u + eps)) for u, w in zip(a, b, strict=True)]
    take = [g > threshold for g in gate]
    need(take == [True, False, False, True], "only first and fourth state updates")
    s = (Q(1, 2), Q(1, 4), Q(1), Q(3, 4))
    last_feed, last_hold = words[0x0241E0], words[0x0241E4]
    newest = []
    for k, (old, value, update) in enumerate(zip(s, b, take, strict=True)):
        f, h = (last_feed, last_hold) if k == 3 else (feed, hold)
        newest.append(fma(old, h, f32(value * f)) if update else old)

    def gain(x):
        return {-1: f32(Q(1, 10)), 0: Q(1), 1: Q(10), 2: Q(100)}[f32(Q(x, 20))]

    cap = [gain(x) for x in (-20, 0, 20, 40)]
    num = [gain(x) for x in (40, 20, 0, -20)]
    out = [min(f32(r / f32(v + eps)), c) for r, v, c in zip(num, newest, cap, strict=True)]
    for label, got, ref in (
        ("derived bins", bins, [0x3FA00000, 0x3E800000, 0x3F000000, 0x3F400000, 0x40200000]),
        ("unweighted RMS", a, [0x3F66C15A, 0x3ECA62C2, 0x3F232B2B, 0x3FEC3CB7]),
        ("weighted RMS", b, [0x3F66C15A, 0x3E3504F3, 0x00000000, 0x3FE24630]),
        ("gating ratios", gate, [0x3F800000, 0x3EE4F92E, 0x00000000, 0x3F75341B]),
        ("latest states", newest, [0x3F052344, 0x3E800000, 0x3F800000, 0x3F4D0705]),
        ("interpolation input", out, [0x3DCCCCCD, 0x3F800000, 0x3F800000, 0x3DFFB74F]),
    ):
        need(list(map(bits_of, got)) == ref, label)
    need(bits_of(f32(num[3] / f32(s[3] + eps))) == 0x3E088889, "stale fourth-state contrast")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: scaled reference pairs, inclusive RMS, latest states and four interpolation input words.")


if __name__ == "__main__":
    main()
