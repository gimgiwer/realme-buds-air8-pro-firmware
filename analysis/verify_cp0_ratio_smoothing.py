#!/usr/bin/env python3
"""Check the ordinary CP0 four-band RMS and held-ratio update."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = (
    (0x023F04, 0x023F14, "cp0-ratio-smoothing-zero-threshold-and-weights"),
    (0x023F24, 0x023F28, "cp0-ratio-smoothing-denominator-epsilon"),
    (0x0241E0, 0x0241E8, "cp0-ratio-smoothing-fourth-band-weights"),
)
WORDS = {
    0x023F04: 0x00000000,
    0x023F08: 0x3F666666,
    0x023F0C: 0x3D4CCCCD,
    0x023F10: 0x3F733333,
    0x023F24: 0x2EDBE6FF,
    0x0241E0: 0x3D4CCCCD,
    0x0241E4: 0x3F733333,
}


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def fma_fixture(a, b, c):
    value = Fraction(a) * Fraction(b) + Fraction(c)
    as_f64 = float(value)
    need(Fraction(as_f64) == value, "exact dyadic intermediate in FMA fixture")
    return f32(as_f64)


def check_host_arithmetic(image):
    zero, threshold, feed, hold, eps = (
        unpack_from("<f", image, p)[0] for p in (0x023F04, 0x023F08, 0x023F0C, 0x023F10, 0x023F24)
    )

    def rms(vals):
        accum = zero
        for v in vals:
            accum = fma_fixture(v, v, accum)
        return f32(sqrt(f32(accum / len(vals))))

    v = [1, 2, 3, 4, 5]
    w = [0, 0.5, 0, 0.5, 0]
    weighted = [f32(f32(1 - gain) * x) for x, gain in zip(v, w, strict=True)]
    split = ((0, 1), (1, 2), (2, 3), (3, 4))
    need([bits(rms(v[a:b + 1])) for a, b in split] ==
         [0x3FCA62C2, 0x40232B2B, 0x40624630, 0x4090E2DC], "inclusive RMS ranges")
    need([bits(rms(weighted[a:b + 1])) for a, b in split] ==
         [0x3F800000, 0x400F1BBD, 0x40232B2B, 0x4073B46A], "weighted RMS ranges")

    currents = (0.75, threshold, 1.25, 2.0)
    states = (0.25, 0.5, 0.25, 1.5)
    numerators = (0.125, 0.25, 0.25, 1.0)
    caps = (1.0, 0.375, threshold, 0.75)
    new_state, result, branches = [], [], []
    for b, s, c, limit in zip(currents, states, numerators, caps, strict=True):
        q = f32(b / f32(1.0 + eps))
        update = q > threshold
        branches.append(update)
        newest = fma_fixture(s, hold, f32(b * feed)) if update else s
        new_state.append(bits(newest))
        result.append(bits(min(f32(c / f32(newest + eps)), limit)))
    need(branches == [False, False, True, True], "below/equal/above ratio threshold")
    need(new_state == [0x3E800000, 0x3F000000, 0x3E99999A, 0x3FC33333], "held/updated words")
    need(result == [0x3F000000, 0x3EC00000, 0x3F555555, 0x3F27DE6D], "latest-state capped ratios")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for p, word in WORDS.items():
        need(unpack_from("<I", image, p)[0] == word, f"binary32 word at {p:#x}")
    for a, p in (
        (0x00206A5C, 0x023F04), (0x00206A8A, 0x023F04),
        (0x00206AD4, 0x023F08), (0x00206B34, 0x023F08),
        (0x00206B94, 0x023F08), (0x00206BF8, 0x023F08),
        (0x00206AFC, 0x023F0C), (0x00206B5C, 0x023F0C),
        (0x00206BBC, 0x023F0C), (0x0020701C, 0x0241E0),
        (0x00206B00, 0x023F10), (0x00206B60, 0x023F10),
        (0x00206BC0, 0x023F10), (0x00207020, 0x0241E4),
        (0x00206AC8, 0x023F24), (0x00206B14, 0x023F24), (0x00206B74, 0x023F24),
        (0x00206BD4, 0x023F24), (0x00206C1E, 0x023F24),
    ):
        i = next(md.disasm(image[a - CP0:a - CP0 + 4], a, count=1), None)
        need(i and i.mnemonic == "vldr", f"{a:#x}: binary32 literal load")
        m = i.operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        need(((a + 4) & ~3) + m.mem.disp - CP0 == p, f"{a:#x}: literal at {p:#x}")

    instructions = """
2069ca ldr r4, [r5]
2069cc ldr r2, [r5, #0x64]
2069d0 subs r3, r4, #1
2069d2 str r3, [sp, #0x48]
2069d4 lsls r3, r3, #1
2069d6 vmov s15, r3
2069da vldr s14, [r5, #4]
2069de vldr s9, [r2, #0x3c]
2069e2 vldr s10, [r2, #0x40]
2069e6 vldr s11, [r2, #0x44]
2069ec vcvt.f32.u32 s15, s15
2069f0 vcvt.f32.u32 s14, s14
2069f4 movs r3, #0
2069f6 vdiv.f32 s12, s14, s15
2069fa add.w r8, sp, #0x34
2069fe str r3, [sp, #0x38]
206a12 vdiv.f32 s13, s9, s12
206a16 vdiv.f32 s14, s10, s12
206a1a vdiv.f32 s15, s11, s12
206a1e vcvt.u32.f32 s13, s13
206a22 vcvt.u32.f32 s14, s14
206a26 vcvt.u32.f32 s15, s15
206a2a vstr s13, [sp, #0x3c]
206a2e vstr s14, [sp, #0x40]
206a32 vstr s15, [sp, #0x44]
206a36 ldr r3, [r5, #4]!
206a3a ldr.w r2, [sb, #0x30]
206a3e ldr r7, [r5, #4]
206a44 adds r6, r7, #1
206a4a cmp r3, r7
206a4c sub.w r2, r6, r3
206a54 bhi.w #0x20707a
206a58 add.w r6, r8, r3, lsl #2
206a66 vldmia lr!, {s15}
206a6a adds r3, #1
206a6c cmp r7, r3
206a6e vfma.f32 s0, s15, s15
206a72 bhs #0x206a66
206a74 vcvt.f32.u32 s17, s17
206a78 vdiv.f32 s0, s0, s17
206a7c bl #0x2081d8
206a80 ldr r3, [sp, #0xc]
206a84 ldr r3, [sp, #0x18]
206a86 add.w r7, r3, r7, lsl #2
206a8e vstr s0, [sl]
206a92 vldmia fp!, {s15}
206a96 vldmia r6!, {s13}
206a9a vsub.f32 s15, s16, s15
206a9e cmp r7, r6
206aa0 vmul.f32 s15, s15, s13
206aa4 vfma.f32 s14, s15, s15
206aa8 bne #0x206a92
206aaa vdiv.f32 s19, s14, s17
206aae ldr.w r2, [sb, #0x34]
206ab8 bl #0x2081d8
206abc add r3, sp, #0x44
206abe cmp r3, r5
206ac0 vstr s0, [r4]
206ac4 bne #0x206a36
206ac6 mov r5, sb
2081e6 vsqrt.f32 s0, s15
206acc ldr r1, [r5, #0x30]
206ace ldr r2, [r5, #0x34]
206ad8 ldr r3, [r5, #0x38]
206ade vadd.f32 s15, s15, s14
206ae2 vldr s14, [r2]
206ae6 vdiv.f32 s12, s14, s15
206aee vldr s15, [r3]
206af2 vcmpe.f32 s12, s13
206af6 vmrs apsr_nzcv, fpscr
206afa ble #0x206b14
206b04 vmul.f32 s14, s14, s12
206b08 vfma.f32 s14, s15, s13
206b0c vmov.f32 s15, s14
206b10 vstr s14, [r3]
206b18 vldr s13, [r5, #0x54]
206b20 vadd.f32 s15, s15, s11
206b24 vdiv.f32 s12, s13, s15
206b2c vldr s13, [r2, #4]
206b30 vldr s14, [r5, #0x44]
206b38 vdiv.f32 s10, s13, s15
206b3c vcmpe.f32 s12, s14
206b40 vmrs apsr_nzcv, fpscr
206b44 vcmpe.f32 s10, s11
206b48 it le
206b4a vmov.f32 s14, s12
206b4e vmrs apsr_nzcv, fpscr
206b52 vldr s15, [r3, #4]
206b56 vstr s14, [sp, #0x28]
206b5a ble #0x206b74
206b64 vmul.f32 s13, s13, s12
206b68 vfma.f32 s13, s15, s14
206b6c vmov.f32 s15, s13
206b70 vstr s13, [r3, #4]
206b78 vldr s13, [r5, #0x58]
206b84 vdiv.f32 s12, s13, s15
206b8c vldr s13, [r2, #8]
206b90 vldr s14, [r5, #0x48]
206b98 vdiv.f32 s10, s13, s15
206b9c vcmpe.f32 s12, s14
206ba0 vmrs apsr_nzcv, fpscr
206ba4 vcmpe.f32 s10, s11
206ba8 it le
206baa vmov.f32 s14, s12
206bae vmrs apsr_nzcv, fpscr
206bb2 vldr s15, [r3, #8]
206bb6 vstr s14, [sp, #0x2c]
206bba ble #0x206bd4
206bc4 vmul.f32 s13, s13, s12
206bc8 vfma.f32 s13, s15, s14
206bcc vmov.f32 s15, s13
206bd0 vstr s13, [r3, #8]
206bdc vldr s11, [r5, #0x5c]
206be0 vldr s13, [r2, #0xc]
206bec vdiv.f32 s12, s11, s15
206bf0 vdiv.f32 s10, s13, s14
206bf4 vldr s14, [r5, #0x4c]
206bfc vldr s15, [r3, #0xc]
206c00 vcmpe.f32 s12, s14
206c04 vmrs apsr_nzcv, fpscr
206c08 vcmpe.f32 s10, s11
206c0c it le
206c0e vmov.f32 s14, s12
206c12 vmrs apsr_nzcv, fpscr
206c16 vstr s14, [sp, #0x30]
206c1a bgt.w #0x20701c
207024 vmul.f32 s13, s13, s12
207028 vfma.f32 s13, s15, s14
20702c vmov.f32 s15, s13
207030 vstr s13, [r3, #0xc]
207034 b #0x206c1e
206c22 vldr s12, [r5, #0x60]
206c28 vadd.f32 s15, s15, s14
206c2c vldr s14, [r5, #0x50]
206c30 vdiv.f32 s13, s12, s15
206c34 add r0, sp, #0x28
206c3a vcmpe.f32 s14, s13
206c3e vmrs apsr_nzcv, fpscr
206c42 it pl
206c44 vmov.f32 s14, s13
206c48 vstr s14, [sp, #0x34]
206c4c bl #0x2065d8
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic(image)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0 ratio smoothing: inclusive band RMS, four held states and capped output ratios verified")
