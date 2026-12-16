#!/usr/bin/env python3
"""Verify ordinary CP0 ANF startup weighting and phase comparison in stock 1.1.0.90."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ()


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def host_fma(a, b, c):
    z = Fraction(a) * Fraction(b) + Fraction(c)
    as_f64 = float(z)
    need(Fraction(as_f64) == z, "exact dyadic intermediate in FMA fixture")
    return f32(as_f64)


def check_host_arithmetic():
    def counts(n, companion):
        return (n + 1, companion + 1) if n else (1, 1)

    def weights(n):
        q = f32(1.0 / f32(n))
        a = f32(1.0 - q)
        return q, a, f32(1.0 - a)

    def blend(old, new, a, w):
        return host_fma(a, old, f32(new * w))

    need(counts(0, 7) == (1, 1), "zero entry initializes both count words")
    need(counts(2, 5) == (3, 6), "nonzero entry increments separately")
    q, a, w = weights(1)
    need((q, a, w) == (1.0, 0.0, 1.0), "initial startup weighting")
    need(blend(1.0, 0.25, a, w) == 0.25, "first startup blend copies the new value")
    n, _ = counts(2, 5)
    q, a, w = weights(n)
    need(tuple(map(bits, (q, a, w))) == (0x3EAAAAAB, 0x3F2AAAAA, 0x3EAAAAAC),
         "finite three-visit rounded weights")
    need(bits(blend(0.25, 0.75, a, w)) == 0x3ED55556
         and bits(blend(0.25, 0.75, a, q)) == 0x3ED55555,
         "two rounded subtractions differ from a direct reciprocal")
    need(tuple(n < p for p in (4, 3, 2)) == (True, False, False),
         "startup branch requires count strictly below limit")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    instructions = """
204c72 ldr r3, [r4, #8]
204c74 ldr r2, [r4, #0x50]
204c7a cmp r3, #0
204c7c bne.w #0x2050a0
204c80 strd r3, r3, [r4, #0x18]
204c84 strd r3, r3, [r4, #0x20]
204c88 str r3, [r4, #0x10]
204c8a movs r3, #0
204c8c str r3, [r4, #0x28]
204c8e str r3, [r4, #0x30]
204c90 str r3, [r4, #0x38]
204c92 str r3, [r4, #0x2c]
204c94 str r3, [r4, #0x34]
204c96 str r3, [r4, #0x3c]
204c98 movs r1, #1
204c9a mov.w r3, #0x3f800000
204c9e str r3, [r4, #0x48]
204ca0 str r3, [r4, #0x4c]
204ca2 mov r3, r1
2050a0 ldr r1, [r4, #0xc]
2050a2 adds r3, #1
2050a4 adds r1, #1
2050a6 b #0x204ca4
204ca8 vldr s11, [r4, #0x70]
204cac vldr s7, [r4, #0x74]
204cb8 ldr r0, [r2, #0xc]
204cc6 strd r3, r1, [r4, #8]
204cf6 cmp r0, r3
204cf8 vstr s15, [r4, #0x40]
204cfc vstr s6, [r4, #0x44]
204d00 bls.w #0x204e88
204d04 vmov s14, r3
204d08 vcvt.f32.u32 s14, s14
204d0c vmov.f32 s13, #1.000000e+00
204d10 vdiv.f32 s12, s13, s14
204d16 movs r2, #0
204d18 str r2, [r4, #0x14]
204d1a vldr s5, [r4, #0x30]
204d1e vldr s9, [r4, #0x48]
204d22 vldr s8, [r4, #0x34]
204d26 vldr s10, [r4, #0x4c]
204d2a vsub.f32 s12, s13, s12
204d2e vsub.f32 s14, s13, s12
204d32 vmul.f32 s11, s11, s14
204d36 vmul.f32 s15, s15, s14
204d3a vmul.f32 s13, s7, s14
204d3e vmul.f32 s14, s6, s14
204d42 vfma.f32 s11, s12, s5
204d46 vfma.f32 s13, s12, s8
204d4a vfma.f32 s15, s12, s9
204d4e vfma.f32 s14, s12, s10
204d52 vstr s11, [r4, #0x30]
204d56 vstr s11, [r4, #0x38]
204d5a vstr s11, [r4, #0x28]
204d5e vstr s15, [r4, #0x48]
204d62 vstr s13, [r4, #0x34]
204d66 vstr s13, [r4, #0x3c]
204d6a vstr s13, [r4, #0x2c]
204d6e vstr s14, [r4, #0x4c]
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        a = int(address, 16)
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == operation, f"{a:#x}: {operation}")
    check_host_arithmetic()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 ANF startup counters, rounded weights, state copies and phase boundary.")


if __name__ == "__main__":
    main()
