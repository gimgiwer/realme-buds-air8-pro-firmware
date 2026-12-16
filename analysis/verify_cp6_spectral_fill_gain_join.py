#!/usr/bin/env python3
"""Verify the CP6 same-buffer fill→gain join and finite host controls."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp6_spectral_neighborhood_fill import (
    DIGEST,
    VIEW,
    bits,
    f32,
    replay,
    require,
)

RAM2_VIEW = 0x002B5680 - 0x007108
OPS = """
200f1c ldr r3, [sp, #0x80]
200f1e cbnz r3, #0x200f46
200f40 mov r1, r8
200f42 bl #0x206b0c
200f46 ldr r3, [r4, #0x10]
200f48 ldr r2, [sp, #0x64]
200f4a ldr r1, [r5, #0x4c]
200f4c mov r0, r8
200f4e bl #0x206c04
206b0e push.w {r4, r5, r6, r7, r8, sb, sl, lr}
206b1e mov r5, r1
206b2a mov r8, r3
206bd6 add.w r3, r5, r3, lsl #2
206bdc vstr s15, [r3]
206be6 pop.w {r4, r5, r6, r7, r8, sb, sl, pc}
206c04 add r2, r3
206c06 vmov s15, r2
206c0a vmov.f32 s1, #2.800000e+01
206c0e vcvt.f32.s32 s15, s15
206c14 mov r5, r1
206c16 vmov.f32 s0, #1.000000e+01
206c1a vdiv.f32 s1, s15, s1
206c1e mov r4, r0
206c20 bl #0x2ba0ec
206c24 asrs r1, r5, #2
206c28 ble #0x206c66
206c2a add.w r0, r4, #0x10
206c2e vldr s12, [r0, #-0x10]
206c32 vldr s13, [r0, #-0xc]
206c36 vldr s14, [r0, #-8]
206c3a vldr s15, [r0, #-4]
206c3e vmul.f32 s12, s12, s0
206c42 vmul.f32 s13, s13, s0
206c46 vmul.f32 s14, s14, s0
206c4a vmul.f32 s15, s15, s0
206c4e subs r1, #1
206c50 add.w r0, r0, #0x10
206c54 vstr s12, [r0, #-0x20]
206c58 vstr s13, [r0, #-0x1c]
206c5c vstr s14, [r0, #-0x18]
206c60 vstr s15, [r0, #-0x14]
206c64 bne #0x206c2e
206c66 pop {r3, r4, r5, pc}
2ba0fa bl #0x2ba22c
2ba230 vmov r4, s1
2ba234 bics r7, r4, #0x80000000
2ba23c beq.w #0x2ba45c
2ba240 vmov r5, s0
2ba266 vmov r6, s1
2ba278 cmp.w r7, #0x3f800000
2ba27c beq.w #0x2ba4b4
2ba280 cmp.w r6, #0x40000000
2ba284 beq.w #0x2ba51e
2ba45c vmov.f32 s0, #1.000000e+00
2ba4b4 cmp r6, #0
2ba4b6 blt #0x2ba4ce
2ba4b8 vmov s0, r5
2ba4ce vmov.f32 s15, #1.000000e+00
2ba4d2 vmov s14, r5
2ba4d6 vdiv.f32 s0, s15, s14
2ba51e vmov s15, r5
2ba522 vmul.f32 s0, s15, s15
"""
CASES = (
    (220, 220, 219, 49, 0, 1, -20, -8, ((9, .75), (215, -.5)), 208, (205, 2, 208),
     "35de80cbdfc218470f6db82051718e2c550a9cfb6fc0f1f9fc1341c3477e13a0"),
    (240, 240, 237, 50, -123, 9, 16, 12, ((22, -.875), (233, .5)), 218, (214, 1, 218),
     "e5d0e5ec91d5c13d230694afb51e6a4178078087a48f6ea6563524e50680f724"),
    (240, 220, 240, 49, 10499, 7, 67, -11, ((12, .25), (219, .125), (224, -.375), (239, .25)),
     209, (209, 0, 209), "1422f5cb24d347337159f25752434c0c8e7ceee1db982e0a08cb3646f34a478e"),
)


def verify_static(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, expected = line.split(" ", 1)
        pc = int(p, 16)
        off = pc - (RAM2_VIEW if pc >= 0x002B5680 else VIEW)
        i = next(md.disasm(data[off:off + 4], pc, count=1), None)
        require(i and f"{i.mnemonic} {i.op_str}" == expected, f"instruction {p}")


def power(a, b):
    # The joined fixture admits only the directly witnessed special exponents.
    v = (a + b) & 0xFFFFFFFF
    if v & 0x80000000:
        v -= 0x100000000
    e = f32(f32(v) / 28)
    return {-1: f32(1 / 10), 0: 1.0, 1: 10.0, 2: f32(10 * 10)}[e]


def scale(x, n, g):
    return [f32(v * g) if i < n else v for i, v in enumerate(x)]


def changed(a, b):
    return sum(bits(x) != bits(y) for x, y in zip(a, b, strict=True))


def verify_host():
    require(tuple(map(bits, (power(-20, -8), power(4, -4), power(16, 12), power(67, -11)))) ==
            (0x3DCCCCCD, 0x3F800000, 0x41200000, 0x42C80000), "four simple gains")
    for n, F, S, selector, state, q, a, b, blockers, count, contrasts, digest in CASES:
        x = [-0.0 if i % 7 == 0 else 0.0 for i in range(n)]
        for p, v in blockers:
            x[p] = v
        g = power(a, b)
        prefix = S & ~3
        idx, z, _ = replay(x[:F], selector, state, q)
        z += x[F:]
        out = scale(z, prefix, g)
        require(len(idx) == count and not changed(out[prefix:], z[prefix:]), f"nominal prefix {n}/{S}")
        require(sha256(pack(f"<{n}f", *out)).hexdigest() == digest, f"joined block {n}/{S}")
        early = scale(x, prefix, g)
        _, reversed_order, _ = replay(early[:F], selector, state, q)
        reversed_order += early[F:]
        require((changed(out, reversed_order), changed(out, scale(z, S, g)), changed(out, early)) ==
                contrasts, f"wrong order, tail write and bypass contrast {n}/{S}")
        if (n, S) == (220, 219):
            require(tuple(map(bits, (z[6], out[6], z[217], out[217]))) ==
                    (0xBE600000, 0xBCB33333, 0x3E600000, 0x3E600000), "filled indices across prefix")
        if (n, S) == (240, 240):
            require(bits(x[239]) == 0x3E800000 and bits(out[239]) == 0x41C80000,
                    "gain-only position beyond fill boundary")
    print("Verified same-buffer CP6 fill/gain join, separate counts, and three full finite spectra.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify_static(parser.parse_args().unpacked.read_bytes())
        verify_host()
    except (OSError, ValueError, KeyError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
