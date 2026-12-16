#!/usr/bin/env python3
"""Check the CP0 reference-scratch reuse and fused-power arithmetic."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128

OPS = """
206942 strd r2, r1, [sp, #0x10]
206946 str r3, [sp, #0xc]
206988 vdiv.f32 s18, s14, s15
206990 ldr r1, [r0, #0x1c]
2069c4 vstmia r6!, {s0}
206c4c bl #0x2065d8
206c50 ldr r0, [r5, #0x24]
206c52 cmp.w sb, #0
206c56 beq #0x206cb6
206c58 ldr r7, [sp, #0x10]
206c5a ldr r2, [sp, #0xc]
206c5c ldrd r1, r6, [r5, #0x1c]
206c60 vmov.f32 s13, #1.000000e+00
206c64 mov r3, r7
206c66 mov r4, r0
206c68 add.w lr, r7, sb, lsl #3
206c6c vldr s15, [r3, #4]
206c70 vldr s14, [r3]
206c74 vmul.f32 s15, s15, s15
206c78 adds r3, #8
206c7a vfma.f32 s15, s14, s14
206c7e cmp lr, r3
206c80 vmul.f32 s15, s18, s15
206c84 vmul.f32 s15, s15, s18
206c88 vstr s15, [r1]
206c8c vldr s14, [r2]
206c90 vmul.f32 s14, s14, s14
206c94 vmul.f32 s14, s14, s15
206c98 vstmia r6!, {s14}
206c9c vldmia r2!, {s15}
206ca0 vldmia r1!, {s14}
206ca4 vsub.f32 s15, s13, s15
206ca8 vmul.f32 s15, s15, s15
206cac vmul.f32 s15, s14, s15
206cb0 vstmia r4!, {s15}
206cb4 bne #0x206c6c
206cbe ldr r1, [r5, #0x10]
206cc0 bl #0x20e220
206ccc ldr r1, [r5, #0xc]
206cce ldr r0, [r5, #0x20]
206cd0 bl #0x20e220
206d18 cmp r1, #0x51
206d1a it ge
206d1c movge r1, #0x51
206d1e cmp.w sb, #5
206d22 ble.w #0x20709c
206d26 ldr r3, [r5, #0x24]
206d2c ldr r2, [r5, #0x1c]
206d2e add.w r1, r3, r1, lsl #2
206d36 adds r3, #0x14
206d38 adds r2, #0x14
206d3a vldmia r3!, {s12}
206d3e vldmia r2!, {s13}
206d42 cmp r1, r3
206d44 vadd.f32 s14, s14, s12
206d48 vadd.f32 s15, s15, s13
206d4c bne #0x206d3a
206d5a ldr r1, [r5, #0x64]
206d4e vldr s13, [pc, #0xac]
206d52 vadd.f32 s15, s15, s13
206d56 vdiv.f32 s11, s14, s15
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
        # The conditional move inherits the conditional mnemonic from IT.
        if a == 0x00206D1C:
            return tuple(md.disasm(image[p - 2:p + 2], a - 2))[1]
        return next(md.disasm(image[p:p + 4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}" if i else "undecodable"
        need(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    a = 0x00206D4E
    m = ins(a).operands[1]
    need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, "PC-relative aggregate epsilon")
    p = ((a + 4) & ~3) + m.mem.disp - CP0
    need(p == 0x023F24 and unpack_from("<I", image, p)[0] == 0x2EDBE6FF, "known aggregate epsilon")
    return from_bits(0x2EDBE6FF)


def examples(eps):
    n = 6
    q = f32(Q(1, n - 1))
    # Reference (3,4) has exact magnitude 5. Fused (1,2) has exact power 5.
    old = f32(5 * q)
    base = fma(1, 1, f32(2 * 2))
    power = f32(f32(base * q) * q)
    q2_first = f32(base * f32(q * q))
    mag = f32(f32(sqrt(float(base))) * q)
    mag2 = f32(mag * mag)
    m = f32(Q(3, 10))
    c = f32(1 - m)
    masked = f32(f32(m * m) * power)
    complement = f32(f32(c * c) * power)
    need(list(range(5, min(n, 81))) == [5], "single synthetic aggregate bin")
    joined = f32(complement / f32(power + eps))
    stale = f32(complement / f32(old + eps))
    for label, got, expected in (
        ("q", q, 0x3E4CCCCD),
        ("old reference bin", old, 0x3F800000),
        ("overwritten fused power bin", power, 0x3E4CCCCD),
        ("precompute q^2 contrast", q2_first, 0x3E4CCCCE),
        ("square rounded magnitude contrast", mag2, 0x3E4CCCCE),
        ("masked power", masked, 0x3C9374BD),
        ("complement power", complement, 0x3DC8B439),
        ("separate aggregate", joined, 0x3EFAE147),
        ("stale workspace contrast", stale, 0x3DC8B439),
    ):
        need(bits_of(got) == expected, label)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: overwritten CP0 reference workspace, two fused-power scales, and separate aggregate.")


if __name__ == "__main__":
    main()
