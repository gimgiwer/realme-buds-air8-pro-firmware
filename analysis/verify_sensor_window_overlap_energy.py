#!/usr/bin/env python3
"""Verify exact stored half-window overlap-energy sums for all selector cases."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

# N, H, exponent flag, file offset, return entry, integer min/max phase sums.
CASES = (
    (128, 60, 0, 0x1FB1EE, 0x4D1DC4, 1073641936, 1073706068),
    (128, 64, 0, 0x1FAE68, 0x4D1D52, 1073647648, 1073707648),
    (256, 60, 1, 0x1FB270, 0x4D1E30, 2147374089, 2147534594),
    (256, 64, 1, 0x1FAEEA, 0x4D1DE0, 2147281411, 2147391860),
    (256, 120, 0, 0x1FB270, 0x4D1E10, 1073676289, 1073774057),
    (256, 128, 0, 0x1FAEEA, 0x4D1E20, 1073605122, 1073711236),
    (256, 160, 0, 0x1FB372, 0x4D1D98, 1073637058, 1073708521),
    (512, 120, 1, 0x1FB474, 0x4D1DF0, 2147374089, 2147534594),
    (512, 128, 1, 0x1FAFEC, 0x4D1D72, 2147207950, 2147327543),
    (512, 240, 0, 0x1FB474, 0x4D1E00, 1073676289, 1073776145),
    (512, 256, 0, 0x1FAFEC, 0x4D1DB4, 1073596905, 1073676289),
)
OPS = """
4c8908 ldr r1, [r4, #0x18]
4c890a ldr r0, [r4, #0x40]
4c8916 bl #0x4d1d2c
4c8926 lsl.w r3, r1, r3
4c8936 vsqrt.f32 s0, s0
4c893c vdiv.f32 s0, s2, s0
4c8940 vldr s2, [pc, #0x270]
4c8948 ldr r7, [r4, #0x50]
4c894a add r2, r3
4c8950 vldr s4, [r2]
4c8956 vstr s4, [r2]
4c8968 add.w r7, r2, r2, lsr #31
4c896c add.w r7, r1, r7, asr #1
4c8970 cmp r5, r7
4c8972 bhs #0x4c8948
4c8974 ldrsh.w r2, [r0, r5, lsl #1]
4c8982 vmul.f32 s4, s4, s2
4c8986 vmul.f32 s4, s4, s0
4d1d2e cmp.w r0, #0x200
4d1d34 beq #0x4d1d60
4d1d38 cmp.w r0, #0x100
4d1d3c beq #0x4d1d80
4d1d3e cmp r3, #0x80
4d1d40 bne.w #0x4d1e40
4d1d44 cmp.w ip, #0x3c
4d1d48 beq #0x4d1dc4
4d1d4a cmp.w ip, #0x40
4d1d4e bne.w #0x4d1e50
4d1d60 cmp.w ip, #0xef
4d1d64 bgt #0x4d1da8
4d1d66 cmp.w ip, #0x78
4d1d6a beq #0x4d1df0
4d1d6c cmp.w ip, #0x80
4d1d70 bne #0x4d1e68
4d1d80 cmp.w ip, #0x77
4d1d84 ble #0x4d1dd4
4d1d86 cmp.w ip, #0x78
4d1d8a beq #0x4d1e10
4d1d8c cmp.w ip, #0x80
4d1d90 beq #0x4d1e20
4d1d92 cmp.w ip, #0xa0
4d1d96 bne #0x4d1e80
4d1da8 cmp.w ip, #0xf0
4d1dac beq #0x4d1e00
4d1dae cmp.w ip, #0x100
4d1db2 bne #0x4d1e68
4d1dd4 cmp.w ip, #0x3c
4d1dd8 beq #0x4d1e30
4d1dda cmp.w ip, #0x40
4d1dde bne #0x4d1e80
"""


def file_offset(va):
    return va - 0x004C0000 + 0x1E780C


def sums_by_phase(w, h):
    # Accumulate by residue independently of the direct-sum expression in the report.
    result = [0] * h
    for i, q in enumerate(w):
        result[i % h] += q*q
    return result


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        v, expected = line.split(maxsplit=1)
        va = int(v, 16)
        ofs = file_offset(va)
        ins = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (v, ins.mnemonic, ins.op_str)

    phase = {}
    seen = set()
    for n, h, flag, offset, ret, lo, hi in CASES:
        ofs = file_offset(ret)
        ins = list(md.disasm(image[ofs:ofs + 14], ret))
        va = 0x202E0140 + offset - 0x1FA36C
        expected = (
            ("movw", f"r0, #0x{va & 65535:x}"),
            ("movt", f"r0, #0x{va >> 16:x}"),
            ("movs", f"r1, #{flag}"),
            ("str", "r1, [r2]"),
            ("pop", "{r7, pc}"),
        )
        assert tuple((i.mnemonic, i.op_str) for i in ins) == expected
        q = unpack_from(f"<{n//2+1}h", image, offset)
        assert q[0] == 0 and q[-1] == 32767
        w = [q[min(i, n-i)] for i in range(n)]
        s = sums_by_phase(w, h)
        assert min(s) == lo and max(s) == hi
        assert sum(s) == sum(v*v for v in w)
        phase[n, h] = (flag, w, s)
        seen.add(offset)
    assert len(phase) == 11 and len(seen) == 7

    for n, h in ((256, 60), (256, 64), (512, 120), (512, 128)):
        flag, w, a = phase[n, h]
        flag2, w2, b = phase[n, h*2]
        assert flag == 1 and flag2 == 0 and w == w2
        for r in range(h):
            assert Fraction(a[r], 1 << 31) == (
                Fraction(b[r], 1 << 30) + Fraction(b[r+h], 1 << 30)
            )/2

    flag, w, s = phase[256, 120]
    assert flag == 0
    assert (s.index(min(s)), s.index(max(s))) == (0, 39)
    for r, q, total in (
        (0, [0, 32767, 0], 1073676289),
        (16, [0, 32767], 1073676289),
        (17, [495, 32764], 1073724721),
        (39, [11156, 30811], 1073774057),
        (68, [23170, 23170], 1073697800),
        (119, [32764, 495], 1073724721),
    ):
        assert w[r::120] == q and s[r] == total
    assert sum(s) == 128847870171


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor window overlap energy verification failed: {error}\n")
    print("ok: 11 selector returns, exact Q15 phase extrema and four half-hop identities")


if __name__ == "__main__":
    main()
