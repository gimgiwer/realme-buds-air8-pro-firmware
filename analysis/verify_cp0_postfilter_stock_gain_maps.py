#!/usr/bin/env python3
"""Verify directly used CP0 stock post-filter fields and finite host arithmetic."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_ram2_pcm_log_exp import bits_of, f32

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200000 - 0x01D128
OPS = """
002071c4 cmp r2, #0xd0
002071c8 mov r4, r0
002071cc adds r0, #8
002071ce bl #0x2b3014
00207214 ldr.w r0, [r4, #0xf0]
00207218 add.w r1, r4, #0x6c
00207220 b.w #0x2068bc
002068c2 movs r2, #0x6c
002068ca ldr r0, [r0, #0x64]
002068cc bl #0x2b3014
002068d2 vmov.f32 s16, #2.000000e+01
002068d6 add.w r6, r5, #0x44
002068da ldr r3, [r5, #0x64]
002068dc add.w r3, r3, r4, lsl #2
002068e0 vldr s1, [r3, #0x1c]
002068e4 vmov.f32 s0, #1.000000e+01
002068e8 vdiv.f32 s1, s1, s16
002068ec bl #0x2081d4
002068f0 ldr r3, [r5, #0x64]
002068f2 add.w r3, r3, r4, lsl #2
002068f6 adds r4, #1
002068fc vstmia r6!, {s15}
00206900 vldr s1, [r3, #0x2c]
00206904 vmov.f32 s0, #1.000000e+01
00206908 vdiv.f32 s1, s1, s16
0020690c bl #0x2081d4
00206910 cmp r4, #4
00206912 vstr s0, [r6, #0xc]
00206916 bne #0x2068da
00206918 ldr r0, [r5, #0x64]
0020691a ldr r3, [r5, #0x2c]
0020691c ldr r1, [r5]
0020691e adds r0, #4
00206922 bl #0x2065d8
00206968 ldr r2, [r0, #0x64]
0020696e ldr r3, [r2]
00206972 cmp r3, #0
00206974 beq.w #0x207036
002065d8 vldr s15, [r2, #4]
002065dc ldr r2, [r2, #0x64]
002065e2 subs r4, r1, #1
002065e4 vldr s10, [r2, #0x48]
002065e8 vldr s12, [r2, #0x50]
002065ec vldr s9, [r2, #0x40]
002065f0 vldr s5, [r2, #0x3c]
002065f4 vldr s6, [r2, #0x4c]
002065f8 vldr s7, [r2, #0x44]
002065fc lsls r2, r4, #1
0020660a vmov.f32 s8, #5.000000e-01
0020660e vdiv.f32 s14, s13, s15
00206614 vdiv.f32 s15, s12, s14
00206618 vdiv.f32 s12, s9, s14
0020661c vdiv.f32 s9, s7, s14
00206620 vdiv.f32 s11, s10, s14
00206624 vdiv.f32 s10, s5, s14
00206628 vdiv.f32 s13, s6, s14
00206630 vmul.f32 s11, s11, s8
00206640 vmul.f32 s14, s13, s8
00206656 vmul.f32 s15, s15, s8
0020669e ldr r7, [r0]
002066ac vldr s13, [r0]
002066ba vldr s14, [r0, #4]
002066e8 add.w ip, r0, #4
002066ee add.w r6, r0, #0xc
00206728 vldmia ip!, {s13}
0020673a vldr s14, [ip]
00206748 vdiv.f32 s12, s14, s15
00206766 cmp r6, ip
0020677a ldr r1, [r0, #0xc]
"""


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def curve(g, c, h, count):
    y = [None] * count
    for i in range(c[0] - h[0] + 1):
        y[i] = g[0]
    for j in range(3):
        length = 2 * h[j]
        first = c[j] - h[j] + int(j > 0)
        step = f32(f32(g[j + 1] - g[j]) / (length - 1))
        for i in range(length):
            y[first + i] = f32(step * i + g[j])
        start = c[j] + h[j]
        end = c[j + 1] - h[j + 1] if j < 2 else count - 1
        for i in range(start, end + 1):
            y[i] = g[j + 1]
    require(all(v is not None for v in y), "ordinary ordered curve covers its output")
    return y


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        off = addr - VIEW
        ins = next(md.disasm(d[off : off + 4], addr, count=1), None)
        require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")

    base = 0x00A3CC
    baseram = 0x200B0200 - 0x0020B0
    require(unpack_from("<3I", d, 0x00A394) == (base + baseram, 208, 0x042200),
            "ordinary stock parameter directory tuple")
    callback_table, module_id = unpack_from("<2I", d, 0x206D24)
    require((callback_table, module_id) == (0x2001E410, 0x042200), "existing owning descriptor")
    cbfile = 0x042180 + callback_table - 0x20010300
    require(unpack_from("<I", d, cbfile + 8)[0] == 0x002071C5, "ordinary CP setter")
    p = base + (0x6C - 8)
    require(p == 0x00A430, "copied post-filter subrecord origin")
    require(unpack_from("<I", d, p)[0] == 0, "stock local gate")
    gains = tuple(Fraction(v) for v in unpack_from("<4f", d, p + 4))
    require(tuple(map(bits_of, gains)) == (0x3F733333, 0x3F800000, 0x3FC00000, 0x3F99999A),
            "separate setup gain vector")
    cap = unpack_from("<4f", d, p + 0x1C)
    num = unpack_from("<4f", d, p + 0x2C)
    require(cap == (-45.0,) * 4 and num == (-120.0,) * 4, "stock cap and numerator operands")
    require(p + 0x1C == 0x00A44C and p + 0x3C == 0x00A46C, "adjacent proven fields, not guessed shifts")
    centers = unpack_from("<3f", d, p + 0x3C)
    widths = unpack_from("<3f", d, p + 0x48)
    require(centers == (500.0, 2200.0, 3200.0) and widths == (200.0, 500.0, 1000.0),
            "stock centers and widths")

    # Finite host fixture, uses the documented setup geometry but no live measurement.
    count = 257
    spacing = f32(Fraction(16000, 2 * (count - 1)))
    c = tuple(min(count - 1, int(f32(Fraction(v) / spacing))) for v in centers)
    h = tuple(int(f32(f32(Fraction(v) / spacing) / 2)) for v in widths)
    require(spacing == Fraction(125, 4) and c == (16, 70, 102) and h == (3, 8, 16), "setup bin rounding")
    y = curve(gains, c, h, count)
    samples = (0, 14, 18, 70, 78, 102, 118, 256)
    require(tuple(bits_of(y[i]) for i in samples) == (
        0x3F733333, 0x3F75C28F, 0x3F800000, 0x3F9DDDDE, 0x3FC00000, 0x3FAD6B5B, 0x3F99999A, 0x3F99999A),
        "stock setup curve reference at selected bins")
    print("76 promoted stock post-filter bytes; setup centers (16,70,102), half-widths (3,8,16).")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
