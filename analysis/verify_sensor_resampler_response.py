#!/usr/bin/env python3
"""Check the ideal response of four stored sensor resampler section sets."""
from argparse import ArgumentParser
from cmath import exp, sqrt
from hashlib import sha256
from math import isclose, log10, pi, sin
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

PRESETS = (
    (2, 16000, 0x1FB748, 4),
    (3, 48000, 0x1FB934, 5),
    (4, 48000, 0x1FBB20, 5),
    (6, 48000, 0x1FBD0C, 5),
)
# Fundamental hold/cascade, lower image hold/cascade, then image relative to output tone.
EXPECTED = (
    (-0.68769308, -0.00757883, -8.34320679, -60.63475747, -68.28269234),
    (-0.81264966, 0.00593103, -9.54242509, -70.04930547, -78.78501193),
    (-0.85621429, 0.00512903, -9.94627915, -79.84160502, -88.93679890),
    (-0.88727834, 0.00774270, -10.23011818, -65.54946945, -74.90005198),
)
OPS = """
5575f4 movw r3, #0x151c
5575fa mov.w r0, #0x3e80
5575fe movt r3, #0x202e
557608 bl #0x55745c
557610 movs r1, #2
557618 movw r3, #0x18f4
55761e movw r0, #0xbb80
557622 movt r3, #0x202e
55762c bl #0x55745c
557634 movs r1, #4
557640 movw r3, #0x1ae0
557646 movw r0, #0xbb80
55764a movt r3, #0x202e
557654 bl #0x55745c
55765c movs r1, #6
55768c movw r3, #0x1708
557690 movw r0, #0xbb80
557694 movt r3, #0x202e
55769e bl #0x55745c
5576a6 movs r1, #3
55771a strd r1, r0, [r4, #0x10]
557720 str r2, [r4, #0x18]
5574f4 bl #0x54aaac
54aac6 ldr r0, [r1]
54aac8 vldr s2, [pc, #0x22c]
54aad0 vldr s0, [r1, #4]
54aad6 vmul.f32 s0, s0, s2
54aada bl #0x54f0a4
54aae2 vstr s0, [r8, #0x14]
54ab12 ldr r1, [r7, #8]
54abdc vldmia r6, {s3, s4}
54abe0 vldmia r0, {s0, s1, s2}
54ac06 str.w r0, [r2, fp]
54ac0e str r0, [r1, #4]
54ac12 adds r6, #0x18
54ac14 str r0, [r1, #8]
54ac1e vneg.f32 s0, s0
54ac26 vstr s0, [r1, #0xc]
54ac2e vneg.f32 s0, s0
54ac32 vstr s0, [r1, #0x10]
54ac36 ldr r0, [r7]
54ac38 cmp r4, r0
54ac3c ldrb r3, [r6, #-0x4]
54ac40 cmp r3, #1
54ac42 beq #0x54abd8
4d21ba mul sb, r4, ip
4d21cc mul r8, ip, r6
4d227a add.w sl, sl, #2
4d279e mul r2, ip, r0
4d27aa b.w #0x54b0ec
4d2900 bl #0x54b0ec
4d290c blt.w #0x4d2b3c
4d2910 mul r8, r5, ip
4d2942 add r6, r0
4d2946 add r5, lr
"""
LAYOUT = ((0x004C0000, 0x1E780C), (0x00540000, 0x1C8EA0))


def file_offset(va):
    base, start = next((base, start) for base, start in reversed(LAYOUT) if va >= base)
    return va - base + start


def cascade(omega, rows):
    z = exp(-1j*omega)
    h = complex(1)
    for a1, a2, b0, b1, b2 in rows:
        h *= (b0 + b1*z + b2*z*z)/(1 + a1*z + a2*z*z)
    return h


def hold(omega, f):
    z = exp(-1j*omega)
    return sum(z**i for i in range(f))/f


def db(magnitude):
    return 20*log10(abs(magnitude))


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

    for (f, fs, offset, count), expected in zip(PRESETS, EXPECTED, strict=True):
        assert unpack_from("<3I", image, offset) == (0, 0, count)
        rows = []
        for j in range(count):
            at = offset + 12 + 24*j
            assert image[at] == 1
            rows.append(unpack_from("<5f", image, at + 4))
        for a1, a2, *_ in rows:
            radical = sqrt(a1*a1 - 4*a2)
            assert all(abs((-a1 + sign*radical)/2) < 1 for sign in (-1, 1))
        fin = fs/f
        w0, wi = (2*pi*freq/fs for freq in (fin/4, 3*fin/4))
        h0, hi = cascade(w0, rows), cascade(wi, rows)
        r0, ri = hold(w0, f), hold(wi, f)
        for w, r in ((w0, r0), (wi, ri)):
            assert isclose(abs(r), abs(sin(f*w/2)/(f*sin(w/2))), abs_tol=1e-14)
        assert hold(0, f) == 1
        assert abs(hold(2*pi/f, f)) < 1e-14
        assert abs(db(cascade(0, rows))) < 0.01
        values = db(r0), db(h0), db(ri), db(hi), db((ri*hi)/(r0*h0))
        assert all(isclose(v, q, rel_tol=0, abs_tol=5e-7)
                   for v, q in zip(values, expected, strict=True))
        if f == 2:
            # The earlier analyzed decimator uses a 32 kHz input axis and no hold.
            dc = cascade(0, rows)
            rel = tuple(round(db(cascade(2*pi*freq/32000, rows)/dc), 2)
                        for freq in (4000, 8000, 10000))
            assert rel == (0.0, -28.74, -63.06)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor resampler response verification failed: {error}\n")
    print("ok: 19 active sections, normalized hold, nominal image and separate reduction case")


if __name__ == "__main__":
    main()
