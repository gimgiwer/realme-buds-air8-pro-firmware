#!/usr/bin/env python3
"""Verify four independently read local beamformer fields and synthetic arithmetic."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_ram2_pcm_log_exp import bits_of, exp_model, f32, log_model

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200000 - 0x01D128
OPS = """
002056f4 mov r4, r0
002056f6 movs r2, #0x64
002056f8 ldr r0, [r0, #8]
002056fa mov r5, r1
002056fc bl #0x2b3014
00205704 ldr r0, [r4, #0xc]
00205706 adds r1, r5, #4
00205708 bl #0x204418
0020570e ldr r0, [r4, #0x10]
00205710 add.w r1, r5, #0x20
00205714 bl #0x204ac0
0020571a ldr r0, [r4, #0x14]
0020571c add.w r1, r5, #0x4c
00205724 b.w #0x2052e4
00205758 ldr r3, [r0, #8]
0020575e ldr r3, [r3]
00205766 cbnz r3, #0x205784
0020576e bl #0x2b3014
00204430 vmov.f32 s0, #1.000000e+01
00204436 bl #0x2081d0
0020443a vldr s14, [r6, #0xc]
0020443e vmul.f32 s0, s0, s14
00204442 vmov.f32 s15, #2.000000e+01
00204446 vdiv.f32 s0, s0, s15
0020444a bl #0x2081cc
00204452 vstr s15, [r5, #0x18]
00204456 vmov.f32 s0, #1.000000e+01
0020445a bl #0x2081d0
0020445e ldr r3, [r5, #4]
00204460 vldr s14, [r3, #0xc]
00204464 vmul.f32 s0, s0, s14
00204468 vmov.f32 s15, #1.000000e+01
0020446c vdiv.f32 s0, s0, s15
00204470 bl #0x2081cc
00204482 vldr s15, [pc, #0x6c]
00204486 vmul.f32 s0, s0, s15
00204ad2 mov r1, r5
00204ad4 movs r2, #0x2c
00204ad8 ldr r0, [r4, #0x50]
00204ada bl #0x2b3014
00204b54 ldr r3, [r0, #0x50]
00204b5a vldr s17, [r3, #4]
00204b5e ldr r3, [r3]
00204b62 cmp r3, #0
00204b64 beq.w #0x205136
00204d78 ldr r2, [r4, #0x58]
00204d7a vmov.f32 s0, s17
00204d84 bl #0x203024
00203028 vmov.f32 s8, #1.000000e+00
0020302c vsub.f32 s8, s8, s0
00203044 vldr s7, [r2]
00203048 vmul.f32 s14, s15, s11
0020304c vmul.f32 s12, s11, s11
0020306c vfma.f32 s12, s9, s9
00203080 vmul.f32 s12, s12, s8
00203084 vmul.f32 s13, s13, s8
00203088 vmul.f32 s15, s15, s8
0020308c vmul.f32 s14, s14, s8
00203090 vfma.f32 s12, s7, s0
00203094 vfma.f32 s13, s9, s0
00203098 vfma.f32 s14, s0, s10
0020309c vfma.f32 s15, s0, s11
002030a0 vstr s12, [r2, #-0x10]
002052f6 movs r2, #0x18
002052f8 ldr r0, [r0, #0xc]
002052fa bl #0x2b3014
002052fe vldr s15, [r4, #0xc]
0020530a vldr s16, [r4, #8]
00205312 vcvt.f32.s32 s15, s15
00205316 vmul.f32 s15, s15, s14
0020531a vdiv.f32 s0, s15, s0
0020531e bl #0x2081f4
00205324 vldr s15, [pc, #0x90]
00205328 vmul.f32 s16, s16, s0
0020532c vdiv.f32 s17, s16, s15
00205340 vmov s15, r5
00205344 vcvt.f32.s32 s16, s15
0020534a vmul.f32 s16, s16, s20
00205350 vmul.f32 s16, s16, s19
00205354 vmul.f32 s16, s16, s18
00205358 vmul.f32 s16, s16, s17
00205360 bl #0x2081f4
"""


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def phase_inputs(scale, d):
    _, _, divisor, mul1, mul2, mul3 = [Fraction(x) for x in unpack_from("<6f", d, 0x0224D8)]
    # Angle is exactly zero in both compared ordinary parameter records.
    factor = f32(f32(scale * 1) / divisor)
    t = []
    for i in (0, 1, 32, 159):
        v = f32(f32(Fraction(i)) * mul1)
        v = f32(v * mul2)
        v = f32(v * mul3)
        t.append(bits_of(f32(v * factor)))
    return bits_of(factor), tuple(t)


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        off = addr - VIEW
        ins = next(md.disasm(d[off : off + 4], addr, count=1), None)
        require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")

    baseram = 0x200B0200 - 0x0020B0
    require(unpack_from("<3I", d, 0x00A388) == (0x00A08C + baseram, 100, 0x031100),
            "ordinary stock parameter directory tuple")
    callback_table, module_id = unpack_from("<2I", d, 0x206D0C)
    require((callback_table, module_id) == (0x2001E0CC, 0x031100), "existing BF descriptor")
    cbfile = 0x042180 + callback_table - 0x20010300
    require(unpack_from("<I", d, cbfile + 8)[0] == 0x002056F1, "ordinary CP setter")
    for off, expected in ((0x00A08C, 1), (0x00A09C, 0xC2200000), (0x00A0B0, 0x3F733333),
                          (0x00A0E0, 0x3C9930BE), (0x00A0E4, 0)):
        require(unpack_from("<I", d, off)[0] == expected, f"stock directly used word {off:#x}")

    level = Fraction(unpack_from("<f", d, 0x00A09C)[0])
    product = f32(log_model(Fraction(10)) * level)
    a, e = (exp_model(f32(product / divisor)) for divisor in (20, 10))
    require((bits_of(a), bits_of(f32(e * 65536))) == (0x3C23D70A, 0x40D1B716), "stock finite thresholds")

    alpha = Fraction(unpack_from("<f", d, 0x00A0B0)[0])
    new_weight = f32(1 - alpha)
    require(bits_of(new_weight) == 0x3D4CCCD0, "observed retention complement")
    first = f32(Fraction(1, 4) * alpha + f32(Fraction(4) * new_weight))
    require(bits_of(first) == 0x3EE00002, "finite power EMA control")

    for off, factor, args in (
        (0x022568, 0x386547CD, (0, 0x3C2FDB1E, 0x3EAFDB1E, 0x3FDA722F)),
        (0x00A0E0, 0x3864AB47, (0, 0x3C2F6311, 0x3EAF6311, 0x3FD9DD0F)),
    ):
        scale = Fraction(unpack_from("<f", d, off)[0])
        require(phase_inputs(scale, d) == (factor, args), f"finite phase inputs {off:#x}")
    print("20 promoted stock BF bytes: gate, level map, retention, and finite phase scale/angle.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
