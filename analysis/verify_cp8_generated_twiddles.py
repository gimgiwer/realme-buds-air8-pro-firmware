#!/usr/bin/env python3
"""Verify the finite CP8 complex twiddle-generation path, without running firmware."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import floor
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
REGIONS = (
    (0x00200B80, 0x039888, 0x042168),  # CP8 instruction alias
    (0x002B9B20, 0x00B5A8, 0x019B88),  # Main RAM2 execution alias
    (0x0C073C6C, 0x05BC6C, 0x1C8E10),  # Main XIP before sensor
)
OPS = """
00207318 movs r1, #0
0020731a str r3, [sp]
0020731c ldr r0, [sp, #0xc]
0020731e add r3, sp, #0x20
00207320 bl #0x201680
002016ae mov sb, r1
002016b0 strd r0, r1, [r8]
002016b4 str.w r3, [r8, #0x108]
002016b8 ble #0x20178e
002016ba adr r7, #0x26c
002016bc ldrd r6, r7, [r7]
002016c0 bl #0x2bb9f8
002016c4 movs r5, #0
002016c6 str r4, [sp, #0xc]
002016c8 vmov d9, r0, r1
002016cc mov.w sl, #0
002016d0 mov r4, sb
002016d2 ldr.w fp, [pc, #0x264]
002016d6 b #0x2016e2
002016d8 ldr.w r3, [r8, #0x108]
002016dc ldr.w r4, [r8, #4]
002016e0 str r3, [sp, #0x48]
002016e2 mov r0, r5
002016e4 bl #0x2bb9f8
002016e8 adr r3, #0x244
002016ea ldrd r2, r3, [r3]
002016ee bl #0x2bbacc
002016f2 vmov r2, r3, d9
002016f6 bl #0x2bbd20
002016fa vmov d8, r0, r1
002016fe cbz r4, #0x201710
00201700 vmov r3, s17
00201704 add.w r3, r3, #-0x80000000
00201708 str r0, [sp]
0020170a str r3, [sp, #4]
0020170c vldr d8, [sp]
00201710 vmov.f32 s0, s16
00201714 vmov.f32 s1, s17
00201718 bl #0x2c05d0
0020171c mov r2, r6
0020171e vmov r0, r1, d0
00201722 mov r3, r7
00201724 bl #0x2bbacc
00201728 mov r2, sl
0020172a mov r3, fp
0020172c bl #0x2bb760
00201730 vmov d0, r0, r1
00201734 bl #0x209310
00201738 vmov r0, r1, d0
0020173c bl #0x2bc000
00201740 ldr r3, [sp, #0x48]
00201742 vmov.f32 s0, s16
00201746 vmov.f32 s1, s17
0020174a str.w r0, [r3, r5, lsl #3]
0020174e bl #0x209370
00201752 mov r2, r6
00201754 vmov r0, r1, d0
00201758 mov r3, r7
0020175a bl #0x2bbacc
0020175e mov r2, sl
00201760 mov r3, fp
00201762 bl #0x2bb760
00201766 vmov d0, r0, r1
0020176a bl #0x209310
0020176e ldr.w r3, [r8, #0x108]
00201772 lsl.w sb, r5, #3
00201776 vmov r0, r1, d0
0020177a add sb, r3
0020177c bl #0x2bc000
00201780 ldr r3, [sp, #0xc]
00201782 adds r5, #1
00201784 cmp r3, r5
00201786 str.w r0, [sb, #4]
0020178a bne #0x2016d8
00209310 push {r0}
00209312 ldr r0, [pc, #8]
00209314 mov ip, r0
00209316 pop {r0}
00209318 bx ip
00209370 push {r0}
00209372 ldr r0, [pc, #8]
00209374 mov ip, r0
00209376 pop {r0}
00209378 bx ip
002c05d0 vmov r0, r1, d0
002c05d4 ldr r2, [pc, #0x98]
002c05d6 bic r3, r1, #0x80000000
002c05da cmp r3, r2
002c05dc ble #0x2c0620
002c05de ldr r2, [pc, #0x94]
002c05e0 cmp r3, r2
002c05e2 push {lr}
002c05e4 sub sp, #0x14
002c05e6 ble #0x2c05fc
002c05fc mov r0, sp
002c05fe bl #0x2c0a88
002c0602 and r0, r0, #3
002c0606 cmp r0, #1
002c0608 beq #0x2c0628
002c060a cmp r0, #2
002c060c beq #0x2c0654
002c060e cbz r0, #0x2c0646
002c0610 movs r0, #1
002c0612 vldr d1, [sp, #8]
002c0616 vldr d0, [sp]
002c061a bl #0x2c08f8
002c061e b #0x2c05f6
002c0620 vldr d1, [pc, #0x44]
002c0624 b.w #0x2c0678
0c1b2e80 vmov r0, r1, d0
0c1b2e84 ldr r2, [pc, #0x98]
0c1b2e86 bic r3, r1, #0x80000000
0c1b2e8a cmp r3, r2
0c1b2e8c ble #0xc1b2ede
0c1b2e8e ldr r2, [pc, #0x94]
0c1b2e90 cmp r3, r2
0c1b2e92 push {lr}
0c1b2e94 sub sp, #0x14
0c1b2e96 ble #0xc1b2eac
0c1b2eac mov r0, sp
0c1b2eae bl #0xc1b5da0
0c1b2eb2 and r0, r0, #3
0c1b2eb6 cmp r0, #1
0c1b2eb8 beq #0xc1b2ee8
0c1b2eba cmp r0, #2
0c1b2ebc beq #0xc1b2f06
0c1b2ebe cbz r0, #0xc1b2ef6
0c1b2ec0 vldr d1, [sp, #8]
0c1b2ec4 vldr d0, [sp]
0c1b2ec8 bl #0xc1b63d0
0c1b2ecc vmov r2, r3, d0
0c1b2ed0 add.w r3, r3, #-0x80000000
0c1b2ed4 vmov s1, r3
0c1b2ed8 add sp, #0x14
0c1b2eda ldr pc, [sp], #4
0c1b2ede vldr d1, [pc, #0x38]
0c1b2ee2 movs r0, #0
0c1b2ee4 b.w #0xc1b6420
0c1b2d78 vmov r0, r1, d0
0c1b2d7c push {r3, r4, r5, r6, r7, lr}
0c1b2d7e ubfx r3, r1, #0x14, #0xb
0c1b2d82 mov r4, r1
0c1b2d84 vmov r6, s0
0c1b2d88 subw r5, r3, #0x3ff
0c1b2d8c cmp r5, #0x13
0c1b2d8e bgt #0xc1b2df2
0c1b2d90 cmp r5, #0
0c1b2d92 blt #0xc1b2dd2
0c1b2d94 ldr r7, [pc, #0xe0]
0c1b2d96 asrs r7, r5
0c1b2d98 and.w r3, r1, r7
0c1b2d9c orrs r3, r0
0c1b2d9e beq #0xc1b2dfc
0c1b2da0 adr r3, #0xcc
0c1b2da2 ldrd r2, r3, [r3]
0c1b2da6 bl #0xc1b5e60
0c1b2daa movs r2, #0
0c1b2dac movs r3, #0
0c1b2dae bl #0xc1b56e0
0c1b2db2 cbz r0, #0xc1b2dc8
0c1b2db4 cmp r4, #0
0c1b2db6 bge #0xc1b2dc2
0c1b2db8 mov.w r3, #0x100000
0c1b2dbc asr.w r5, r3, r5
0c1b2dc0 add r4, r5
0c1b2dc2 bic.w r4, r4, r7
0c1b2dc6 movs r6, #0
0c1b2dc8 mov r3, r4
0c1b2dca mov r2, r6
0c1b2dcc vmov d0, r2, r3
0c1b2de4 cmp r0, #0
0c1b2de6 beq #0xc1b2dc8
0c1b2de8 cmp r4, #0
0c1b2dea blt #0xc1b2e40
0c1b2dec movs r6, #0
0c1b2dee mov r4, r6
0c1b2df0 b #0xc1b2dc8
0c1b2e22 cmp r0, #0
0c1b2e24 beq #0xc1b2dc8
0c1b2e26 cmp r4, #0
0c1b2e28 blt #0xc1b2e52
0c1b2e2a bic.w r6, r6, r7
0c1b2e2e b #0xc1b2dc8
0c1b2e40 bic r3, r4, #0x80000000
0c1b2e44 ldr r2, [pc, #0x34]
0c1b2e46 orrs r3, r6
0c1b2e48 movs r6, #0
0c1b2e4a cmp r3, r6
0c1b2e4c it ne
0c1b2e4e mov r4, r2
0c1b2e50 b #0xc1b2dc8
0c1b2e52 cmp r5, #0x14
0c1b2e54 beq #0xc1b2e68
0c1b2e56 movs r3, #1
0c1b2e58 rsb.w r5, r5, #0x34
0c1b2e5c lsl.w r5, r3, r5
0c1b2e60 adds r6, r5, r6
0c1b2e62 it hs
0c1b2e64 adds r4, r4, r3
0c1b2e66 b #0xc1b2e2a
0c1b2e68 adds r4, #1
0c1b2e6a b #0xc1b2e2a
002bc016 lsl.w r3, r1, #0xb
002bc01a orr r3, r3, #0x80000000
002bc01e orr.w r3, r3, r0, lsr #21
002bc022 tst.w r1, #-0x80000000
002bc026 lsr.w r0, r3, r2
002bc02a it ne
002bc02c rsbs r0, r0, #0
002bc02e bx lr
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def off(addr):
    for base, start, end in REGIONS:
        p = addr - base + start
        if start <= p < end:
            return p
    raise ValueError(f"Instruction address outside verified layouts: {addr:#010x}")


def f64_bits(x):
    return unpack("<Q", pack("<d", x))[0]


def sign_flip(x):
    return unpack("<d", pack("<Q", f64_bits(x) ^ (1 << 63)))[0]


def host_model(k, scale, bias):
    # No trig call: the angle calculation and the separate quantization can
    # be checked without pretending that host libm implements the stock kernels.
    phases = [(j * k) / 240 for j in range(240)]
    require(Fraction(k) == -Fraction(13176795, 1 << 21), "exact widened phase constant")
    require(all(Fraction(a) == -Fraction(878453*j, 1 << 25) for j, a in enumerate(phases)),
            "full nominal R=240 phase table, before trig")
    require([phases[i].hex() for i in (48, 96)] ==
            ["-0x1.41b2f80000000p+0", "-0x1.41b2f80000000p+1"], "radix-5 phase examples")
    require(all(sign_flip(a) == -a for a in phases), "alternate phase sign")

    synthetic_trig = tuple(x / scale for x in (-2.6, -2.5, 2.5, -0.75))
    biased = [x * scale + bias for x in synthetic_trig]
    require(tuple(map(floor, biased)) == (-3, -2, 3, -1), "floor after separate half-bias")
    require((int(biased[0]), int(biased[-1])) == (-2, 0), "negative truncation would differ")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        p = off(addr)
        insn = next(cs.disasm(data[p:p+4], addr, count=1), None)
        actual = f"{insn.mnemonic} {insn.op_str}".rstrip() if insn else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")

    for addr, expected in ((0x0C1B2E4C, "movne"), (0x0C1B2E62, "addhs"), (0x002BC02A, "rsbne")):
        p = off(addr)
        block = list(cs.disasm(data[p:p+4], addr))
        require([i.mnemonic for i in block] == ["it", expected], "finite floor/conversion IT condition")

    require(off(0x0020931C) == 0x042024 and off(0x0020937C) == 0x042084,
            "exact literal pool offsets for CP indirect calls")
    require(unpack_from("<I", data, 0x042024)[0] == 0x0C1B2D79, "floor Thumb destination")
    require(unpack_from("<I", data, 0x042084)[0] == 0x0C1B2E81, "sine Thumb destination")
    require(off(0x002C05D0) == 0x012058 and off(0x0C1B2E80) == 0x19AE80,
            "distinct cosine RAM2 and sine XIP entry offsets")

    scale, k = unpack_from("<dd", data, 0x03A630)
    bias_hi = unpack_from("<I", data, 0x03A640)[0]
    bias = unpack("<d", pack("<II", 0, bias_hi))[0]
    require((f64_bits(scale), f64_bits(k), bias_hi) ==
            (0x41DFFFFFFFC00000, 0xC01921FB60000000, 0x3FE00000), "literal bits")
    host_model(k, scale, bias)
    print("CP8 twiddles: distinct trig calls, exact R=240 phases, biased floor and pair stores verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
