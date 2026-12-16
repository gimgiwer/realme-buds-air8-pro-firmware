#!/usr/bin/env python3
"""Verify the ordinary six-band playback EQ overlay and exact input joins."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FREQUENCIES = (62, 250, 1000, 4000, 8000, 16000)
LITERALS = (
    (0x0C07E6FE, 0x10, 0x0C07E710, 0x200CEF9C),
    (0x0C08429E, 0x10C, 0x0C0843AC, 0x3F333333),
    (0x0C0842B0, 0xFC, 0x0C0843B0, 0),
    (0x0C0842C8, 0xE8, 0x0C0843B4, 0x467A0000),
    (0x0C0842CE, 0xE8, 0x0C0843B8, 0x437A0000),
    (0x0C0842D0, 0xE8, 0x0C0843BC, 0x457A0000),
    (0x0C0842D2, 0xEC, 0x0C0843C0, 0x42780000),
    (0x0C0842D8, 0xE8, 0x0C0843C4, 0x447A0000),
    (0x0C0842DA, 0xEC, 0x0C0843C8, 0x45FA0000),
    (0x0C1AA528, 4, 0x0C1AA530, 0x2013C4CC),
    (0x0C1AA534, 4, 0x0C1AA53C, 0x2013BF90),
)
OPS = """
0c07e6f0 cmp r0, #2
0c07e6f8 mov r3, r0
0c07e6fa movs r2, #0x9b
0c07e6fe ldr r4, [pc, #0x10]
0c07e700 mov r0, r1
0c07e702 mla r1, r2, r3, r4
0c07e706 adds r1, #0x96
0c07e708 bl #0xc1b5710
0c08428c mov r6, r1
0c08428e movs r1, #0
0c084292 mov.w r2, #0x28c
0c08429a bl #0xc1b5ce0
0c08429e ldr r3, [pc, #0x10c]
0c0842a0 movs r2, #6
0c0842a2 str r3, [r4, #0x18]
0c0842a4 str r3, [r4, #0x28]
0c0842a6 str r3, [r4, #0x38]
0c0842a8 str r3, [r4, #0x48]
0c0842aa str r3, [r4, #0x58]
0c0842ac str r3, [r4, #0x68]
0c0842ae movs r3, #1
0c0842b0 vldr s17, [pc, #0xfc]
0c0842b4 strb r3, [r4, #0xc]
0c0842b6 strb r3, [r4, #0x1c]
0c0842b8 strb.w r3, [r4, #0x2c]
0c0842bc strb.w r3, [r4, #0x3c]
0c0842c0 strb.w r3, [r4, #0x4c]
0c0842c4 strb.w r3, [r4, #0x5c]
0c0842c8 ldr r3, [pc, #0xe8]
0c0842ca str r2, [r4, #8]
0c0842cc str r3, [r4, #0x64]
0c0842ce ldr r2, [pc, #0xe8]
0c0842d0 ldr r3, [pc, #0xe8]
0c0842d2 ldr r1, [pc, #0xec]
0c0842d4 str r2, [r4, #0x24]
0c0842d6 str r3, [r4, #0x44]
0c0842d8 ldr r2, [pc, #0xe8]
0c0842da ldr r3, [pc, #0xec]
0c0842dc str r1, [r4, #0x14]
0c0842de str r2, [r4, #0x34]
0c0842e0 add.w r7, r4, #0x60
0c0842e4 str r3, [r4, #0x54]
0c0842e6 add r1, sp, #4
0c0842ea bl #0xc07e6f0
0c0842ee ldrb.w r3, [sp, #5]
0c0842f2 cmp r3, r6
0c0842f4 beq #0xc084308
0c0842f6 adds r5, #1
0c0842f8 cmp r5, #3
0c0842fa bne #0xc0842e6
0c084308 vmov.f32 s19, #2.000000e+00
0c08430c vmov.f32 s18, #4.000000e+00
0c084310 mov r8, r4
0c084312 vldr s14, [r8, #0x14]
0c084316 movs r3, #0
0c084318 add.w r2, r3, r3, lsl #1
0c08431c add r1, sp, #0xa0
0c084320 ldrh r1, [r2, #-0x16]
0c08432a vcvt.f32.s32 s15, s15
0c08432e vcmp.f32 s14, s15
0c084336 beq #0xc084346
0c084338 cmp r3, #6
0c08433a bne #0xc084318
0c08433c add.w r8, r8, #0x10
0c084340 cmp r8, r7
0c084342 bne #0xc084312
0c084344 b #0xc0842f6
0c084346 ldrsb sl, [r2, #-0x14]
0c08434e vcvt.f32.s32 s16, s15
0c084352 bl #0xc1aa534
0c084356 mov sb, r0
0c084358 bl #0xc077e04
0c08435c cbnz r0, #0xc08437e
0c08435e cmp.w sb, #0xf
0c084364 cmp.w sb, #0x10
0c08436a cmp.w sb, #0xe
0c084370 vstr s16, [r8, #0x10]
0c084374 add.w r8, r8, #0x10
0c084378 cmp r8, r7
0c08437a bne #0xc084312
0c08437c b #0xc0842f6
0c08437e bl #0xc1aa528
0c084382 uxtb.w sb, r0
0c084386 cmp.w sb, #0xf
0c08438c cmp.w sl, #2
0c084390 vselge.f32 s16, s19, s16
0c084396 cmp.w sl, #0
0c08439a vselge.f32 s16, s17, s16
0c0843a0 cmp.w sl, #4
0c0843a4 vselge.f32 s16, s18, s16
0c0843cc subs r0, #4
0c0843ce cmp r0, #2
0c0843d0 ite hi
0c1a82c6 mov r6, r2
0c1a834e mov r0, r6
0c1a8350 bl #0xc0843cc
0c1a8356 cbnz r0, #0xc1a8372
0c1a8372 mov r1, r6
0c1a8376 bl #0xc084284
0c1a837a ldr r6, [r5, #8]
0c1a837c ldr r0, [r4, #8]
0c1a837e adds r3, r6, r0
0c1a8380 cmp r3, #0x27
0c1a8382 bgt #0xc1a8358
0c1a8384 add.w r0, r4, r0, lsl #4
0c1a8388 lsls r2, r6, #4
0c1a838a adds r0, #0xc
0c1a838c add r1, sp, #0x10
0c1a838e bl #0xc1b5710
0c1a8394 add r3, r6
0c1a8396 str r3, [r4, #8]
0c1a8398 b #0xc1a8358
0c1aa528 ldr r3, [pc, #4]
0c1aa52a ldrsb.w r0, [r3]
0c1aa534 ldr r3, [pc, #4]
0c1aa536 ldrb r0, [r3]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def overlay(selector, snapshots, context):
    gains = [0] * len(FREQUENCIES)
    cap = {0xF: 2, 0x10: 0, 0xE: 4}.get(context)
    for row_id, entries in snapshots:
        if selector != row_id:
            continue
        for i, frequency in enumerate(FREQUENCIES):
            for f, gain in entries:
                if f == frequency:
                    gains[i] = gain if cap is None else min(gain, cap)
                    break
    return gains


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, 1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)
    for addr, displacement, pool, expected in LITERALS:
        need(((addr+4) & ~3) + displacement == pool, f"PC-relative reference {addr:#x}")
        need(unpack_from("<I", data, pool-XIP) == (expected,), f"word at {pool:#x}")

    need(unpack_from("<2H", data, 0x0C0843D2-XIP) == (0x2000, 0x2001),
         "conditional return values after unsigned selector test")

    defaults = [unpack_from("<f", data, p)[0]
                for p in (0x06C3C0, 0x06C3B8, 0x06C3C4, 0x06C3BC, 0x06C3C8, 0x06C3B4)]
    need(tuple(defaults) == FREQUENCIES, "the six default frequencies in record order")

    empty = ((50, 0), (100, 0), (200, 0), (500, 0), (1200, 0), (5000, 0))
    a = ((62, 6), (62, 1), (250, -3), (1000, 1), (1200, 6), (5000, 7))
    b = ((1000, 3), (4000, 4), (1200, 6), (200, 0), (500, 0), (5000, 0))
    snapshots = ((4, a), (5, empty), (4, b))
    for context, expected in (
        (0, [6, -3, 3, 4, 0, 0]),
        (0xF, [2, -3, 2, 2, 0, 0]),
        (0x10, [0, -3, 0, 0, 0, 0]),
        (0xE, [4, -3, 3, 4, 0, 0]),
    ):
        need(overlay(4, snapshots, context) == expected, f"local gain projection {context:#x}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("verified: six playback overlay rows, frequency join and ordinary local caps")


if __name__ == "__main__":
    main()
