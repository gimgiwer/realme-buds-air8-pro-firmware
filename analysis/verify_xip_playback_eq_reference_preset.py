#!/usr/bin/env python3
"""Verify the linked reference playback EQ record and two-source selection."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
REFERENCE = 0x2C223AA4
RECORD_BYTES = 652
WORK_A = 0x2013BF9C
WORK_B = 0x2013C228

LITERALS = (
    (0x0C07E844, 4, 0x0C07E84C, 0x200CEF9C),
    (0x0C1A83D8, 4, 0x0C1A83E0, 0x2013BF3C),
    (0x0C1A83E6, 0x4C, 0x0C1A8434, 0x200CE1AA),
    (0x0C1A83F0, 0x44, 0x0C1A8438, 0x2013BF3C),
    (0x0C1A83F6, 0x44, 0x0C1A843C, REFERENCE),
    (0x0C1A841E, 0x20, 0x0C1A8440, WORK_A),
    (0x0C1A8420, 0x20, 0x0C1A8444, WORK_B),
    (0x0C1A8426, 0x1C, 0x0C1A8444, WORK_B),
    (0x0C1A8428, 0x14, 0x0C1A8440, WORK_A),
)
OPS = """
0c07e844 ldr r3, [pc, #4]
0c07e846 ldrb.w r0, [r3, #0x344]
0c0ad956 ldr r2, [r1, #8]
0c0ad95e bl #0xc07e844
0c0ad964 vldr s19, [pc, #0x2dc]
0c0ad968 vmov.f32 s16, #5.000000e+00
0c0ad96c vldr s1, [r5]
0c0ad970 cmp r0, #0
0c0ad972 vseleq.f32 s16, s19, s16
0c0ad976 vmov.f32 s17, #2.000000e+01
0c0ad97a vadd.f32 s1, s16, s1
0c0ad97e vmov.f32 s0, #1.000000e+01
0c0ad982 vdiv.f32 s1, s1, s17
0c0ad986 bl #0xc1b5ed0
0c0ad98a vldr s1, [r5, #4]
0c0ad98e vadd.f32 s1, s16, s1
0c0ad996 vdiv.f32 s1, s1, s17
0c0ad99a vmov.f32 s0, #1.000000e+01
0c0ad99e bl #0xc1b5ed0
0c0ad9b2 ldr r3, [r5, #8]
0c0ada58 vldr s1, [r7, #0x14]
0c0adbae vldr s2, [r7, #0x18]
0c0adbb2 vdiv.f32 s1, s1, s24
0c0adbb6 vldr s0, [r7, #0x10]
0c0adbba ldrb r0, [r7, #0xc]
0c0adbbe bl #0xc0ad830
0c0adb6c ldr r3, [r3, #8]
0c0adb6e adds r6, #1
0c0adb70 cmp r3, r6
0c0adb76 add.w r7, r7, #0x10
0c0adb7a bgt.w #0xc0ada58
0c1a38c8 mov r6, r0
0c1a38ca mov r5, r1
0c1a38d4 mov r1, r6
0c1a38d6 mov.w r2, #0x28c
0c1a38dc add r0, sp, #0x4c
0c1a38de bl #0xc1b5710
0c1a3908 add r1, sp, #0x4c
0c1a390c bl #0xc0ad938
0c1a391c mov r1, r5
0c1a3920 bl #0xc0ad938
0c1a39b2 ldrb.w r0, [sp, #8]
0c1a39b6 cmp r0, #2
0c1a39bc mov r1, r3
0c1a39be mov r0, r2
0c1a39c0 bl #0xc1a38c0
0c1a83d8 ldr r3, [pc, #4]
0c1a83da strb r0, [r3]
0c1a83e6 ldr r3, [pc, #0x4c]
0c1a83e8 cmp r0, #2
0c1a83ec strb r1, [r3]
0c1a83f0 ldr r3, [pc, #0x44]
0c1a83f2 ldrb r3, [r3]
0c1a83f4 cbz r3, #0xc1a841c
0c1a83f6 ldr r4, [pc, #0x44]
0c1a83f8 mov r6, r4
0c1a83fa movs r1, #0
0c1a83fc movs r0, #1
0c1a83fe bl #0xc1a3c08
0c1a8402 movs r5, #2
0c1a8404 movs r1, #0
0c1a8406 mov r3, r4
0c1a8408 cmp r0, r1
0c1a840a ite ne
0c1a840c mov r2, r0
0c1a840e mov r2, r6
0c1a8410 str r5, [sp]
0c1a8414 bl #0xc1a39b0
0c1a841c mov r2, r1
0c1a841e ldr r0, [pc, #0x20]
0c1a8420 ldr r1, [pc, #0x20]
0c1a8422 bl #0xc1a82c0
0c1a8426 ldr r4, [pc, #0x1c]
0c1a8428 ldr r6, [pc, #0x14]
0c1a842a b #0xc1a83fa
0c1a8430 bl #0xc1b60c0
0c1a8450 mov r1, r0
0c1a8452 movs r0, #2
0c1a8454 b.w #0xc1a83e4
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def sources(flag, local_primary):
    a, b = (REFERENCE, REFERENCE) if flag else (WORK_A, WORK_B)
    return local_primary or a, b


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
    need(unpack_from("<I", data, 0x0C0ADC44-XIP) == (0,), "compiler zero pre-adjustment")
    a = REFERENCE - FLASH
    need(RECORD_BYTES == 12+40*16 and (a, a+RECORD_BYTES) == (0x20BAA4, 0x20BD30),
         "exact copied range")
    need(WORK_B - WORK_A == RECORD_BYTES, "separate generated parameter blocks")
    need(unpack_from("<3I", data, a) == (0, 0, 1), "zero header gains and one row")
    need(unpack_from("<4I", data, a+12) == (1, 0, 0x447A0000, 0x3F333333),
         "single populated row")
    need(data[a+28:a+RECORD_BYTES] == bytes(39*16), "39 zero-filled inactive rows")
    p = 0x20101000  # Synthetic pointer, used only to model the direct non-null selection.
    need(sources(0, 0) == (WORK_A, WORK_B), "generated pair without replacement")
    need(sources(0, p) == (p, WORK_B), "generated pair with primary replacement")
    need(sources(1, 0) == (REFERENCE, REFERENCE), "reference in both positions")
    need(sources(1, p) == (p, REFERENCE), "reference always remains secondary")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("verified: playback EQ reference block, one populated row, separate source selection")


if __name__ == "__main__":
    main()
