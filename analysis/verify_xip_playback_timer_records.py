#!/usr/bin/env python3
"""Verify local playback flag timer and the prompt protector's ordinary check."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
WINDOW = 0x2C223D30
PROTECTOR = 0x2C24C99C
FLAG = 0x2013BF98

LITERALS = (
    (0x0C1A785E, 4, 0x0C1A7864, FLAG),
    (0x0C1A9810, 0x2C, 0x0C1A9840, 0x2013BF80),
    (0x0C1A9818, 0x28, 0x0C1A9844, FLAG),
    (0x0C1A982A, 0x1C, 0x0C1A9848, WINDOW),
    (0x0C1A9D48, 4, 0x0C1A9D50, FLAG),
    (0x0C1AA594, 0xC, 0x0C1AA5A4, 0x2013BF96),
    (0x0C1AAB0C, 0x48, 0x0C1AAB58, 0x2013C594),
    (0x0C1AAB22, 0x38, 0x0C1AAB5C, 0x2013C574),
    (0x0C1AAB2C, 0x2C, 0x0C1AAB5C, 0x2013C574),
    (0x0C1AAB36, 0x28, 0x0C1AAB60, 0x2013C598),
    (0x0C1AAB4C, 0x14, 0x0C1AAB64, PROTECTOR),
    (0x0C1AAE7A, 0x298, 0x0C1AB114, 0x2013C598),
    (0x0C1AAE7C, 0x298, 0x0C1AB118, 0x2013C57C),
    (0x0C1AAE7E, 0x29C, 0x0C1AB11C, 0x2013C594),
    (0x0C1AB0BA, 0x70, 0x0C1AB12C, PROTECTOR),
)

OPS = """
0c104af8 bl #0xc1a9d48
0c1a785c movs r2, #0
0c1a785e ldr r3, [pc, #4]
0c1a7860 strb r2, [r3]
0c1a7862 bx lr
0c1a9810 ldr r5, [pc, #0x2c]
0c1a9812 ldr r0, [r5]
0c1a9814 cbz r0, #0xc1a9826
0c1a9816 movs r2, #1
0c1a9818 ldr r3, [pc, #0x28]
0c1a981a movw r1, #0x5dc
0c1a981e strb r2, [r3]
0c1a9820 bl #0xc1ad398
0c1a9826 mov r2, r0
0c1a9828 mov r1, r0
0c1a982a ldr r0, [pc, #0x1c]
0c1a982c bl #0xc1accd8
0c1a9830 str r0, [r5]
0c1a9832 b #0xc1a9816
0c1a9d48 ldr r3, [pc, #4]
0c1a9d4a ldrb r0, [r3]
0c1a9d4c bx lr
0c1aa594 ldr r3, [pc, #0xc]
0c1aa596 ldrh r3, [r3]
0c1aa598 bics.w r3, r0, r3
0c1aa59c ite eq
0c1aa59e moveq r0, #1
0c1aa5a0 movne r0, #0
0c1aa5a2 bx lr
0c1aab0c ldr r3, [pc, #0x48]
0c1aab0e ldr r3, [r3]
0c1aab10 cmp r3, #0x1f
0c1aab12 bne #0xc1aab2c
0c1aab16 movs r0, #0x80
0c1aab18 bl #0xc1aa594
0c1aab1c cbnz r0, #0xc1aab36
0c1aab22 ldr r3, [pc, #0x38]
0c1aab24 movs r1, #2
0c1aab26 ldr r0, [r3]
0c1aab28 b.w #0xc1acc4c
0c1aab2c ldr r3, [pc, #0x2c]
0c1aab2e movs r1, #2
0c1aab30 ldr r0, [r3]
0c1aab32 b.w #0xc1acc4c
0c1aab36 ldr r4, [pc, #0x28]
0c1aab38 ldr r0, [r4]
0c1aab3a cbz r0, #0xc1aab48
0c1aab40 movw r1, #0x3a98
0c1aab44 b.w #0xc1ad398
0c1aab48 mov r2, r0
0c1aab4a mov r1, r0
0c1aab4c ldr r0, [pc, #0x14]
0c1aab4e bl #0xc1accd8
0c1aab52 str r0, [r4]
0c1aab54 b #0xc1aab3c
0c1aae76 movs r3, #0
0c1aae78 movs r2, #1
0c1aae7a ldr r4, [pc, #0x298]
0c1aae7c ldr r5, [pc, #0x298]
0c1aae7e ldr r6, [pc, #0x29c]
0c1aae84 ldr r0, [r4]
0c1aae86 ldr.w r3, [sl, #4]
0c1aae8a strb r2, [r5]
0c1aae8c str r3, [r6]
0c1aae8e cmp r0, #0
0c1aae90 beq.w #0xc1ab0b6
0c1aae94 movw r1, #0x3a98
0c1aae98 bl #0xc1ad398
0c1ab0b6 mov r2, r0
0c1ab0b8 mov r1, r0
0c1ab0ba ldr r0, [pc, #0x70]
0c1ab0bc bl #0xc1accd8
0c1ab0c0 str r0, [r4]
0c1ab0c2 b #0xc1aae94
0c1accd8 mov r3, r0
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def protector_action(sound, flags):
    return ("rearm", 15000) if sound == 0x1F and (0x80 & ~flags) == 0 else ("signal", 2)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    start, stop = 0x0C1AA594, 0x0C1AA5A4
    bit_check = {ins.address: ins for ins in md.disasm(data[start-XIP:stop-XIP], start)}
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        ins = bit_check.get(addr)
        if ins is None:
            ins = next(md.disasm(data[p:p+4], addr, 1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)
    for addr, displacement, pool, expected in LITERALS:
        need(((addr+4) & ~3) + displacement == pool, f"PC-relative reference {addr:#x}")
        need(unpack_from("<I", data, pool-XIP) == (expected,), f"word at {pool:#x}")

    a = WINDOW - FLASH
    need(unpack_from("<5I", data, a) == (0x0C1A785D, 0x2C1BD8E4, 0, 0, 0),
         "exact adjacent 20-byte one-shot timer record")
    need(data[0x1A58E4:0x1A58F9] == b"APP_MULTIPOINT_TIMER\0", "previously typed name")
    a = PROTECTOR - FLASH
    need(unpack_from("<5I", data, a) == (0x0C1AAB0D, 0x2C1BD8FC, 0, 0, 0),
         "previously typed protector record")
    for args, result in (
        ((0x1F, 0x80), ("rearm", 15000)),
        ((0x1F, 0x81), ("rearm", 15000)),
        ((0x1F, 0x00), ("signal", 2)),
        ((0x4F, 0x80), ("signal", 2)),
    ):
        need(protector_action(*args) == result, "ordinary protector predicate")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("verified: playback flag timer, prompt protector, separate callback results")


if __name__ == "__main__":
    main()
