#!/usr/bin/env python3
"""Verify the stored local ANC mode rows, their two masks, and class read."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
BASE = 0x2C21DAFC
POINTERS = (
    (0x0C0F993C, 0x38, 0x0C0F9978),
    (0x0C0F9992, 0x28, 0x0C0F99BC),
    (0x0C0F99CE, 0x48, 0x0C0F9A18),
    (0x0C0F9A24, 0x0C, 0x0C0F9A34),
)
ABSENT = 0xFF
PRESENCE_BITS = (1, 2, 0x40, 0x10, 4)
SELECTORS = ((0, 1), (1, 0xA), (4, 4))
PAIRED_INDICES = (0xFF, 1, 2, 3, 4, 5, 0, 6, 7, 8, 1, 7, 8, 12)
CLASSES = (0, 2, 1, 1, 1, 1, 1, 1, 3, 3, 1, 3, 3, 1)

OPS = """
0c0ad284 cmp r1, #8
0c0ad286 bhi #0xc0ad2e0
0c0f824e bl #0xc0f9988
0c0f8252 ldrd r8, sl, [sp]
0c0f825a ldr.w sb, [sp, #0x10]
0c0f825e bl #0xc0f9988
0c0f8262 ldr r7, [sp, #0x2c]
0c0f8264 ldr r6, [sp, #0x1c]
0c0f8266 cmp r7, sb
0c0f8268 ldr r5, [sp, #0x20]
0c0f8286 cmp r6, r8
0c0f82a6 cmp r5, sl
0c0f82d8 uxtb r1, r6
0c0f82dc movs r3, #1
0c0f82de mov r2, r3
0c0f82e0 bl #0xc0ad284
0c0f82f0 movs r2, #0xa
0c0f82f6 uxtb r1, r5
0c0f82fe b.w #0xc0ad284
0c0f8304 movs r2, #4
0c0f8308 uxtb r1, r7
0c0f830c bl #0xc0ad284
0c0f8484 bl #0xc0f9a24
0c0f8488 mov r8, r0
0c0f848c bl #0xc0f9a24
0c0f849c cmp.w r8, #2
0c0f880a bl #0xc0f9988
0c0f880e ldrd r1, r4, [sp, #4]
0c0f8812 cmp r1, #0xff
0c0f8814 ldr r5, [sp, #0x14]
0c0f8818 movs r3, #1
0c0f881c uxtb r1, r1
0c0f8820 mov r2, r3
0c0f8822 bl #0xc0ad284
0c0f8826 cmp r5, #0xff
0c0f8830 movs r2, #4
0c0f8832 uxtb r1, r5
0c0f8834 bl #0xc0ad284
0c0f8838 cmp r4, #0xff
0c0f8842 movs r2, #0xa
0c0f8848 uxtb r1, r4
0c0f8850 b.w #0xc0ad284
0c0f9938 movs r2, #0xff
0c0f993c ldr r4, [pc, #0x38]
0c0f993e add.w r1, r4, #0x18
0c0f9942 add.w lr, r4, #0x1a0
0c0f9946 mov r3, r4
0c0f9948 movs r0, #0
0c0f994a cbnz r2, #0xc0f994e
0c0f994c adds r0, #1
0c0f994e cmp r3, r1
0c0f9950 beq #0xc0f9958
0c0f9952 ldr r2, [r3, #4]!
0c0f9958 cmp r0, #6
0c0f995a bhi #0xc0f9970
0c0f995c adds r1, #0x1c
0c0f995e cmp r1, lr
0c0f9960 add.w r4, r4, #0x1c
0c0f9964 beq #0xc0f996c
0c0f9966 ldr r2, [r1, #-0x18]
0c0f996a b #0xc0f9946
0c0f996c movs r0, #0
0c0f996e pop {r4, pc}
0c0f9974 bl #0xc1b60c0
0c0f9988 cmp r1, #0xd
0c0f998c bhi #0xc0f99b0
0c0f9992 ldr r2, [pc, #0x28]
0c0f9994 rsb r1, r1, r1, lsl #3
0c0f9998 add.w ip, r2, r1, lsl #2
0c0f999c ldm.w ip!, {r0, r1, r2, r3}
0c0f99a0 stm.w lr!, {r0, r1, r2, r3}
0c0f99a4 ldm.w ip, {r0, r1, r2}
0c0f99a8 stm.w lr, {r0, r1, r2}
0c0f99b6 bl #0xc1b60c0
0c0f99c8 cmp r0, #0xd
0c0f99cc bhi #0xc0f9a0c
0c0f99ce ldr r2, [pc, #0x48]
0c0f99d0 rsb r0, r0, r0, lsl #3
0c0f99d4 add.w r3, r2, r0, lsl #2
0c0f99d8 ldr.w r0, [r2, r0, lsl #2]
0c0f99dc ldr r4, [r3, #4]
0c0f99de subs r0, #0xff
0c0f99e0 it ne
0c0f99e2 movne r0, #1
0c0f99e4 ldrd r1, r2, [r3, #8]
0c0f99e8 ldr r3, [r3, #0x10]
0c0f99ea cmp r4, #0xff
0c0f99ec it ne
0c0f99ee orrne r0, r0, #2
0c0f99f2 cmp r3, #0xff
0c0f99f4 it ne
0c0f99f6 orrne r0, r0, #4
0c0f99fa cmp r1, #0xff
0c0f99fc it ne
0c0f99fe orrne r0, r0, #0x40
0c0f9a02 cmp r2, #0xff
0c0f9a04 it ne
0c0f9a06 orrne r0, r0, #0x10
0c0f9a0a pop {r4, pc}
0c0f9a12 bl #0xc1b60c0
0c0f9a24 ldr r3, [pc, #0xc]
0c0f9a26 rsb r0, r0, r0, lsl #3
0c0f9a2a add.w r0, r3, r0, lsl #2
0c0f9a2e ldr r0, [r0, #0x18]
0c0f9a30 bx lr
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def presence(row):
    return sum(bit for word, bit in zip(row[:5], PRESENCE_BITS, strict=True) if word != ABSENT)


def coefficient_indices(row):
    return {mask: row[i] for i, mask in SELECTORS if row[i] != ABSENT}


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    start = 0x0C0F99C8
    stop = 0x0C0F9A0C
    # Decode the presence projection in order so Capstone sees each IT block.
    projection = {ins.address: ins for ins in md.disasm(data[start-XIP:stop-XIP], start)}
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        ins = projection.get(addr)
        if ins is None:
            ins = next(md.disasm(data[p:p+4], addr, 1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for addr, immediate, word in POINTERS:
        need(((addr + 4) & ~3) + immediate == word, f"pool reference {addr:#x}")
        need(unpack_from("<I", data, word-XIP) == (BASE,), f"table pointer {word:#x}")
    start = BASE - FLASH
    n = (0x1A0 - 0x18) // 0x1C
    end = start + n * 0x1C
    need((start, end) == (0x205AFC, 0x205C84), "exact table bounds")
    rows = tuple(iter_unpack("<7I", data[start:end]))
    expected = tuple((1 if i == 1 else ABSENT, idx, ABSENT, ABSENT, idx, ABSENT, group)
                     for i, (idx, group) in enumerate(zip(PAIRED_INDICES, CLASSES, strict=True)))
    need(rows == expected, "all seven words of all 14 stored rows")
    need(tuple(presence(x) for x in rows) == (0, 7, *[6] * 12), "ordinary presence masks")
    need(coefficient_indices(rows[0]) == {}, "no selected coefficient indices on row 0")
    need(coefficient_indices(rows[1]) == {1: 1, 0xA: 1, 4: 1}, "row 1 selector inputs")
    need(coefficient_indices(rows[6]) == {0xA: 0, 4: 0}, "zero is a coefficient index")
    need(coefficient_indices(rows[13]) == {0xA: 12, 4: 12}, "row 13 indices separate from bank size")
    need(rows[8] == rows[11] and rows[9] == rows[12] and len(set(rows)) == 12, "exact duplicates")
    counts = tuple(row.count(0) for row in rows)
    need(counts == (1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0), "stored full-row zero census")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("verified: 14 ANC mode records, two separate mask mappings, and class read")


if __name__ == "__main__":
    main()
