#!/usr/bin/env python3
"""Verify the stored input path table, ANC-assist state and PCM word compaction."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
ROWS = (
    (1, 0x00380007),
    (5, 0x00000003),
    (4, 0x00300001),
    (8, 0x00380007),
    (9, 0x00340001),
    (10, 0x0030001F),
    (11, 0x00300003),
)

OPS = """
0c09749c push {r3, lr}
0c0974a0 ldr r1, [pc, #0x20]
0c0974a2 ldrb.w ip, [r1, r3, lsl #3]
0c0974a6 add.w r2, r1, r3, lsl #3
0c0974aa cmp ip, r0
0c0974ac beq #0xc0974be
0c0974ae adds r3, #1
0c0974b0 cmp r3, #7
0c0974b2 bne #0xc0974a2
0c0974b6 ldr r1, [pc, #0x10]
0c0974b8 ldr r0, [pc, #0x10]
0c0974ba bl #0xc1b60c0
0c0974be ldr r0, [r2, #4]
0c0974e8 push {r3, lr}
0c0974ec ldr r1, [pc, #0x34]
0c0974ee ldrb.w ip, [r1, r3, lsl #3]
0c0974f2 add.w r2, r1, r3, lsl #3
0c0974f6 cmp ip, r0
0c0974f8 beq #0xc09750a
0c0974fa adds r3, #1
0c0974fc cmp r3, #7
0c0974fe bne #0xc0974ee
0c097502 ldr r1, [pc, #0x24]
0c097504 ldr r0, [pc, #0x24]
0c097506 bl #0xc1b60c0
0c09750a ldr r0, [r2, #4]
0c09750e ubfx r0, r0, #0, #0x14
0c097512 cbz r0, #0xc097520
0c097514 lsls r2, r0, #0x1f
0c097518 adds r3, #1
0c09751a lsrs r0, r0, #1
0c09751c bne #0xc097514
0c09751e mov r0, r3
0c0f60e4 bl #0xc0f6864
0c0f628e mov r1, r5
0c0f6290 mov r0, r4
0c0f6292 bl #0xc0f68b4
0c0f6866 movs r0, #8
0c0f6868 bl #0xc09749c
0c0f686c mov r3, r0
0c0f686e movs r4, #0
0c0f6870 ldr r2, [pc, #0x28]
0c0f6872 ldr r5, [pc, #0x2c]
0c0f6874 ubfx r3, r3, #0, #0x14
0c0f6878 movs r0, #8
0c0f687a str r3, [r5]
0c0f687c str r4, [r2]
0c0f687e bl #0xc0974e8
0c0f6882 mov r3, r0
0c0f6884 ldr r2, [pc, #0x1c]
0c0f6886 ldr r5, [r5]
0c0f6888 str r4, [r2]
0c0f688a ldr r2, [pc, #0x1c]
0c0f688c ldr r1, [pc, #0x1c]
0c0f688e str r5, [r2]
0c0f6890 ldr r2, [pc, #0x1c]
0c0f6892 str r3, [r1]
0c0f6894 str r3, [r2]
0c0f68b8 ldr r3, [r1]
0c0f68bc ands r4, r3, #3
0c0f68c4 lsrs.w sl, r3, #2
0c0f68ce ldr r3, [pc, #0x78]
0c0f68d0 ldr r7, [r3]
0c0f68d2 ldr r3, [pc, #0x78]
0c0f68d4 ldr.w fp, [r3]
0c0f68d8 ldr r3, [pc, #0x74]
0c0f68da ldr.w sb, [r3]
0c0f68de ldr r3, [pc, #0x74]
0c0f68e0 ldr.w r8, [r3]
0c0f68e8 mov r2, fp
0c0f68ea mov r3, r7
0c0f68ec mov r1, r5
0c0f68ee lsls r6, r2, #0x1f
0c0f68f0 bpl #0xc0f690a
0c0f68f2 lsls r4, r3, #0x1f
0c0f68f4 bpl #0xc0f6908
0c0f68f6 add.w r4, lr, r1
0c0f68fa ldr.w r6, [r0, r4, lsl #2]
0c0f68fe add.w r4, ip, r5
0c0f6902 str.w r6, [r0, r4, lsl #2]
0c0f6906 adds r5, #1
0c0f6908 adds r1, #1
0c0f690a lsrs r3, r3, #1
0c0f690c lsr.w r2, r2, #1
0c0f6910 bne #0xc0f68ee
0c0f6912 add lr, sb
0c0f6914 cmp sl, lr
0c0f6916 add ip, r8
0c0f6918 bhi #0xc0f68e4
0c0f691a ldr r3, [sp, #4]
0c0f691c ldr r3, [r3]
0c0f691e udiv r3, r3, sb
0c0f6924 mul r3, r8, r3
0c0f692a str r3, [r2]
0c0f6940 ldr r1, [pc, #0x14]
0c0f6942 ldr r0, [pc, #0x18]
0c0f6944 bl #0xc1b60c0
0c1a7966 mov r0, r4
0c1a7968 add r1, sp, #0x14
0c1a796a bl #0xc0f627c
0c1a94a2 ldr r3, [pc, #0x288]
0c1a94cc bl #0xc1a4dc4
0c1b60c2 ldr r0, [pc, #8]
0c1b60c8 bx ip
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def compact(words, current, retained):
    """Ordinary complete input groups and a consistent nonempty retained subset."""
    positions = [i for i in range(20) if current & (1 << i)]
    n = len(positions)
    picked = [i for i, pos in enumerate(positions) if retained & (1 << pos)]
    out = [words[start+i] for start in range(0, len(words), n) for i in picked]
    return out, len(words)*4//n * len(picked)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        inst = next(md.disasm(data[p:p+4], addr, count=1), None)
        need(inst is not None and (inst.mnemonic, inst.op_str) == (mnemonic, operands), line)

    for offset, words in (
        (0x07F4C4, (0x200CE334, 0x2C1B6788, 0x2C1BE950)),
        (0x07F524, (0x200CE334, 0x2C1B6788, 0x2C1BE950)),
        (0x0DE89C, (0x200F0F40, 0x200F0F38, 0x200F0F44, 0x200F0F30, 0x200F0F3C, 0x200F0F34)),
        (0x0DE948, (0x200F0F40, 0x200F0F30, 0x200F0F34, 0x200F0F44, 0x2C1C5710, 0x2C1C0670)),
        (0x19172C, (0x0C1A7949,)),
        (0x19E0CC, (0x002B4A49,)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")

    base = 0x23E104 + (0x200CE334-0x200C8180)
    need(base == 0x2442B8 and base+8*len(ROWS) == 0x2442F0, "table mapping and extent")
    for j, (key, word) in enumerate(ROWS):
        need(unpack_from("<4BI", data, base+8*j) == (key, 0, 0, 0, word),
             f"full stored path row {j}")
    masks = [(m & 0xFFFFF) for _,m in ROWS]
    need([m.bit_count() for m in masks] == [4, 2, 1, 4, 2, 5, 2], "path counts")
    need(masks[3] == 0x00080007 and masks[3].bit_count() == 4, "plain initial ANC-assist snapshot")

    a, n = compact([10, 20, 30, 40, 50, 60], 0b1101, 0b1001)
    need(a == [10, 30, 40, 60] and n == 16, "synthetic 3-to-2 grouping and byte count")
    print("Seven input paths, ordinary ANC-assist word grouping and 128 linked bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
