#!/usr/bin/env python3
"""Verify RAM2 snapshot selection and ordinary XIP ring-position arithmetic."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
RAM2 = 0x002B9B20 - 0x00B5A8

OPS = """
002c368e mrs ip, basepri
002c3694 msr basepri, r0
002c3698 ldr r0, [pc, #0x44]
002c369a ldr.w r3, [r0, r3, lsl #2]
002c369e add.w r0, r3, r4, lsl #5
002c36a2 mov r3, r0
002c36a4 ldr.w r4, [r0, #0x10c]
002c36a8 ldr.w r6, [r0, #0x100]
002c36ac ldr.w r0, [r0, #0x10c]
002c36b0 ldr.w r5, [r3, #0x100]
002c36b4 msr basepri, ip
002c36b8 ubfx r4, r4, #0, #0xc
002c36bc ubfx r0, r0, #0, #0xc
002c36c0 cmp r4, r0
002c36c2 itete eq
002c36c4 str r4, [r1]
002c36c6 str r0, [r1]
002c36c8 str r6, [r2]
002c36ca str r5, [r2]
002c36cc pop {r4, r5, r6, pc}
0c1b5432 ldr r0, [pc, #8]
0c1b5434 mov ip, r0
0c1b5438 bx ip
0c1a438c push {r4, lr}
0c1a4392 mov r1, sp
0c1a4394 ldrb.w r0, [r0, #0x7c]
0c1a4398 add r2, sp, #4
0c1a439a bl #0xc1b5430
0c1a439e ldrb.w r3, [r4, #0x80]
0c1a43a2 cmp r3, #1
0c1a43a4 beq #0xc1a43f4
0c1a43a6 cmp r3, #2
0c1a43a8 beq #0xc1a43ec
0c1a43aa ldr r3, [r4, #0x10]
0c1a43ac ldr r2, [sp, #4]
0c1a43ae cmp r3, r2
0c1a43b0 bhi #0xc1a43e6
0c1a43b2 ldr r1, [r4, #0x14]
0c1a43b4 adds r0, r3, r1
0c1a43b6 cmp r2, r0
0c1a43b8 bhs #0xc1a43e6
0c1a43ba ldr r0, [sp]
0c1a43bc lsrs r4, r1, #2
0c1a43be cmp.w r0, r1, lsr #2
0c1a43c2 bhi #0xc1a43e6
0c1a43c4 subs r2, r2, r3
0c1a43c6 udiv r1, r2, r4
0c1a43ca mls r2, r4, r1, r2
0c1a43ce subs r0, r4, r0
0c1a43d0 cmp r0, r2
0c1a43d2 uxtb r1, r1
0c1a43d4 bls #0xc1a43dc
0c1a43d6 cbz r1, #0xc1a43fc
0c1a43d8 subs r1, #1
0c1a43da uxtb r1, r1
0c1a43dc add r3, r0
0c1a43de mla r0, r1, r4, r3
0c1a43e4 pop {r4, pc}
0c1a43ec ldr r3, [sp]
0c1a43ee lsls r3, r3, #2
0c1a43f0 str r3, [sp]
0c1a43f2 b #0xc1a43aa
0c1a43f4 ldr r3, [sp]
0c1a43f6 lsls r3, r3, #1
0c1a43f8 str r3, [sp]
0c1a43fa b #0xc1a43aa
0c1a43fc movs r1, #3
0c1a43fe b #0xc1a43dc
0c1a5762 add.w r0, r0, r0, lsl #2
0c1a5766 ldr r7, [pc, #0x6c]
0c1a5768 add.w r4, r1, r1, lsl #2
0c1a576c lsls r0, r0, #6
0c1a576e add.w r4, r0, r4, lsl #5
0c1a5772 add r4, r7
0c1a5774 ldrb r3, [r4, #2]
0c1a5776 cmp r3, #7
0c1a5778 beq #0xc1a5780
0c1a5780 ldrb.w r3, [r4, #0x7c]
0c1a5784 cmp r3, #0xff
0c1a5786 beq #0xc1a577a
0c1a5790 cbnz r5, #0xc1a57ac
0c1a5792 cbz r6, #0xc1a57b6
0c1a5794 mov r0, r4
0c1a5796 bl #0xc1a438c
0c1a57c2 ldr r1, [pc, #0x14]
0c1a57c4 ldr r0, [pc, #0x14]
0c1a57c6 bl #0xc1b60c0
0c1a57cc ldr r0, [pc, #0x10]
0c1a57ce ldr r1, [pc, #8]
0c1a57d0 bl #0xc1b60c0
0c1b60c2 ldr r0, [pc, #8]
0c1b60c8 bx ip
0c1a585a add.w r3, r8, r5
0c1a5866 mov r1, r4
0c1a5868 movs r2, #0
0c1a586a mov r0, r5
0c1a5874 bl #0xc1a5754
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def pick(a, p, b, q):
    a &= 0xFFF
    b &= 0xFFF
    return (a, p) if a == b else (b, q)


def position(base, length, count, address, selector):
    """Ordinary in-buffer address and remaining count for four equal quarters."""
    quarter = length // 4
    rem = quarter - count * {1: 2, 2: 4}.get(selector, 1)
    g, within = divmod(address - base, quarter)
    if rem > within:
        g = (g + 3) % 4
    return base + g*quarter + rem


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - (XIP if addr >= XIP else RAM2)
        inst = next(md.disasm(data[p:p+4], addr, count=1), None)
        need(inst is not None and (inst.mnemonic, inst.op_str) == (mnemonic, operands), line)

    for offset, word in (
        (0x19D43C, 0x002C367D),
        (0x015168, 0x200B8DE4),
        (0x18D7D4, 0x201366D8),
        (0x18D7D8, 0x2C1B8D5C),
        (0x18D7DC, 0x2C1C4F44),
        (0x18D7E0, 0x2C1C4F54),
        (0x19E0CC, 0x002B4A49),
    ):
        need(unpack_from("<I", data, offset)[0] == word, f"exact word at {offset:#x}")

    need(pick(0x00001010, 1074, 0x00002010, 1096) == (16, 1074),
         "same low 12 bits keep the first address")
    need(pick(0x00001010, 1074, 0x00002011, 1096) == (17, 1096),
         "different low 12 bits use the second address")
    need(position(1000, 256, 16, 1074, 1) == 1032, "preceding quarter")
    need(position(1000, 256, 8, 1096, 2) == 1096, "equal displacement keeps quarter")
    need(position(1000, 256, 32, 1010, 0) == 1224, "preceding quarter wraps")
    print("RAM2 paired snapshot, four-quarter position and 20 new pointer bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
