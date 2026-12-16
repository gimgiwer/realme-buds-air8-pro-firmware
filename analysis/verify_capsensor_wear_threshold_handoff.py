#!/usr/bin/env python3
"""Verify the nominal paired wear gates and sampled-candidate local handoff."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CONFIG = 0x2C21F4F0
CALLBACK_SLOT = 0x20102100
CANDIDATE = 0x20102F58
LITERALS = (
    (0x0C0FEDA2, 0x0C0FEDB8, 0x0C0FEC99),
    (0x0C10B784, 0x0C10B89C, 0x20102908),
    (0x0C10B78A, 0x0C10B8A0, 0x20102909),
    (0x0C10B78C, 0x0C10B8A4, 0x20102004),
    (0x0C10B786, 0x0C10B8A8, CALLBACK_SLOT),
    (0x0C10B8B0, 0x0C10B8C0, CALLBACK_SLOT),
    (0x0C10BEBC, 0x0C10C1A0, CONFIG),
    (0x0C10C4D6, 0x0C10C768, 0x20102AD4),
    (0x0C10C4E8, 0x0C10C76C, CANDIDATE),
    (0x0C10C4FC, 0x0C10C774, 0x201029C8),
    (0x0C10CA00, 0x0C10CAC4, 0x20102AD8),
    (0x0C10CA30, 0x0C10CAA0, CANDIDATE),
)
OPS = """
0c082a90 movs r0, #1
0c082a92 bx lr
0c0fd814 bl #0xc0feda0
0c0feda4 bl #0xc10b8ac
0c10b7ba bl #0xc10f9b8
0c10b7be cmp r0, #1
0c10b7c0 mov r4, r0
0c10b7c2 beq #0xc10b830
0c10b7c4 bl #0xc10f784
0c10b7c8 cmp r4, #3
0c10b7ca bne #0xc10b846
0c10b7d4 bl #0xc082a90
0c10b7d8 cmp r0, #0
0c10b7da bne #0xc10b850
0c10b7dc movs r2, #7
0c10b7de add r0, sp, #0x14
0c10b7e2 add r3, sp, #0x6c
0c10b7e4 str r2, [sp]
0c10b7e6 bl #0xc10beb4
0c10b7ea ldrb.w r0, [sp, #0x18]
0c10b7ee cbz r0, #0xc10b800
0c10b7f0 ldrb r3, [r7]
0c10b7f2 cmp r3, r0
0c10b7f4 beq #0xc10b800
0c10b7f6 ldr.w r3, [r8]
0c10b7fa strb r0, [r7]
0c10b7fc cbz r3, #0xc10b800
0c10b7fe blx r3
0c10b830 movs r0, #0xb
0c10b832 bl #0xc1ad004
0c10b838 bl #0xc10f9b8
0c10b83c mov r4, r0
0c10b83e bl #0xc10f784
0c10b842 cmp r4, #3
0c10b844 beq #0xc10b7cc
0c10b84e b #0xc10b792
0c10b852 add r0, sp, #0x14
0c10b85e bl #0xc10dcac
0c10b862 ldrb.w r4, [sp, #0x18]
0c10b868 strb r4, [r6]
0c10b86e cmp r4, #0
0c10b870 beq #0xc10b7dc
0c10b872 ldr.w r3, [r8]
0c10b876 cmp r3, #0
0c10b878 beq #0xc10b7dc
0c10b87a mov r0, r4
0c10b87c blx r3
0c10b87e b #0xc10b7dc
0c10b8ac mov r3, r0
0c10b8ae cbz r0, #0xc10b8b8
0c10b8b2 movs r0, #0
0c10b8b4 str r3, [r2]
0c10b8b6 bx lr
0c10b8b8 mov.w r0, #-1
0c10b8bc bx lr
0c10bec0 ldr r6, [r5, #4]
0c10bec4 str r6, [r7, #0x10]
0c10bec6 ldr r6, [r5, #8]
0c10becc str r6, [r7, #8]
0c10bece ldr r6, [r5, #0xc]
0c10bed0 ldr r5, [r5, #0x10]
0c10bed6 str r6, [r7, #0x20]
0c10bed8 str r5, [r7, #0x1c]
0c10beda str r0, [r7, #0x28]
0c10c4d8 ldrb.w r8, [r3]
0c10c4dc cmp.w r8, #1
0c10c4e0 beq.w #0xc10ca00
0c10c4e4 ldr r3, [r7, #0x10]
0c10c4e6 ldr r2, [r7, #0x2c]
0c10c4ea cmp r3, r2
0c10c4ec ldrb r6, [r4, #4]
0c10c4ee bgt #0xc10c510
0c10c4f0 ldr r3, [r7, #8]
0c10c4f2 cmp r3, fp
0c10c4f4 bgt #0xc10c510
0c10c4f6 cmp r6, #0x17
0c10c4f8 beq.w #0xc10cd34
0c10c500 ldrb.w r3, [sl]
0c10c504 cmp r3, #0
0c10c506 beq.w #0xc10cca0
0c10c50e strb r2, [r3]
0c10c510 ldr r3, [r7, #0x20]
0c10c512 ldr r2, [r7, #0x2c]
0c10c514 cmp r3, r2
0c10c516 ble #0xc10c594
0c10c518 ldr r3, [r7, #0x1c]
0c10c51a cmp r3, fp
0c10c51c ble #0xc10c594
0c10c522 cmp r6, #0x17
0c10c524 strb r2, [r3]
0c10c526 beq.w #0xc10ce10
0c10c52e strb r2, [r3]
0c10c580 ldm.w r4, {r0, r1}
0c10c584 ldr r3, [r7, #0x28]
0c10c586 stm.w r3, {r0, r1}
0c10c58a ldr r0, [r7, #0x28]
0c10cd36 ldr r1, [r7, #0x20]
0c10cd38 ldr r0, [r7, #0x2c]
0c10cd3c cmp r1, r0
0c10cd3e strb r2, [r3]
0c10cd40 ble #0xc10cda8
0c10cd42 ldr r1, [r7, #0x1c]
0c10cd44 cmp r1, fp
0c10cd46 ble #0xc10cda8
0c10cd50 b #0xc10ccec
0c10ca04 ldr.w r3, [sb]
0c10ca08 cmp r3, #1
0c10ca0a bne.w #0xc10c4e4
0c10ca16 ldrb.w r3, [sl]
0c10ca1a adds r6, #1
0c10ca1c str r6, [r4]
0c10ca1e cmp r3, #0
0c10ca20 bne.w #0xc10cd52
0c10ca24 movs r6, #0x18
0c10ca2a str r3, [r2]
0c10ca2e str r3, [r4]
0c10ca34 str.w r3, [sb]
0c10ca38 strb r6, [r4, #4]
0c10ce16 b #0xc10ccec
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def nominal_gate(a, b, saved, latch, bounds):
    ha, hb, la, lb = bounds
    if a >= ha and b >= hb:
        if saved == 23 or latch:
            return "clear-fall/ref-drop"
        return "rise"
    if a < la and b < lb:
        return "clear-latch/fall" if saved == 23 else "clear-latch/rise-reset"
    return "ref-drop"


def sample_gate(first, retry):
    return (first == 1, (retry if first == 1 else first) == 3)


def handoff(wear, cached, code, enabled):
    if wear and (code == 0 or code == cached):
        return cached, None
    return code, code if enabled and code else None


def fixture(bounds):
    assert bounds == (5000, 3000, 3800, 2500)
    assert nominal_gate(5000, 3000, 24, 0, bounds) == "rise"
    assert nominal_gate(5000, 2999, 24, 0, bounds) == "ref-drop"
    assert nominal_gate(4999, 3000, 24, 0, bounds) == "ref-drop"
    assert nominal_gate(5000, 3000, 23, 0, bounds) == "clear-fall/ref-drop"
    assert nominal_gate(5100, 3100, 24, 1, bounds) == "clear-fall/ref-drop"
    assert nominal_gate(3799, 2499, 23, 0, bounds) == "clear-latch/fall"
    assert nominal_gate(3800, 2499, 23, 0, bounds) == "ref-drop"
    assert nominal_gate(3799, 2500, 23, 0, bounds) == "ref-drop"
    assert nominal_gate(3799, 2499, 0, 0, bounds) == "clear-latch/rise-reset"
    assert sample_gate(3, None) == (False, True)
    assert sample_gate(1, 3) == (True, True)
    assert sample_gate(1, 1) == (True, False)
    assert sample_gate(0, None) == (False, False)
    saved, sent = handoff(True, 23, 24, False)
    assert saved == 24 and sent is None
    assert handoff(True, saved, 0, True) == (24, None)
    assert handoff(True, saved, 24, True) == (24, None)
    assert handoff(True, saved, 23, True) == (23, 23)
    assert handoff(False, 8, 8, True) == (8, 8)
    assert handoff(False, 8, 0, True) == (0, None)


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        op = ins.operands[1]
        must(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+op.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, literal-XIP)[0] == expected, f"word at {literal:#x}")
    fixture(unpack_from("<4I", image, 0x2074F4))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"capsensor wear handoff verification failed: {error}\n")
    print("ok: paired wear threshold gates, single retry and distinct local candidate caches")


if __name__ == "__main__":
    main()
