#!/usr/bin/env python3
"""Check the directly used FIR ANC leak slots and ordinary local callbacks."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ins(pc, expected):
        off = pc - XIP
        got = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(got and f"{got.mnemonic} {got.op_str}" == expected, f"{pc:#x} {expected}")
        return got

    def block(pc, *expected):
        for text in expected:
            pc += ins(pc, text).size

    def word(off, expected):
        need(unpack_from("<I", data, off)[0] == expected, f"word at file {off:#x}")

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        word(off, value)

    def label(address, name):
        start = address - FLASH
        need(data[start:start + len(name) + 1] == name + b"\0", f"label {name!r}")

    pair, first, second = 0x200CBCBC, 0x2C21D8F4, 0x2C21D8D4
    pair_file = 0x23E104 + pair - 0x200C8180
    need(pair_file == 0x241C40, "initialized pair address")
    word(pair_file, first)
    word(pair_file + 4, second)
    for base, field, target in (
        (first, 0, 0x0C0F7AE1),
        (first, 4, 0),
        (second, 0x0C, 0),
        (second, 0x10, 0x0C0F7AD9),
        (second, 0x1C, 0x0C0F7AF1),
    ):
        word(base + field - FLASH, target)

    literal(0x0C0F7B16, "ldr r5, [pc, #0x20]", 0x0DFB38, pair)
    literal(0x0C0F7B18, "ldr r4, [pc, #0x20]", 0x0DFB3C, 0x2C1C06D4)
    literal(0x0C0F7B26, "ldr r0, [pc, #0x18]", 0x0DFB40, 0x200F6CA8)
    label(0x2C1C06D4, b"fir_anc_open_leak")
    block(0x0C0F7B1A, "mov r1, r5", "movs r2, #0", "mov r0, r4",
          "bl #0xc0f621c", "mov r3, r0")
    block(0x0C0F7B28, "mov r2, r5", "mov r1, r4", "str r3, [r0]",
          "bl #0xc0f61f4", "movs r0, #0", "pop {r3, r4, r5, pc}")
    block(0x0C0F6222, "ldr r3, [r5]", "str.w r0, [r4, r3, lsl #3]",
          "add.w r4, r4, r3, lsl #3", "str r2, [r4, #4]", "ldr r0, [r1]",
          "ldr r1, [pc, #0x14]", "adds r2, r3, #1",
          "str.w r0, [r1, r3, lsl #2]", "str r2, [r5]", "mov r0, r3")
    block(0x0C0F61F4, "mov r1, r0", "ldr r3, [pc, #0xc]", "ldr r1, [r1]",
          "ldr r2, [r2, #4]", "movs r0, #0", "str.w r2, [r3, r1, lsl #2]")

    block(0x0C0F55E2, "ldr r3, [r3]", "cbz r3, #0xc0f55ea", "blx r3", "orrs r7, r0",
          "adds r4, #1", "cmp r4, #0x20", "bne #0xc0f55d4", "ubfx r0, r7, #0, #0x14")
    block(0x0C0F561A, "ldr r3, [r3, #4]", "cbz r3, #0xc0f5622")
    block(0x0C0F5654, "ldr r3, [r3, #0xc]", "cbz r3, #0xc0f565c")
    block(0x0C0F7AE0, "push {r3, lr}", "bl #0xc0f70e8", "movs r3, #1",
          "str r3, [r0, #0x5c]", "mov r0, r3", "pop {r3, pc}")
    block(0x0C0E25B4, "movw r0, #0x5ec", "bx lr")
    block(0x0C0F70EA, "bl #0xc0e25b4", "movw r3, #0x5ec", "cmp r0, r3",
          "bne #0xc0f70fa")
    literal(0x0C0F70F6, "ldr r0, [pc, #0xc]", 0x0DF104, 0x200CBCCC)
    ins(0x0C0F70F8, "pop {r3, pc}")
    ins(0x0C0F70FE, "bl #0xc1b60c0")
    ins(0x0C0F6F6E, "movs r2, #0")
    literal(0x0C0F6F72, "ldr r3, [pc, #0x38]", 0x0DEFAC, 0x200CBCCC)
    ins(0x0C0F6F86, "strd r2, r2, [r3, #0x58]")

    ins(0x0C0F70D4, "cbz r0, #0xc0f70dc")
    literal(0x0C0F70D6, "ldr r1, [pc, #0xc]", 0x0DF0E4, 0x200CBCCC)
    ins(0x0C0F70D8, "b.w #0xc0e21c4")
    block(0x0C0E21C4, "mov r3, r0", "movs r0, #0", "str.w r1, [r3, #0x5ec]", "bx lr")
    block(0x0C0E22F0, "bne.w #0xc0e24be", "ldr.w r1, [r1, #0x5ec]",
          "mov r8, r0", "mov sb, r2", "cbz r1, #0xc0e230a", "mov r0, r4",
          "bl #0xc0e21d0", "movs r3, #0", "str.w r3, [r4, #0x5ec]")
    block(0x0C0E21D6, "mov r4, r0", "cmp r2, r3", "mov r5, r1")
    block(0x0C0E2280, "movw r2, #0x5ec", "mov r1, r5", "mov r0, r4", "bl #0xc1b5710")

    block(0x0C0F7AD8, "mov.w r0, #0x3e80", "bx lr")
    block(0x0C0F64D6, "ldr r2, [r3, #0x1c]", "cbz r2, #0xc0f64ee",
          "ldr r3, [r3, #0x10]", "cbz r3, #0xc0f64ee", "blx r3",
          "cmp.w r0, #0x3e80", "bne #0xc0f64ee",
          "ldr r3, [r5]", "mov r0, sp", "ldr r3, [r3, #0x1c]", "blx r3")
    ins(0x0C0F7AF0, "push {r3, lr}")
    literal(0x0C0F7AF2, "ldr r0, [pc, #0x14]", 0x0DFB08, 0x2C1B98E4)
    label(0x2C1B98E4, b"anc")
    block(0x0C0F7AF4, "bl #0xc0f61c4", "ldr r3, [r0, #4]",
          "cbz r3, #0xc0f7b00", "movs r0, #0", "pop {r3, pc}")
    block(0x0C0F7B00, "ldr r1, [pc, #8]", "ldr r0, [pc, #0xc]", "bl #0xc1b60c0")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("FIR ANC leak assist: selector, 16 kHz presence-only frame path and 44 data bytes")


if __name__ == "__main__":
    main()
