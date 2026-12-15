#!/usr/bin/env python3
"""Read-only static check of 1.1.0.90 resident A2DP work notifications."""
import argparse
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
OVERLAY = 0x00200B80


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(hashlib.sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    table = struct.unpack_from("<52I", image, 0x1C1414)

    def off(a, slot=None):
        if slot is not None:
            start, end = table[26 + slot], table[39 + slot]
            need(OVERLAY <= a < OVERLAY + end - start, "overlay range")
            return start - FLASH + a - OVERLAY
        for start, end, file_start in (
            (0x00200000, 0x00200B78, 0x1D0C8), (0x002B0200, 0x002B96F8, 0x20B0),
            (0x002B9B20, 0x002C8100, 0xB5A8), (XIP, 0x0C25C65C, 0),
        ):
            if start <= a < end:
                return a - start + file_start
        raise ValueError(f"Unmapped address {a:#x}")

    def ins(a, mnemonic, args=None, slot=None):
        p = off(a, slot)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i is not None and i.mnemonic.split(".")[0] == mnemonic, f"{a:#x} {mnemonic}")
        if args is not None:
            need(i.op_str == args, f"{a:#x} {args} vs {i.op_str}")
        return i

    def imm(a, mn, expected, slot=None):
        op = ins(a, mn, slot=slot).operands[-1]
        need(op.type == ARM_OP_IMM and op.imm == expected, f"{a:#x} immediate {expected:#x}")

    def literal(a, expected):
        m = ins(a, "ldr").operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x} PC literal")
        dest = off((a & ~3) + 4 + m.mem.disp)
        need(struct.unpack_from("<I", image, dest)[0] == expected, f"{a:#x} literal {expected:#x}")

    # Task 0 registration and two independent ready bytes.
    literal(0x0C1038B8, 0x2010163C)
    literal(0x0C1038BA, 0x20101640)
    literal(0x0C1038D0, 0x200C5F60)
    imm(0x0C1038D2, "bl", 0x0C1B5F80)
    literal(0x0C1B5F82, 0x002B28A1)
    need(struct.unpack_from("<5I", image, 0x179E8) ==
         (0, 0x002008C1, 0, 0, 0x00200841), "job descriptor words")
    literal(0x002B28B8, 0x200DE140)
    ins(0x002B28BA, "add", "r3, r0, r0, lsl #2")
    ins(0x002B28C6, "add", "r3, r5, r3, lsl #2")
    ins(0x002B28D6, "ldr", "r2, [r1, #4]")
    ins(0x002B28D8, "str", "r2, [r3, #4]")
    literal(0x002B287C, 0x200DE13C)
    ins(0x002B287E, "strb", "r5, [r3]")
    imm(0x002B2880, "bl", 0x00200754)
    literal(0x002C3E0C, 0x20101640)
    imm(0x002C3E6C, "bl", 0x00200850)
    imm(0x002C3E70, "movs", 1)
    ins(0x002C3E74, "strb", "r3, [r6]")

    # Representative calls prove all four wrappers use the resident helpers.
    for slot, submit, peek, release, reset in (
        (1, 0x00200D34, 0x00200D5A, 0x00200D82, 0x00200F06),
        (4, 0x00200E42, 0x00200DE6, 0x00200E14, 0x00200F4C),
        (6, 0x00208F76, 0x00208F98, 0x00208FC8, 0x002090F6),
        (8, 0x00200E8A, 0x00200EAC, 0x00200EDC, 0x0020100A),
    ):
        for a, target in zip((submit, peek, release, reset),
                             (0x002C3EA8, 0x002C4044, 0x002C40BC, 0x002C4034)):
            imm(a, "bl", target, slot)
    literal(0x002C3EBA, 0x200102E6)
    ins(0x002C3F66, "strh", "r3, [r7]")
    imm(0x002C4064, "bhi", 0x002C4078)
    imm(0x002C4068, "beq", 0x002C4088)
    ins(0x002C406C, "str", "r5, [r0]")
    ins(0x002C4074, "str", "r3, [r1]")
    imm(0x002C407A, "bl", 0x002B2A08)
    ins(0x002C40DC, "strb", "r0, [r5, r3]")
    ins(0x002C40EC, "strb", "r3, [r4]")
    imm(0x002C40EE, "bl", 0x002B2A08)

    # Event 0, one-byte message through channel 0, and later completion handling.
    literal(0x002B2A08, 0x200DE13C)
    literal(0x002B2A0E, 0x200102C4)
    imm(0x002B2A2A, "cbz", 0x002B2A44)
    ins(0x002B2A32, "strb", "r2, [r1, #1]")
    literal(0x002B2A44, 0x200102E4)
    ins(0x002B2A46, "strb", "r2, [r1, #1]!")
    imm(0x002B2A4E, "bl", 0x002B7860)
    literal(0x002B7862, 0x0C09545D)
    literal(0x002B2912, 0x00200631)
    literal(0x002B2862, 0x002005F1)
    ins(0x002B2864, "mov", "r0, r4")
    imm(0x002B2866, "bl", 0x00200218)
    ins(0x00200648, "strb", "r3, [r4]")
    imm(0x0020064C, "movs", 1)
    imm(0x0020064E, "movs", 0)
    imm(0x00200652, "bl", 0x00200B58)
    literal(0x00200B5A, 0x0C09545D)
    imm(0x002005FA, "lsrs", 4)
    imm(0x00200600, "and", 15)
    ins(0x00200612, "strb", "ip, [r3, #7]")
    ins(0x00200618, "strb", "ip, [r6, #6]")
    literal(0x00200766, 0x200102C4)
    ins(0x0020077E, "ldrb", "r7, [sl, #6]")
    ins(0x00200782, "strb", "r5, [sl, #6]")
    ins(0x00200792, "ldrh", "r3, [r4, #0x10]")
    literal(0x002007A6, 0x200DE140)
    ins(0x002007C0, "ldr", "r3, [sb, #4]")
    ins(0x002007C8, "blx", "r3")
    imm(0x002007D6, "add", 0x14)
    ins(0x0020081E, "wfi")

    # Queue reset is deferred; the resident decoder loop has a separate ready check.
    literal(0x002C4036, 0x200102FC)
    imm(0x002C4034, "movs", 1)
    ins(0x002C403A, "strb", "r2, [r3]")
    imm(0x002C403C, "b", 0x002B2A08)
    literal(0x002008C0, 0x20101640)
    imm(0x002008C4, "cbz", 0x002008F0)
    literal(0x002008C8, 0x2010163C)
    ins(0x002008DA, "blx", "r3")
    imm(0x002008DE, "beq", 0x002008D8)
    literal(0x002008E0, 0x200102FC)
    imm(0x002008E8, "bl", 0x00200850)
    literal(0x00200878, 0x200102FC)
    ins(0x00200880, "strb", "r2, [r3]")
    literal(0x00200900, 0x200102FC)
    imm(0x00200904, "cbnz", 0x00200934)
    imm(0x002C404A, "cbnz", 0x002C40A6)
    imm(0x002C40C2, "cbnz", 0x002C40FA)
    print("OK: four overlay call paths, A2DP event 0, resident dispatch and deferred reset")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
