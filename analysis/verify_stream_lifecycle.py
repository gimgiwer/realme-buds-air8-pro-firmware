#!/usr/bin/env python3
"""Read-only static check of delayed A2DP playback and local stream lifecycle."""
import argparse
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(hashlib.sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def ins(a, mnemonic, args=None):
        p = a - XIP
        decoded = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(decoded is not None and decoded.mnemonic.split(".")[0] == mnemonic,
             f"{a:#x} {mnemonic}")
        if args is not None:
            need(decoded.op_str == args, f"{a:#x} {args} vs {decoded.op_str}")
        return decoded

    def imm(a, mnemonic, n):
        value = ins(a, mnemonic).operands[-1]
        need(value.type == ARM_OP_IMM and value.imm == n, f"{a:#x} immediate {n:#x}")

    def literal(a, expected):
        m = ins(a, "ldr").operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x} literal load")
        p = ((a & ~3) + 4 + m.mem.disp) - XIP
        word, = struct.unpack_from("<I", image, p)
        if isinstance(expected, bytes):
            need(image.startswith(expected, word - FLASH), f"{a:#x} string")
        else:
            need(word == expected, f"{a:#x} literal {word:#x}")

    literal(0x0C14E758, 0x2011E054)
    imm(0x0C14E754, "mov", 0x170)
    ins(0x0C14E75A, "mla", "r0, r2, r0, r3")
    need(struct.unpack_from("<I", image, 0x234A18)[0] == 1000, "RTX tick rate")

    for i, (new_delay, new_recheck) in enumerate((
        (0x0C14C072, 0x0C14C064), (0x0C14C0DA, 0x0C14C0CC), (0x0C14C006, 0x0C14BFF8),
    )):
        for start, callback, name, va, field in (
            (0x209C98, 0x0C1A2CF1, "APP_A2DP_DELAY_PLAY_A2DP_TIMER", new_delay, 0x160),
            (0x209CD4, 0x0C1A0BA5, "APP_CHECK_A2DP_RESTERAMING_TIMER", new_recheck, 0x158),
        ):
            off = start + i * 0x14
            ptr, label, z0, z1, z2 = struct.unpack_from("<5I", image, off)
            need((ptr, z0, z1, z2) == (callback, 0, 0, 0), f"timer descriptor {off:#x}")
            need(image.startswith((name + str(i)).encode() + b"\0", label - FLASH),
                 f"timer name {off:#x}")
            literal(va, off + FLASH)
            imm(va + 2, "bl", 0x0C1ACCD8)
            store = va + (6 if i != 2 and field == 0x160 else 8)
            ins(store, "str", f"r0, [r4, #{field:#x}]")
    ins(0x0C14C070, "mov", "r1, r5")
    for a in (0x0C14C004, 0x0C14C0D8):
        imm(a, "movs", 0)
    ins(0x0C1ACCDC, "ldr", "r0, [r3], #4")
    imm(0x0C1ACCE0, "b", 0x0C1AD36C)
    ins(0x0C1AD0FA, "mov", "r6, r1")
    ins(0x0C1AD12E, "strb", "r6, [r0, #3]")

    # Delayed play gate, timer mechanics, and expiry.
    ins(0x0C1A1FDE, "ldrb", "r2, [r3, #0x50e]")
    imm(0x0C1A1FE2, "cbz", 0x0C1A1FF2)
    ins(0x0C1A1FE4, "ldrb", "r3, [r3, #0x453]")
    imm(0x0C1A1FE8, "cmp", 0xFF)
    imm(0x0C1A1FEA, "beq", 0x0C1A1FF2)
    ins(0x0C1A1FEC, "cmp", "r6, r3")
    imm(0x0C1A1FEE, "bne", 0x0C1A2826)
    imm(0x0C1A2826, "mov", 2000)
    imm(0x0C1A282C, "bl", 0x0C1A1D50)
    ins(0x0C1A1D5C, "ldr", "r0, [r0, #0x160]")
    imm(0x0C1A1D62, "bl", 0x0C1AD3E0)
    imm(0x0C1A1D7C, "bl", 0x0C1AD3BC)
    for a in (0x0C1A1D72, 0x0C1A1D8A, 0x0C1A19E6):
        imm(a, "b", 0x0C1AD398)
    literal(0x0C1AD3AA, 0x0C1AD225)
    ins(0x0C1AD23E, "str", "r1, [r0, #0x14]")
    for a, operands in (
        (0x0C1A2CF6, "r3, [r0, #0x4c]"), (0x0C1A2CFE, "r3, [r0, #0x4d]"),
        (0x0C1A2D0E, "r3, [r0, #0x7d]"), (0x0C1A2D16, "r3, [r4, #0x94]"),
    ):
        ins(a, "ldrb", operands)
    imm(0x0C1A2CFC, "cbz", 0x0C1A2D04)
    imm(0x0C1A2D02, "cbnz", 0x0C1A2D06)
    imm(0x0C1A2D12, "lsls", 31)
    imm(0x0C1A2D14, "bmi", 0x0C1A2D1E)
    imm(0x0C1A2D1A, "cmp", 1)
    imm(0x0C1A2D1C, "bne", 0x0C1A2D04)
    ins(0x0C1A2D24, "strb", "r6, [r4, #0x131]")
    ins(0x0C1A2D28, "strb", "r3, [r4, #0x12f]")
    imm(0x0C1A2D46, "bl", 0x0C1A1A04)
    ins(0x0C1A24B8, "ldr", "r0, [r0, #0x160]")
    imm(0x0C1A24C4, "bne", 0x0C1A283A)
    imm(0x0C1A283E, "bl", 0x0C1AD3BC)

    # Recheck is a different timer, used on a route with streaming byte clear.
    ins(0x0C1A1CD4, "ldrb", "r3, [r5, #0x4d]")
    imm(0x0C1A1CD8, "cbnz", 0x0C1A1CEA)
    imm(0x0C1A1CDA, "movw", 3000)
    imm(0x0C1A1CE6, "b", 0x0C1A19C4)
    ins(0x0C1A19D0, "ldr", "r0, [r0, #0x158]")
    ins(0x0C1A0BCE, "ldrb", "r2, [r4, #0x4d]")
    imm(0x0C1A0BD2, "cmp", 0)
    imm(0x0C1A0BD4, "bne", 0x0C1A0BBC)

    # Stream (0,0), start/stop functions and their tracked state bits.
    for a, name in ((0x0C1A5040, b"open"), (0x0C1A5436, b"start"),
                    (0x0C1A55A0, b"stop"), (0x0C1A56F4, b"close")):
        literal(a, b"af_stream_" + name + b"\0")
    literal(0x0C1A8920, 0x0035F1C1)
    ins(0x0C1A8922, "str", "r3, [sp, #0x64]")
    for a, target in ((0x0C1A8968, 0x0C1A4DC4), (0x0C1A8AFC, 0x0C1A524C),
                      (0x0C1A8BD2, 0x0C1A5490), (0x0C1A8C18, 0x0C1A55C8)):
        imm(a, "bl", target)
    imm(0x0C1A4E34, "cmp", 1)
    imm(0x0C1A4F96, "orr", 2)
    imm(0x0C1A52B8, "cmp", 3)
    imm(0x0C1A535A, "orr", 4)
    imm(0x0C1A54D8, "cmp", 7)
    imm(0x0C1A5514, "and", 0xFB)
    imm(0x0C1A560A, "cmp", 3)
    imm(0x0C1A56B8, "bic", 2)
    print("OK: three A2DP timer pairs, conditional 2000/3000-tick routes, stream 0 lifecycle")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
