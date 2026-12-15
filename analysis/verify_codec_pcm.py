#!/usr/bin/env python3
"""Verify normal A2DP MCU PCM routing and level checks in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if 0x0035C000 <= addr < 0x0035F540:
            return 0x19B88 + addr - 0x0035C000
        if 0x0C073C6C <= addr < 0x0C1E0E10:
            return addr - 0x0C018000
        raise ValueError(f"Unmapped address {addr:#x}")

    def ins(a, op, args=None):
        p = off(a)
        i = next(md.disasm(data[p:p+4], a, count=1), None)
        check(i and i.mnemonic.split(".")[0] == op, f"{op} at {a:#x}")
        if isinstance(args, int):
            operand = i.operands[-1]
            check(operand.type == ARM_OP_IMM and operand.imm == args, f"{op} {args:#x} at {a:#x}")
        elif args is not None:
            check(i.op_str == args, f"{op} {args} vs {i.op_str} at {a:#x}")
        return i

    def literal(a, expected):
        m = ins(a, "ldr").operands[1].mem
        check(m.base == ARM_REG_PC, f"literal load at {a:#x}")
        value, = unpack_from("<I", data, off(((a+4) & ~3) + m.disp))
        if isinstance(expected, bytes):
            check(data.startswith(expected, value-0x2C018000), f"string at {value:#x}")
        else:
            check(value == expected, f"literal at {a:#x}")
        return value

    # Main setup and the actual callback bridge.
    literal(0x0C1A8920, 0x0035F1C1)
    ins(0x0C1A893C, "movs", 24)
    ins(0x0C1A8942, "strb", "r3, [sp, #0x59]")
    ins(0x0C1A8DDA, "b", 0x0C1A893C)
    ins(0x0C1A89C6, "movs", 2)
    ins(0x0C1A89C8, "strb", "r3, [sp, #0x3c]")
    ins(0x0C1A89CC, "ldrb", "r3, [sp, #0x59]")
    ins(0x0C1A89D0, "strb", "r3, [sp, #0x3d]")
    ins(0x0C1A8A70, "add", "r2, sp, #0x38")
    ins(0x0C1A8A78, "bl", 0x0C1027CC)
    ins(0x0035F22C, "bl", 0x0035F388)
    literal(0x0035F38A, 0x0C102C21)
    ins(0x0035F390, "bx", "ip")
    ins(0x0035F24E, "bl", 0x002C438C)
    literal(0x0C102C28, 0x201002D8)
    literal(0x0C102C40, 0x20100270)
    ins(0x0C102C2C, "mov", "r5, r2")
    ins(0x0C102C2E, "mov", "r7, r1")

    # The copied record is not a permanent source of the stream width.
    ins(0x0C1029A8, "bl", 0x0C1B5DE0)
    literal(0x0C1B5DE2, 0x0035EEB9)
    ins(0x0035EEBE, "bl", 0x0035F3E8)
    literal(0x0035F3EA, 0x0C14E751)
    ins(0x0035EEC2, "ldrb", "r0, [r0, #0x49]")
    ins(0x0C1029B6, "strb", "r0, [sp, #0x11]")
    ins(0x0C102B74, "b", 0x0C1029D0)
    ins(0x0C1029DA, "ldrb", "r3, [r5, #5]")
    ins(0x0C1029DC, "strb", "r3, [sp, #0x11]")
    for p in (0x050C00, 0x050EB0):
        check(data[p+5] == 16, f"SBC/AAC width at {p:#x}")
    literal(0x0C1029F2, 0x20100300)
    ins(0x0C1029F4, "add", "ip, sp, #0xc")

    # Equal widths vs 16-bit decoder and 24-bit output in 32-bit words.
    ins(0x0C102E8E, "ldrb", "r1, [r4, #5]")
    ins(0x0C102E90, "ldrb", "r2, [r4, #0x2d]")
    ins(0x0C102E94, "cmp", 24)
    ins(0x0C102E96, "beq", 0x0C10322C)
    ins(0x0C102E9A, "cmp", "r1, r2")
    ins(0x0C102E9C, "bne", 0x0C1037C0)
    literal(0x0C1037C0, b"[PLAYBACK] output bit_depth")
    ins(0x0C102EA0, "mov", "r1, r5")
    ins(0x0C102EA4, "ldr", "r2, [r4, #0x58]")
    ins(0x0C102EA6, "blx", "r2")
    ins(0x0C10322C, "cmp", 16)
    ins(0x0C10322E, "bne", 0x0C102E9A)
    ins(0x0C103232, "lsr", "fp, r5, #1")
    ins(0x0C103236, "mov", "r1, fp")
    ins(0x0C103238, "ldr", "r3, [r4, #0x58]")
    ins(0x0C10323C, "blx", "r3")
    ins(0x0C10326E, "lsrs", "r0, r5, #2")
    ins(0x0C10327A, "ldrsh", "r3, [r1, #-0x2]!")
    ins(0x0C10327E, "lsls", "r3, r3, #8")
    ins(0x0C103282, "str", "r3, [r0, #-0x4]!")
    ins(0x0C103286, "bne", 0x0C10327A)

    # Channel routing. Decode individual instructions outside IT blocks.
    ins(0x0C102F12, "cmp", 2)
    ins(0x0C102F14, "ite", "ne")
    ins(0x0C102F16, "ldrb", "r2, [r4, #0x18]")
    ins(0x0C102F18, "ldrb", "r2, [sb, #0x40]")
    ins(0x0C102F30, "cmp", 2)
    ins(0x0C102F32, "bne", 0x0C1037B6)
    literal(0x0C1037BA, b"a2dp_audio_channel_select\0")
    literal(0x0C102F50, 0x201002D5)
    literal(0x0C1032E4, 0x201002D5)
    ins(0x0C102F56, "strb", "r2, [r3]")
    for a, code, b, target in (
        (0x0C102F3E, 2, 0x0C102F44, 0x0C103366),
        (0x0C102F48, 3, 0x0C102F4A, 0x0C1033CA),
        (0x0C102F4E, 1, 0x0C102F52, 0x0C103384),
        (0x0C1032D2, 2, 0x0C1032D8, 0x0C10346A),
        (0x0C1032DC, 3, 0x0C1032DE, 0x0C103488),
        (0x0C103386, 2, 0x0C103388, 0x0C103506),
        (0x0C10338C, 3, 0x0C10338E, 0x0C1034E0),
        (0x0C1032EC, 2, 0x0C1032EE, 0x0C103592),
        (0x0C1032F2, 3, 0x0C1032F4, 0x0C10356C),
    ):
        ins(a, "cmp", code)
        ins(b, "beq", target)
    ins(0x0C1032E2, "cmp", 1)
    ins(0x0C1032E6, "bne", 0x0C102F56)
    for a, src, dst in (
        (0x0C103372, 4, 6), (0x0C1033D6, 2, 8),
        (0x0C10351A, 4, 6), (0x0C1034F4, 2, 8),
        (0x0C103478, 8, 12), (0x0C103498, 4, 16),
        (0x0C1035A6, 8, 12), (0x0C103580, 4, 16),
    ):
        half = dst < 10
        load = ins(a, "ldrh" if half else "ldr")
        step = ins(a+4, "adds", 4 if half else 8)
        store = ins(a+6, "strh" if half else "str")
        check(load.operands[1].mem.disp == -src and store.operands[1].mem.disp == -dst
              and load.operands[1].mem.base == step.operands[0].reg == store.operands[1].mem.base
              and load.operands[0].reg == store.operands[0].reg, f"copy at {a:#x}")
    ins(0x0C103504, "b", 0x0C10339E)
    ins(0x0C103590, "b", 0x0C103304)
    ins(0x0C1033A8, "ldrsh")
    ins(0x0C1033AC, "ldrsh")
    ins(0x0C1033B6, "asrs", 1)
    ins(0x0C1033BA, "strh")
    ins(0x0C1033BE, "strh")
    ins(0x0C103308, "ldrd")
    ins(0x0C103310, "asrs", 1)
    ins(0x0C103314, "strd", "r1, r1, [ip, #-0x8]")

    # Byte screening and the distinct, post-routing sample accumulator.
    ins(0x0C102F22, "bl", 0x0C078178)
    ins(0x0C078188, "ldrb")
    ins(0x0C07818C, "subs", 4)
    ins(0x0C07818E, "uxtb")
    ins(0x0C078190, "cmp", 248)
    ins(0x0C078192, "bhi", 0x0C078184)
    ins(0x0C0781C2, "cmp", 14)
    ins(0x0C0781C4, "bls", 0x0C0781A8)
    ins(0x0C102F6E, "bl", 0x0C101A98)
    literal(0x0C101AE6, 0x20100220)
    ins(0x0C101B22, "ldrsh")
    ins(0x0C101B2C, "asr", 8)
    ins(0x0C101B4E, "cmp", 500)
    ins(0x0C101B5C, "movw", 10000)
    ins(0x0C101B66, "ite", "hs")
    ins(0x0C101B74, "vstr", "d8, [r4, #8]")
    check(unpack_from("<Q", data, off(0x0C101BC8))[0] == 0, "sum reset")
    ins(0x0C101B82, "bls", 0x0C101AF0)
    k = literal(0x0C101ACA, 0x10624DD3)
    for rate in (44100, 48000, 96000, 192000):
        check((4*rate*k) >> 37 == 4*rate//500, f"block threshold at {rate}")
    print("OK: PCM widths, routing and transition copies, byte and sample checks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
