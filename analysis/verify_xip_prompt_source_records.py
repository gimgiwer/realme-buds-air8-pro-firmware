#!/usr/bin/env python3
"""Verify local prompt records and nominal consumers without executing the image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
CAT = 0x21ED20
SPANS = (
    (0x20BD48, 0x20BD54, "prompt-decoder-rate-lookup"),
    (0x20C564, 0x20C570, "prompt-mutex-name"),
    (0x232A54, 0x232A64, "prompt-mutex-attributes"),
)
NAME = FLASH + SPANS[1][0]


def verify(data):
    def check(test, note):
        if not test:
            raise ValueError(f"Evidence mismatch: {note}")

    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(pc, mnemonic, operand=None):
        if 0x002B9B20 <= pc < 0x002C8100:
            pos = 0x00B5A8 + pc - 0x002B9B20  # Main RAM2 executable alias.
        elif 0x0035C000 <= pc < 0x0035F540:
            pos = 0x019B88 + pc - 0x0035C000  # Main upper RAM executable alias.
        else:
            pos = pc - XIP
        check(0 <= pos <= len(data) - 4, f"mapped PC {pc:#x}")
        i = next(md.disasm(data[pos:pos + 4], pc, count=1), None)
        check(i is not None and i.mnemonic == mnemonic, f"{mnemonic} at {pc:#x}")
        if isinstance(operand, int):
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == operand, f"target/value at {pc:#x}")
        elif operand is not None:
            check(i.op_str == operand, f"operands at {pc:#x}")
        return i

    def lit(pc, mnemonic):
        i = ins(pc, mnemonic)
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {pc:#x}")
        location = ((pc + 4) & ~3) + op.mem.disp - XIP
        return unpack_from("<I", data, location)[0]

    check(all(0x1FBF74 <= a < b <= 0x23E104 for a, b, _ in SPANS)
          and all(SPANS[i - 1][1] <= SPANS[i][0] for i in range(1, len(SPANS))),
          "three disjoint Main XIP annotations")
    check(SPANS[0][1] == 0x20BD54 and (SPANS[1][0], SPANS[1][1]) == (0x20C564, 0x20C570)
          and (SPANS[2][0], SPANS[2][1]) == (0x232A54, 0x232A64), "SBC-boundary neighbors")

    # Stock playback setup queries the local stream-info structure.
    for pc, op, args in (
        (0x0C1ABBF8, "ldrb.w", "r8, [r1, #8]"),
        (0x0C1ABCE0, "bl", 0x0C1B5540), (0x0C1ABCE8, "add", "r1, sp, #0x18"),
        (0x0C1ABCEA, "bl", 0x0C1B5C80), (0x0035E826, "adds", 8),
        (0x0035E828, "ldm", "r0, {r0, r1, r2}"), (0x0035E82A, "stm.w", "r3, {r0, r1, r2}"),
        (0x0C1ABCEE, "ldrb.w", "r3, [sp, #0x19]"), (0x0C1ABCF4, "subs", 1),
        (0x0C1ABCF6, "uxtb", "r3, r3"), (0x0C1ABCF8, "cmp", 2),
        (0x0C1ABCFA, "itet", "ls"), (0x0C1ABCFE, "mov.w", 16000),
        (0x0C1ABD02, "ldr.w", "fp, [r2, r3, lsl #2]"),
        (0x0C1ABD14, "cmp.w", 0x2E), (0x0C1ABD1C, "itt", "ne"),
        (0x0C1ABD20, "ldr.w", "fp, [r3]"), (0x0C1ABD32, "str.w", "fp, [sp, #0x28]"),
        (0x0C1ABD78, "add", "r2, sp, #0x24"), (0x0C1ABD7C, "bl", 0x0C1A4DC4),
    ):
        ins(pc, op, args)
    check(lit(0x0C1B5C82, "ldr") == 0x0035E819 and lit(0x0C1B5542, "ldr") == 0x0035E991,
          "local SBC info/initialization veneer targets")
    check(lit(0x0C1ABCFC, "ldr") == FLASH + SPANS[0][0]
          and unpack_from("<3I", data, SPANS[0][0]) == (32000, 44100, 48000),
          "three little-endian decoder rate words")
    check(lit(0x0C1ABD1E, "ldr") == 0x200CE1C8
          and unpack_from("<I", data, 0x24414C)[0] == 16000, "ordinary playback RAM default")

    # The number-like source path uses a decimal digit as physical row index.
    check(lit(0x0C1ABC5E, "ldr") == 0x2013C4D0
          and lit(0x0C1ABC6C, "ldr") == lit(0x0C1AABCA, "ldr.w") == 0x2013C4D4
          and lit(0x0C1ABC6E, "ldr") == lit(0x0C1AAC2C, "ldr") == 0x2013C510
          and lit(0x0C1ABC70, "ldr") == FLASH + CAT
          and lit(0x0C1ABC72, "ldr.w") == 0x2013C558
          and lit(0x0C1B5B72, "ldr") == 0x002BD9B7, "source state/strlen/catalogue")
    for pc, op, args in (
        (0x0C1ABC56, "cmp", 0x16), (0x0C1ABC58, "bne.w", 0x0C1ABE4A),
        (0x0C1ABC66, "cmp", 0), (0x0C1ABC68, "bne.w", 0x0C1AC014),
        (0x0C1ABC76, "str", "r0, [r2]"), (0x0C1ABC78, "movs", 32),
        (0x0C1ABC7C, "bl", 0x0C1B5CE0), (0x0C1ABC82, "bl", 0x0C1B5B70),
        (0x002BD9B8, "ldrb", "r2, [r3], #1"), (0x002BD9BC, "cmp", 0),
        (0x002BD9BE, "bne", 0x002BD9B8),
        (0x0C1ABC86, "str", "r0, [r4]"), (0x0C1ABC8A, "add.w", 11),
        (0x0C1ABC92, "ldrsb", "r3, [fp], #1"), (0x0C1ABC96, "subs", 48),
        (0x0C1ABC9A, "strb", "r3, [r2, #1]!"),
        (0x0C1AAC30, "ldrb", "r2, [r2, #0xc]"),
        (0x0C1AAC36, "add.w", "r1, r3, r2, lsl #3"),
        (0x0C1AAC3A, "ldr.w", "r6, [r3, r2, lsl #3]"),
        (0x0C1AAC3E, "ldr.w", "r8, [r1, #4]"),
        (0x0C1AAC42, "bl", 0x0C1B62B0),
        (0x0C1AABE2, "adds", "r1, r6, r2"), (0x0C1AABE4, "sub.w", "r6, r8, r2"),
        (0x0C1AABE8, "cmp", "r6, r0"), (0x0C1AABEC, "mov", "r6, r0"),
        (0x0C1AABFA, "bl", 0x0C1B56C0), (0x0C1AAC08, "cmp", "r8, r6"),
        (0x0C1AAC12, "str.w", "r6, [sb, #8]"),
        (0x0C1AAC18, "str.w", "r3, [sb, #8]"), (0x0C1AAC22, "adds", 1),
        (0x0C1AAC24, "str.w", "r2, [sb, #4]"),
        (0x0C1AAC4E, "bl", 0x0C1AA71C), (0x0C1AA71C, "push.w", None),
    ):
        ins(pc, op, args)
    catalogue = tuple(unpack_from("<II", data, CAT + 8*i) for i in range(60))
    check(catalogue[:10] == tuple((NAME + (12 if i in (3, 7, 8) else 0), 0)
                                 for i in range(10)), "all ten decimal source lengths are zero")
    check(tuple(i for i, pair in enumerate(catalogue) if pair == (NAME, 0)) ==
          (0, 1, 2, 4, 5, 6, 9, 12, 13, 15, 18, 19, 20, 21, 27),
          "15 zero-length catalogue placeholders at the mutex name")

    # A fully referenced non-audio string and mutex descriptor between SBC runs.
    check(data[SPANS[1][0]:SPANS[1][1]] == b"promptMutex\0"
          and unpack_from("<4I", data, SPANS[2][0]) == (NAME, 0xB, 0, 0), "promptMutex records")
    check(lit(0x0C1AC12E, "ldr") == FLASH + SPANS[2][0]
          and lit(0x0C1AC11E, "ldr") == lit(0x0C1AB576, "ldr") == 0x2013CBC0
          and lit(0x0C1ACAF8, "ldr.w") == 0x0C1AC7B9, "creation and saved mutex handle")
    for pc, op, args in (
        (0x0C1AC130, "bl", 0x0C1ACCE8), (0x0C1AC134, "str", "r0, [r4]"),
        (0x0C1ACCEA, "b.w", 0x0C1ACAE0),
        (0x0C1AC7BE, "ldrd", "r2, r5, [r4]"), (0x0C1AC7C2, "ldr", "r0, [r0, #8]"),
        (0x0C1AC7CC, "ldr", "r1, [r4, #0xc]"), (0x0C1AC7E0, "strb", "r5, [r0, #3]"),
        (0x0C1AC7E2, "str", "r2, [r0, #4]"), (0x0C1AB57E, "ldr", "r0, [r7]"),
        (0x0C1AB580, "bl", 0x0C1ACB04), (0x0C1AB5BE, "bl", 0x0C1AA8D8),
        (0x0C1AB5C2, "ldr", "r0, [r7]"), (0x0C1AB5CA, "b.w", 0x0C1ACB28),
    ):
        ins(pc, op, args)

    # Count distinct resolver arms, not raw occurrences of a pointer.
    cases = {
        0x00: 0x0C1AB956, 0x01: 0x0C1AB948, 0x03: 0x0C1AB92C, 0x04: 0x0C1ABB12,
        0x05: 0x0C1ABB08, 0x07: 0x0C1ABAF4, 0x08: 0x0C1ABAEA, 0x09: 0x0C1ABAE0,
        0x0C: 0x0C1ABABE, 0x0E: 0x0C1ABAA6, 0x11: 0x0C1ABA82, 0x12: 0x0C1ABA76,
        0x13: 0x0C1ABA6A, 0x14: 0x0C1ABA5E, 0x1D: 0x0C1AB972,
    }
    ins(0x0C1AB640, "movs", "r3, #0")
    ins(0x0C1AB650, "tbh", "[pc, r0, lsl #1]")
    ins(0x0C1AB720, "str", "r3, [r2]")
    for ident, load in cases.items():
        target = 0x0C1AB654 + 2 * unpack_from("<H", data, 0x193654 + 2*ident)[0]
        check(lit(target, "ldr") == 0x2013C4D0 and lit(load, "ldr") == NAME,
              f"fixed resolver placeholder {ident:#x}")
        ins(target+2, "ldr", "r3, [r3]")
        if load == target+6:
            ins(target+4, "cbnz", 0x0C1ABB32)
        else:
            check(load in (target+8, target+10), f"literal reach at {target:#x}")
            ins(target+4, "cmp", "r3, #0")
            ins(target+6, "bne" if load == target+8 else "bne.w", 0x0C1ABB32)
        ins(load+2, "b", 0x0C1AB716)
    print("Prompt source: decimal rows 0-9 all zero length; 15 catalogue placeholders and 15 fixed IDs point to promptMutex")
    print("Local output rate table: 32000/44100/48000, fallback 16000; request 0x2e retains the decoded rate")
    print(f"{len(SPANS)} exact Main XIP spans, {sum(b-a for a,b,_ in SPANS)} documented bytes")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        p.error(str(exc))
