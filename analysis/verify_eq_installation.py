#!/usr/bin/env python3
"""Read-only preset, handoff and hardware-writer checks for 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000


def need(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, op, args=None):
        p = a - XIP
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        need(i and i.mnemonic.split(".")[0] == op, f"{op} at {a:#x}")
        if isinstance(args, int):
            operand = i.operands[-1]
            need(operand.type == ARM_OP_IMM and operand.imm == args,
                 f"{op} {args:#x} at {a:#x}")
        elif args is not None:
            need(i.op_str == args, f"{op} {args} vs {i.op_str} at {a:#x}")
        return i

    def lit(a, expected):
        m = ins(a, "ldr").operands[1].mem
        need(m.base == ARM_REG_PC, f"literal load at {a:#x}")
        val, = unpack_from("<I", d, ((a+4) & ~3) + m.disp - XIP)
        need(val == expected, f"literal at {a:#x}")
        return val

    # Bounded selector and flash config pairs.
    ins(0x0C1A82E4, "cmp", 3)
    ins(0x0C1A82E6, "bhi", 0x0C1A839A)
    ins(0x0C1A839A, "bl", 0x0C084830)
    ins(0x0C1A83A0, "ite", "ne")
    ins(0x0C1A83A2, "mov", 3)
    ins(0x0C1A83A6, "mov", 0)
    ins(0x0C1A82F6, "bl", 0x0C084830)
    ins(0x0C1A82FA, "cbz", 0x0C1A8308)
    ins(0x0C084836, "sub", 2)
    ins(0x0C08483A, "clz", "r0, r0")
    ins(0x0C08483E, "lsrs", "r0, r0, #5")
    tables = [lit(a, t) for a, t in (
        (0x0C1A82EA, 0x2C25478C), (0x0C1A82F0, 0x2C25479C),
        (0x0C1A82FC, 0x2C255C0C), (0x0C1A8302, 0x2C255C1C),
    )]
    for side, counts in enumerate(([11, 10, 10, 11], [3, 3, 3, 3])):
        a = unpack_from("<4I", d, tables[side]-FLASH)
        b = unpack_from("<4I", d, tables[side+2]-FLASH)
        for i, (p, q, count) in enumerate(zip(a, b, counts)):
            step = 0x28C
            need(p == 0x2C25332C + step*(4*side+i) and q == p + 8*step + 0x20,
                 f"selector pointer {side}/{i}")
            need(d[p-FLASH:p-FLASH+step] == d[q-FLASH:q-FLASH+step], "duplicate preset")
            need(unpack_from("<i", d, p-FLASH+8)[0] == count, "preset entry count")
    for a in (0x0C1A8320, 0x0C1A8340):
        ins(a, "cmp", 40)
    for a in (0x0C1A8366, 0x0C1A8380):
        ins(a, "cmp", 39)

    # Rate selection and state gate into the normal live updates.
    ins(0x0C1A38D0, "bl", 0x0C0975D0)
    lit(0x0C0975D0, 24576000)
    lit(0x0C0975DC, 22579200)
    lit(0x0C0975EA, 24000000)
    ins(0x0C0975EC, "udiv", "r0, r0, r2")
    for a, p in ((0x0C1A3916, 0x20135974), (0x0C1A392A, 0x20135D38)):
        lit(a, p)
    ins(0x0C1A3930, "movs", 1)
    lit(0x0C1A3934, 0x20135974)
    ins(0x0C1A3936, "bl", 0x0C0B2AC0)
    ins(0x0C1A3A60, "movs", 3)
    ins(0x0C1A3A62, "bl", 0x0C0B2ADC)
    ins(0x0C0B2C12, "strb", "r7, [sb]")
    lit(0x0C0B2B0A, 0x200DE0E9)
    ins(0x0C0B2AC0, "cbz", 0x0C0B2AD4)
    ins(0x0C0B2AC2, "cmp", 1)
    ins(0x0C0B2AC4, "bne", 0x0C0B2AD0)
    lit(0x0C0B2AC6, 0x200DE0E9)
    ins(0x0C0B2ACA, "cbz", 0x0C0B2AD0)
    ins(0x0C0B2ACC, "b", 0x0C0B29C0)
    ins(0x0C1A3B5C, "bl", 0x0C0B2EC0)
    lit(0x0C0B2EE6, 0x200DE0E9)
    ins(0x0C0B2EF2, "strb", "r2, [r4]")

    # Single staging buffer, first install, and timer's coalescing update.
    lit(0x0C0B29CE, 0x200DE108)
    ins(0x0C0B29D0, "mov", 0x788)
    lit(0x0C0B29D6, 0x200DD960)
    ins(0x0C0B29D8, "bl", 0x0C1B5710)
    ins(0x0C0B29DC, "cbnz", 0x0C0B29FC)
    lit(0x0C0B29E0, 0x200DE0FC)
    lit(0x0C0B29E6, 0x200DD1D8)
    ins(0x0C0B29E8, "mov", 0x788)
    ins(0x0C0B29EC, "strb", "r3, [r5]")
    ins(0x0C0B29EE, "bl", 0x0C1B5710)
    ins(0x0C0B2A00, "strb", "r2, [r3]")
    ins(0x0C0B2A0E, "cbz", 0x0C0B2A14)
    ins(0x0C0B2A10, "bl", 0x0C0B26C0)
    ins(0x0C0B2A22, "bl", 0x0C094D74)
    lit(0x0C0B2E2C, 0x0C0B2A49)
    ins(0x0C0B2DF4, "movs", 50)
    ins(0x0C0B2DFC, "bl", 0x0C1B5F70)
    lit(0x0C0B2A54, 0x200DE0FC)
    ins(0x0C0B2A58, "cbz", 0x0C0B2A78)
    ins(0x0C0B2A60, "strb", "r1, [r3]")
    lit(0x0C0B2A64, 0x200DD960)
    ins(0x0C0B2A66, "mov", 0x788)
    lit(0x0C0B2A6A, 0x200DD1D8)
    ins(0x0C0B2A6C, "bl", 0x0C1B5710)
    lit(0x0C0B2A78, 0x200DE108)
    ins(0x0C0B2A7A, "strb", "r4, [r3]")
    ins(0x0C0B2A88, "cbz", 0x0C0B2A8E)
    ins(0x0C0B2A8A, "bl", 0x0C0B26C0)
    ins(0x0C0B2AA0, "b", 0x0C094D74)

    # Stage count, lane gates and alternate register windows.
    lit(0x0C0B26D6, 0x200C8F44)
    ins(0x0C0B26DC, "bmi", 0x0C0B2854)
    ins(0x0C0B26E4, "bmi", 0x0C0B283E)
    for a, p, b in (
        (0x0C0B2840, 0x200DD59C, 0x0C0B2846),
        (0x0C0B2856, 0x200DD1D8, 0x0C0B285C),
    ):
        lit(a, p)
        ins(b, "bl", 0x0C0B2618)
    ins(0x0C0B261C, "ldrh", "r8, [r1, #2]")
    ins(0x0C0B2632, "ble", 0x0C0B26A8)
    ins(0x0C0B2638, "strh", "r6, [r0, #2]")
    lit(0x0C0B26E8, 0x200DE12C)
    ins(0x0C0B26F2, "bne", 0x0C0B2772)
    for a, p, b in (
        (0x0C0B28DC, 0x40305400, 0x0C0B28DE),
        (0x0C0B290A, 0x40305590, 0x0C0B290C),
        (0x0C0B2888, 0x40305000, 0x0C0B288A),
        (0x0C0B28B6, 0x40305190, 0x0C0B28B8),
    ):
        lit(a, p)
        ins(b, "bl", 0x0C0B25C8)
    lit(0x0C0B2724, 0x40300000)
    ins(0x0C0B272A, "orr", 4)
    ins(0x0C0B272E, "str", "r3, [r2, #0x258]")
    ins(0x0C0B276C, "strb", "r3, [r6]")
    ins(0x0C0B27A6, "orr", 2)
    ins(0x0C0B27AA, "str", "r3, [r2, #0x258]")
    ins(0x0C0B27E0, "strb", "r3, [r6]")

    # Convert the six-word RAM slot to five MMIO words, in address order.
    for a, op, args in (
        (0x0C0B25C8, "ldrh", "r3, [r1, #2]"),
        (0x0C0B25D0, "add", "ip, r3, r3, lsl #1"),
        (0x0C0B25D4, "add", "ip, r1, ip, lsl #3"),
        (0x0C0B25D8, "ldr", "r4, [ip, #0x14]"),
        (0x0C0B25DC, "add", "r2, r3, r3, lsl #2"),
        (0x0C0B25E0, "rsbs", "r4, r4, #0"),
        (0x0C0B25E2, "str", "r4, [r0, r2, lsl #2]"),
        (0x0C0B25E6, "ldr", "r4, [ip, #0x18]"),
        (0x0C0B25EA, "add", "r2, r0, r2, lsl #2"),
        (0x0C0B25EE, "rsbs", "r4, r4, #0"),
        (0x0C0B25F0, "str", "r4, [r2, #4]"),
        (0x0C0B25F2, "ldr", "r4, [ip, #4]"),
        (0x0C0B25F8, "str", "r4, [r2, #0x10]"),
        (0x0C0B25FA, "ldr", "r5, [ip, #8]"),
        (0x0C0B2600, "str", "r5, [r2, #8]"),
        (0x0C0B2602, "ldr", "r5, [ip, #0xc]"),
        (0x0C0B2608, "str", "r5, [r2, #0xc]"),
    ):
        ins(a, op, args)
    print("OK: eight duplicate preset pairs, coefficient staging and five-word hardware writes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
