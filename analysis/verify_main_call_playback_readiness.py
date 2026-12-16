#!/usr/bin/env python3
"""Verify the stock call-playback zero-fill route and nominal PCM staging."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
MAPPINGS = (
    (XIP, 0x0C1E0E10, 0),
    (0x002B0200, 0x002B96F8, 0x0020B0),
    (0x0035C000, 0x0035F540, 0x019B88),
)
SPANS = (
    (0x0E7B64, 0x0E7B68),
    (0x0E7C2C, 0x0E7C30),
    (0x0E7C30, 0x0E7C3C),
    (0x0E7C44, 0x0E7C54),
    (0x0E80FC, 0x0E8100),
    (0x0E819C, 0x0E81A0),
    (0x19DCEC, 0x19DCF0),
)


def verify(image):
    def expect(test, what):
        if not test:
            raise ValueError(f"Evidence mismatch: {what}")

    expect(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def offset(address):
        for lo, hi, first in MAPPINGS:
            if lo <= address < hi:
                return first + address - lo
        raise ValueError(f"Unmapped witness {address:#x}")

    def ins(pc, mnemonic, operand=None):
        p = offset(pc)
        i = next(md.disasm(image[p:p+4], pc, count=1), None)
        expect(i is not None and i.mnemonic == mnemonic, f"{mnemonic} at {pc:#x}")
        if isinstance(operand, int):
            op = i.operands[-1]
            expect(op.type == ARM_OP_IMM and op.imm == operand, f"target/value at {pc:#x}")
        elif operand is not None:
            expect(i.op_str == operand, f"operands at {pc:#x}")
        return i

    def literal(pc, reg, address, value):
        i = ins(pc, "ldr")
        op = i.operands[1]
        expect(i.reg_name(i.operands[0].reg) == reg, f"literal destination at {pc:#x}")
        expect(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {pc:#x}")
        expect(((pc+4)&~3) + op.mem.disp == address, f"literal address at {pc:#x}")
        expect(unpack_from("<I", image, offset(address))[0] == value, f"literal word at {address:#x}")

    annotated = (
        (0x0C0FFB4A, "r3", 0x0C0FFB64, 0x200FE320),
        (0x0C0FFB6A, "r4", 0x0C0FFC2C, 0x200FE2F0),
        (0x0C0FFB76, "r3", 0x0C0FFC30, 0x200FE2FC),
        (0x0C0FFB78, "r6", 0x0C0FFC34, 0x200FE330),
        (0x0C0FFB84, "r2", 0x0C0FFC38, 0x200FE2EC),
        (0x0C0FFBC4, "r3", 0x0C0FFC44, 0x200FE304),
        (0x0C0FFBCA, "r3", 0x0C0FFC48, 0x200FE2F4),
        (0x0C0FFBEA, "r3", 0x0C0FFC4C, 0x200FE338),
        (0x0C0FFBF0, "r2", 0x0C0FFC50, 0x200FE314),
        (0x0C0FFFE0, "r3", 0x0C1000FC, 0x200FE2F0),
        (0x0C100174, "r3", 0x0C10019C, 0x200FE2F0),
        (0x0C1B5CE2, "r0", 0x0C1B5CEC, 0x002B028D),
    )
    for site in annotated:
        literal(*site)
    expect(all(a < b and not a % 4 and not b % 4 for a, b in SPANS), "aligned nonempty spans")
    previous_end = 0
    for first, last in SPANS:
        expect(previous_end <= first, "disjoint spans")
        previous_end = last
    expect(
        tuple(sorted(offset(addr) for _, _, addr, _ in annotated))
        == tuple(p for a, b in SPANS for p in range(a, b, 4)),
        "each annotated word has a verified load",
    )

    for site in (
        (0x0C1A7EF8, "r3", 0x0C1A8008, 0x2013BF10),
        (0x0C1A7F08, "r6", 0x0C1A8014, 0x2013BF18),
        (0x0C1A7F8A, "r7", 0x0C1A8024, 0x2013BEEC),
        (0x0C1A7F9E, "r3", 0x0C1A8028, 0x2013BF7C),
        (0x0C0FFB54, "r3", 0x0C0FFB64, 0x200FE320),
        (0x0C0FFBF2, "r3", 0x0C0FFC44, 0x200FE304),
        (0x0C1B5BB2, "r0", 0x0C1B5BBC, 0x0035F1A9),
        (0x0035F1A8, "r3", 0x0035F1B0, 0x2013BF89),
        (0x002B028C, "r3", 0x002B0294, 0x2200FF58),
    ):
        literal(*site)

    # Pin the caller-side units and preserve the distinction between inner and outer returns.
    for site in (
        (0x0C1A7EFC, "ldr", "r4, [r3]"),
        (0x0C1A7F00, "subs", "r2, r4, r7"),
        (0x0C1A7F02, "it", "ne"),
        (0x0C1A7F04, "movs", "r2, #1"),
        (0x0C1A7F10, "ldr", "r3, [r6]"),
        (0x0C1A7F14, "mul", "r3, r2, r3"),
        (0x0C1A7F2C, "add.w", "r4, r4, r3, lsr #1"),
        (0x0C1A7F8C, "ldr", "r3, [r6]"),
        (0x0C1A7F8E, "ldrb", "r2, [r7]"),
        (0x0C1A7F92, "udiv", "r3, r3, r2"),
        (0x0C1A7F96, "mov", "r2, r4"),
        (0x0C1A7F98, "lsrs", "r3, r3, #1"),
        (0x0C1A7F9A, "bl", 0x0C0FFB68),
        (0x0C1A7FA2, "cbz", 0x0C1A7FC6),
        (0x0C1A7FB0, "blx", "r3"),
        (0x0C1A7FB2, "mov", "r0, r5"),
        (0x0C1A7FC8, "cmp", "r3, #2"),
        (0x0C1A7FCA, "bne", 0x0C1A7FB2),
        (0x0C0FFB6C, "mov", "r5, r2"),
        (0x0C0FFB6E, "ldrb", "r4, [r4]"),
        (0x0C0FFB72, "cmp", "r4, #0"),
        (0x0C0FFB74, "beq", 0x0C0FFC14),
        (0x0C0FFC14, "mov", "r2, r3"),
        (0x0C0FFC16, "mov", "r1, r4"),
        (0x0C0FFC18, "mov", "r0, r5"),
        (0x0C0FFC1A, "bl", 0x0C1B5CE0),
        (0x0C0FFC1E, "movs", "r0, #0"),
        (0x0C0FFC20, "add", "sp, #0xc"),
        (0x0C0FFC22, "pop", "{r4, r5, r6, r7, pc}"),
        (0x0C1B5CE0, "push", "{r0}"),
        (0x0C1B5CE4, "mov", "ip, r0"),
        (0x0C1B5CE6, "pop", "{r0}"),
        (0x0C1B5CE8, "bx", "ip"),
        (0x002B028E, "ldr", "r3, [r3, #0x30]"),
        (0x002B0290, "bx", "r3"),
        (0x0C0FFFDA, "blx", "r3"),
        (0x0C0FFFDC, "movs", "r2, #1"),
        (0x0C0FFFE2, "strb", "r2, [r3]"),
        (0x0C10016A, "movs", "r4, #0"),
        (0x0C100178, "strb", "r4, [r3]"),
    ):
        ins(*site)

    # The neighboring state setter reads a different guard and has a different write target.
    for site in (
        (0x0035F1AA, "ldrb", "r0, [r3]"),
        (0x0035F1AC, "bx", "lr"),
        (0x0C1B5BB0, "push", "{r0}"),
        (0x0C1B5BB4, "mov", "ip, r0"),
        (0x0C1B5BB6, "pop", "{r0}"),
        (0x0C1B5BB8, "bx", "ip"),
        (0x0C0FFB36, "mov", "r4, r0"),
        (0x0C0FFB38, "bl", 0x0C1B5BB0),
        (0x0C0FFB3C, "cbz", 0x0C0FFB4E),
        (0x0C0FFB3E, "cbz", 0x0C0FFB52),
        (0x0C0FFB48, "movs", "r2, #0"),
        (0x0C0FFB4C, "strb", "r2, [r3]"),
        (0x0C0FFB4E, "movs", "r0, #0"),
        (0x0C0FFB50, "pop", "{r4, pc}"),
        (0x0C0FFB52, "movs", "r2, #1"),
        (0x0C0FFB5A, "strb", "r2, [r3]"),
    ):
        ins(*site)

    # Read only normal local staging; leave the preceding indirect processing opaque.
    for site in (
        (0x0C0FFB7A, "ldr", "r3, [r3]"),
        (0x0C0FFB7C, "ldr", "r2, [r6]"),
        (0x0C0FFB7E, "str", "r3, [sp, #4]"),
        (0x0C0FFB80, "cmp", "r2, #0"),
        (0x0C0FFB82, "beq", 0x0C0FFC10),
        (0x0C0FFB86, "ldr", "r4, [r2]"),
        (0x0C0FFBB6, "ldr", "r0, [r6]"),
        (0x0C0FFBB8, "cbz", 0x0C0FFC0C),
        (0x0C0FFBBA, "mov", "r1, r4"),
        (0x0C0FFBBC, "mov", "r2, r5"),
        (0x0C0FFBBE, "ldr", "r3, [sp, #4]"),
        (0x0C0FFBC0, "bl", 0x0C1B58D0),
        (0x0C0FFBC6, "ldr", "r2, [sp, #4]"),
        (0x0C0FFBC8, "ldr", "r1, [r3]"),
        (0x0C0FFBCC, "mul", "r2, r1, r2"),
        (0x0C0FFBD0, "ldr", "r3, [r3]"),
        (0x0C0FFBD2, "mov", "r4, r5"),
        (0x0C0FFBD4, "sdiv", "r2, r2, r3"),
        (0x0C0FFBD8, "str", "r2, [sp, #4]"),
        (0x0C0FFBDA, "mov", "r1, r5"),
        (0x0C0FFBDC, "mov", "r0, r4"),
        (0x0C0FFBDE, "bl", 0x0C0E109C),
        (0x0C0FFBE2, "mov", "r0, r4"),
        (0x0C0FFBE4, "add", "r1, sp, #4"),
        (0x0C0FFBE6, "bl", 0x0C100510),
        (0x0C0FFBEC, "ldr", "r0, [r3]"),
        (0x0C0FFBEE, "cbz", 0x0C0FFC06),
        (0x0C0FFBF4, "ldr", "r2, [r2]"),
        (0x0C0FFBF6, "ldr", "r3, [r3]"),
        (0x0C0FFBF8, "cmp", "r2, r3"),
        (0x0C0FFBFA, "blt", 0x0C0FFC24),
        (0x0C0FFBFC, "mov", "r2, r4"),
        (0x0C0FFBFE, "mov", "r1, r4"),
        (0x0C0FFC00, "ldr", "r3, [sp, #4]"),
        (0x0C0FFC02, "bl", 0x0C1B58D0),
        (0x0C0FFC0C, "ldr", "r2, [sp, #4]"),
        (0x0C0FFC0E, "b", 0x0C0FFBDA),
        (0x0C0FFC10, "mov", "r4, r5"),
        (0x0C0FFC12, "b", 0x0C0FFB8E),
        (0x0C0E10AA, "lsrs", "r5, r2, #2"),
        (0x0C0E10C0, "ldrsh.w", "r4, [ip, #8]"),
        (0x0C0E10C4, "subs", "r3, #0x10"),
        (0x0C0E10C6, "lsls", "r4, r4, #8"),
        (0x0C0E10C8, "str", "r4, [r3, #0x20]"),
        (0x0C0E10CE, "sub.w", "ip, ip, #8"),
        (0x0C0E10EE, "bne", 0x0C0E10C0),
        (0x0C0E1100, "ands", "r2, r2, #3"),
        (0x0C0E1106, "ldrsh.w", "r3, [r0]"),
        (0x0C0E110C, "lsl.w", "r3, r3, #8"),
        (0x0C0E1110, "str", "r3, [r1]"),
        (0x0C0E1114, "ldrsh", "r3, [r0, #-0x2]"),
        (0x0C0E111E, "str", "r3, [r1, #-0x4]"),
        (0x0C0E1124, "ldrsh", "r3, [r0, #-0x4]"),
        (0x0C0E112A, "str", "r3, [r1, #-0x8]"),
    ):
        ins(*site)
    print(f"OK: playback not-ready zero fill, nominal PCM staging, {len(SPANS)} spans / 48 bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
