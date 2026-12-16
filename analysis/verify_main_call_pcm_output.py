#!/usr/bin/env python3
"""Verify the nominal Main MCU call playback PCM output layout."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC, ARM_REG_R5

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = (
    (0x190008, 0x19000C, "call-pcm-output-base-literal"),
    (0x190014, 0x190018, "call-pcm-output-full-size-literal"),
    (0x190024, 0x19002C, "call-pcm-output-channel-and-hook-literals"),
    (0x191738, 0x191748, "call-pcm-output-stream-setup-literals"),
)


def verify(d):
    def expect(test, what):
        if not test:
            raise ValueError(f"Evidence mismatch: {what}")

    expect(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(pc, mnemonic, operand=None):
        p = pc-XIP
        expect(0 <= p <= len(d)-4, f"mapping {pc:#x}")
        i = next(md.disasm(d[p:p+4], pc, count=1), None)
        expect(i is not None and i.mnemonic == mnemonic, f"{mnemonic} at {pc:#x}")
        if isinstance(operand, int):
            op = i.operands[-1]
            expect(op.type == ARM_OP_IMM and op.imm == operand, f"target/value at {pc:#x}")
        elif operand is not None:
            expect(i.op_str == operand, f"operands at {pc:#x}")
        return i

    def literal(pc, mnemonic, value, pos):
        op = ins(pc, mnemonic).operands[1]
        expect(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {pc:#x}")
        p = ((pc+4)&~3)+op.mem.disp-XIP
        expect(p == pos and unpack_from("<I", d, p)[0] == value, f"literal value and position at {pc:#x}")

    expect(all(0x190000 <= a < b < 0x192000 for a,b,_ in SPANS)
           and all(SPANS[i - 1][1] <= SPANS[i][0] for i in range(1, len(SPANS))), "disjoint data spans")
    literal(0x0C1A94D0, "ldr", 0x2013BEEC, 0x191738)
    literal(0x0C1A9520, "ldr", 0x0C1A7ED9, 0x19173C)
    literal(0x0C1A9530, "ldr", 0x2013BF10, 0x191740)
    literal(0x0C1A953C, "ldr", 0x2013BF18, 0x191744)
    literal(0x0C1A7EF8, "ldr", 0x2013BF10, 0x190008)
    literal(0x0C1A7F08, "ldr", 0x2013BF18, 0x190014)
    literal(0x0C1A7F8A, "ldr", 0x2013BEEC, 0x190024)
    literal(0x0C1A7F9E, "ldr", 0x2013BF7C, 0x190028)

    # The checked playback setup carries the constant one to both the RAM
    # channel byte and the channel field of the stream configuration.
    ins(0x0C1A93F2, "movs", "r5, #1")
    trace = list(md.disasm(d[0x0C1A93F4-XIP:0x0C1A94D6-XIP], 0x0C1A93F4))
    expect(trace and trace[-1].address+trace[-1].size == 0x0C1A94D6
           and all(ARM_REG_R5 not in i.regs_access()[1] for i in trace), "channel constant survives setup")
    for pc, op, args in (
        (0x0C1A94D6, "strb", "r5, [r3]"), (0x0C1A94DA, "strb.w", "r5, [sp, #0x18]"),
        (0x0C1A951A, "movs", 24), (0x0C1A951C, "strb.w", "r3, [sp, #0x19]"),
        (0x0C1A9526, "str", "r3, [sp, #0x24]"), (0x0C1A9536, "ldr", "r0, [sp, #0x2c]"),
        (0x0C1A9538, "str", "r3, [r5]"), (0x0C1A9540, "str", "r0, [r3]"),
        (0x0C1A9548, "add", "r2, sp, #0xc"), (0x0C1A954A, "bl", 0x0C1A4DC4),
        # Callback input pointer picks the output half; saved r5 preserves the byte return.
        (0x0C1A7ED8, "push.w", None), (0x0C1A7EDC, "mov", "r7, r0"),
        (0x0C1A7EE0, "mov", "r5, r1"), (0x0C1A7EFC, "ldr", "r4, [r3]"),
        (0x0C1A7F00, "subs", "r2, r4, r7"), (0x0C1A7F02, "it", "ne"),
        (0x0C1A7F04, "movs", "r2, #1"), (0x0C1A7F10, "ldr", "r3, [r6]"),
        (0x0C1A7F14, "mul", "r3, r2, r3"), (0x0C1A7F2C, "add.w", "r4, r4, r3, lsr #1"),
        (0x0C1A7F8C, "ldr", "r3, [r6]"), (0x0C1A7F8E, "ldrb", "r2, [r7]"),
        (0x0C1A7F92, "udiv", "r3, r3, r2"), (0x0C1A7F96, "mov", "r2, r4"),
        (0x0C1A7F98, "lsrs", 1), (0x0C1A7F9A, "bl", 0x0C0FFB68),
        # The optional hook replaces the built-in duplication.
        (0x0C1A7FA0, "ldr", "r3, [r3]"), (0x0C1A7FA2, "cbz", 0x0C1A7FC6),
        (0x0C1A7FA4, "ldrb", "r2, [r7]"), (0x0C1A7FA6, "ldr", "r1, [r6]"),
        (0x0C1A7FA8, "mov", "r0, r4"), (0x0C1A7FAA, "udiv", "r1, r1, r2"),
        (0x0C1A7FAE, "lsrs", 1), (0x0C1A7FB0, "blx", "r3"),
        (0x0C1A7FB2, "mov", "r0, r5"), (0x0C1A7FB4, "pop.w", None),
        (0x0C1A7FC6, "ldrb", "r3, [r7]"), (0x0C1A7FC8, "cmp", 2),
        (0x0C1A7FCA, "bne", 0x0C1A7FB2), (0x0C1A7FCC, "ldr", "r1, [r6]"),
        (0x0C1A7FCE, "lsrs", 4), (0x0C1A7FD0, "subs", 1),
        (0x0C1A7FD2, "cmp", 0), (0x0C1A7FD4, "beq", 0x0C1A7FB2),
        (0x0C1A7FD6, "add.w", "r1, r4, r1, lsl #2"), (0x0C1A7FDA, "adds", 4),
        (0x0C1A7FDC, "ldr", "r2, [r1, #-0x4]!"),
        (0x0C1A7FE0, "str.w", "r2, [r0, r3, lsl #3]"),
        (0x0C1A7FE4, "str.w", "r2, [r4, r3, lsl #3]"),
        (0x0C1A7FE8, "subs", 1), (0x0C1A7FEA, "bhs", 0x0C1A7FDC),
        (0x0C1A7FEC, "b", 0x0C1A7FB2),
        # Earlier EQ width evidence stays separate from the copy branch.
        (0x0C0FFBE6, "bl", 0x0C100510), (0x0C100522, "bl", 0x0C0E1CF4),
        (0x0C0E1D74, "ssat", "r3, #0x18, r3"), (0x0C0E1D7C, "str", "r3, [r2, #4]!"),
    ):
        ins(pc, op, args)
    print("Call playback PCM: equal local half-capacity calculation; hook takes precedence over two-lane expansion")
    print("Two-lane expansion copies 32-bit words backward; traced setup writes one channel")
    print(f"{len(SPANS)} exact Main XIP spans / {sum(b-a for a,b,_ in SPANS)} bytes")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        p.error(str(exc))
