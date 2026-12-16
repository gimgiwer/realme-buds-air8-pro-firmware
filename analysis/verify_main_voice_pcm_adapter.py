#!/usr/bin/env python3
"""Check the nominal local voice PCM pair writer and its narrow consumers."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
PAIR, TEMP = 0x200D12D0, 0x200FE33C
SPANS = (
    (0x067240, 0x067244, "voice-input-pair-buffer-literal"),
    (0x067300, 0x067308, "voice-input-pair-stream-config-literals"),
    (0x0E7E60, 0x0E7E68, "voice-input-pair-direct-substitution-literals"),
    (0x0E828C, 0x0E8290, "voice-input-pair-planar-source-literal"),
    (0x2060A0, 0x2060B0, "voice-direct-pcm-planar-input-pointers"),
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

    def literal(pc, mnemonic, value, pos=None):
        i = ins(pc, mnemonic)
        op = i.operands[1]
        expect(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {pc:#x}")
        p = ((pc+4)&~3)+op.mem.disp-XIP
        expect(unpack_from("<I", d, p)[0] == value and (pos is None or pos == p),
               f"literal value and position at {pc:#x}")

    expect(all(a < b <= len(d) for a,b,_ in SPANS)
           and all(SPANS[i - 1][1] <= SPANS[i][0] for i in range(1, len(SPANS))), "disjoint data spans")

    # Stream 4/direction 1 setup: two 32-bit lanes at 16 kHz, data size 0xf00.
    for pc, op, args in (
        (0x0C07F276, "movw", 0x2002), (0x0C07F27A, "strh.w", "r3, [sp, #0x10]"),
        (0x0C07F28C, "movs", 1), (0x0C07F28E, "mov.w", 16000),
        (0x0C07F292, "mov.w", 3840), (0x0C07F29C, "mov", "r1, r6"),
        (0x0C07F29E, "str", "r3, [sp, #0x1c]"), (0x0C07F2A2, "str", "r2, [sp, #8]"),
        (0x0C07F2A4, "movs", 4), (0x0C07F2A6, "add", "r2, sp, #4"),
        (0x0C07F2A8, "str", "r3, [sp, #0x20]"), (0x0C07F2B2, "str", "r7, [sp, #0x24]"),
        (0x0C07F2B4, "bl", 0x0C1A4DC4), (0x0C07F2CC, "bl", 0x0C1A524C),
        (0x0C07F204, "push", "{r3, r4, r5, lr}"),
        (0x0C07F206, "mov", "r5, r1"), (0x0C07F208, "mov", "r4, r0"),
        (0x0C07F20E, "lsrs", 2), (0x0C07F210, "movs", 0),
        (0x0C07F214, "bl", 0x0C1B5CE0), (0x0C07F218, "lsrs", 3),
        (0x0C07F220, "add.w", "r4, r4, r2, lsl #3"),
        (0x0C07F224, "ldrh", "r2, [r0, #6]"), (0x0C07F226, "adds", 4),
        (0x0C07F228, "strh", "r2, [r3, #-0x4]"),
        (0x0C07F22C, "ldr", "r2, [r0], #8"), (0x0C07F230, "lsrs", 16),
        (0x0C07F234, "strh", "r2, [r3, #-0x2]"), (0x0C07F238, "bne", 0x0C07F224),
        (0x0C07F23A, "mov", "r0, r5"),
    ):
        ins(pc, op, args)
    literal(0x0C07F29A, "ldr", 0x0C07F205, 0x067300)
    literal(0x0C07F2A0, "ldr", 0x200CF4D0, 0x067304)
    literal(0x0C07F212, "ldr", PAIR, 0x067240)
    literal(0x0C07F21C, "ldr", PAIR, 0x067240)

    # Count is split/planarized on the established direct branch; only pair halfword zero is read.
    literal(0x0C1001A4, "ldr", 0x55555556)
    literal(0x0C1001C0, "ldr.w", PAIR, 0x0E828C)
    literal(0x0C1001BA, "ldr", 0x200FF31C)
    literal(0x0C1001E6, "ldr", 0x200FF104)
    literal(0x0C1001E8, "ldr", 0x200FED04)
    literal(0x0C10022A, "ldr", FLASH+0x2060A0)
    expect(unpack_from("<4I", d, 0x2060A0) == (0x200FE904, 0x200FE704, 0x200FEF04, 0x200FF104),
           "four planar inputs in order")
    for pc, op, args in (
        (0x0C1004EC, "bl", 0x0C1001A0), (0x0C1001AA, "smull", "r2, r4, r4, r3"),
        (0x0C1001B4, "sub.w", "r4, r4, r3, asr #31"),
        (0x0C1001C4, "ldrh.w", "r0, [lr, r3, lsl #2]"),
        (0x0C1001CC, "strh", "r0, [r2], #2"), (0x0C10020A, "ldrsh", "sl, [r5], #2"),
        (0x0C10020E, "strh", "sl, [r0], #2"),
        (0x0C100216, "strh", "sl, [r2], #2"), (0x0C100232, "str", "r2, [sp]"),
        (0x0C100234, "ldm", "r3, {r0, r1, r2, r3}"),
        (0x0C100236, "stm.w", "r5, {r0, r1, r2, r3}"),
        (0x0C10023A, "mov", "r1, sp"), (0x0C100246, "bl", 0x0C1B57A0),
    ):
        ins(pc, op, args)

    # The independent flag-gated mono replacement reads even halfwords of exactly 240 pairs.
    literal(0x0C078E04, "ldr", 0x200CE6D6)
    literal(0x0C0FFD58, "ldr", TEMP, 0x0E7E60)
    literal(0x0C0FFD5A, "ldr", PAIR, 0x0E7E64)
    literal(0x0C0FFD72, "ldr", TEMP, 0x0E7E60)
    for pc, op, args in (
        (0x0C0FFCB6, "ands", 3), (0x0C0FFCBA, "bne.w", 0x0C0FFE30),
        (0x0C078E06, "ldrb", "r0, [r3]"), (0x0C078E08, "bx", "lr"),
        (0x0C0FFD52, "bl", 0x0C078E04), (0x0C0FFD56, "cbz", 0x0C0FFD7C),
        (0x0C0FFD5C, "ldrh.w", "r2, [r1, r4, lsl #1]"), (0x0C0FFD60, "lsrs", 1),
        (0x0C0FFD62, "adds", 2), (0x0C0FFD64, "cmp.w", 480),
        (0x0C0FFD68, "strh.w", "r2, [r5, r3, lsl #1]"),
        (0x0C0FFD6C, "bne", 0x0C0FFD5C), (0x0C0FFD6E, "mov", "r2, r4"),
        (0x0C0FFD70, "mov", "r0, r6"), (0x0C0FFD74, "bl", 0x0C1B5710),
        (0x0C0FFD78, "movs", 240), (0x0C0FFD7A, "str", "r3, [sp, #4]"),
    ):
        ins(pc, op, args)
    print("Local PCM pairs: high halfword of word 1, then high halfword of word 0")
    print("Consumers: first pair halfword is fourth planar input or flag-gated 240-halfword replacement")
    print(f"{len(SPANS)} exact Main XIP spans / {sum(b-a for a,b,_ in SPANS)} bytes")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        p.error(str(exc))
