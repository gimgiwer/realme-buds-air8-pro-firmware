#!/usr/bin/env python3
"""Check the nominal signed-16 resampling stage in stock firmware, without execution."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, RAM2, UPPER = 0x0C018000, 0x002B9B20, 0x0035C000
SPANS = ((0x016264, 0x016268, "ram2-resample-i16-veneer-literal"),)


def verify(d):
    def expect(test, what):
        if not test:
            raise ValueError(f"Evidence mismatch: {what}")

    expect(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(v):
        if XIP <= v < XIP + len(d):
            return v-XIP
        if RAM2 <= v < RAM2 + (0x019B88-0x00B5A8):
            return 0x00B5A8+v-RAM2
        if UPPER <= v < UPPER + (0x01D0C8-0x019B88):
            return 0x019B88+v-UPPER
        raise ValueError(f"unmapped witness {v:#x}")

    def ins(pc, mnemonic, operand=None):
        p = off(pc)
        i = next(md.disasm(d[p:p+4], pc, count=1), None)
        expect(i is not None and i.mnemonic == mnemonic, f"{mnemonic} at {pc:#x}")
        if isinstance(operand, int):
            op = i.operands[-1]
            expect(op.type == ARM_OP_IMM and op.imm == operand, f"target/value at {pc:#x}")
        elif operand is not None:
            expect(i.op_str == operand, f"operands at {pc:#x}")
        return i

    def literal(pc, mnemonic, value, pos=None):
        op = ins(pc, mnemonic).operands[1]
        expect(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {pc:#x}")
        p = off(((pc+4)&~3)+op.mem.disp)
        expect(unpack_from("<I", d, p)[0] == value and (pos is None or pos == p),
               f"literal value and position at {pc:#x}")

    # Trace the concrete four-lane audio constructor and in-place capture call.
    for pc, op, args in (
        (0x0C1A95E0, "movs", 4), (0x0C1A95E2, "mov.w", 32000),
        (0x0C1A95E6, "strd", "r3, r2, [sp]"), (0x0C1A95EA, "mov.w", 16000),
        (0x0C1A95EE, "mov", "r1, r2"), (0x0C1A95F0, "bl", 0x0C0FFE88),
        (0x0C0FFEAC, "str", "r1, [r4]"), (0x0C0FFEFC, "str.w", "r3, [r8]"),
        (0x0C0FFF84, "ldr.w", "r0, [r8]"), (0x0C0FFF88, "ldr", "r1, [r4]"),
        (0x0C0FFF90, "bne", 0x0C100046), (0x0C10004A, "ldr", "r2, [sp, #0x4c]"),
        (0x0C10004C, "mul", "r8, r3, r2"), (0x0C100050, "bl", 0x0C1B4840),
        (0x0C100054, "movs", 16), (0x0C100056, "mov", "r3, r0"),
        (0x0C10005C, "bl", 0x0C1B452C), (0x0C100064, "str", "r0, [r3]"),
        (0x0C1B4840, "cmp", "r0, r1"), (0x0C1B4846, "sdiv", "r3, r0, r1"),
        (0x0C1B4850, "subs", 2), (0x0C1B4876, "ldrb", "r0, [r2, r3]"),
        (0x0C1B455A, "tbb", "[pc, r5]"), (0x0C1B4622, "bl", 0x0C1B48D4),
        (0x0C1B4628, "movs", 2), (0x0C1B462A, "strd", "r0, r2, [r4, #0x14]"),
        (0x0C0FFC9C, "mov", "r2, r6"), (0x0C0FFC9E, "mov", "r1, r6"),
        (0x0C0FFCA0, "bl", 0x0C1B58D0),
        (0x002C32C8, "ldrd", "r0, r4, [r0, #0x14]"), (0x002C32CC, "blx", "r4"),
        (0x002C2E52, "cmp.w", 16), (0x002C2E5C, "beq", 0x002C2E72),
        (0x002C2E74, "bl", 0x002C47D0), (0x002C47D8, "bx", "ip"),
    ):
        ins(pc, op, args)
    literal(0x0C1B4874, "ldr", 0x200C5210)
    expect(d[0x016C98] == 4 and 0x0C1B455E+2*d[off(0x0C1B455E)+4] == 0x0C1B4616,
           "2x downsampling selects mode 4 and its TBB destination")
    literal(0x0C1B461A, "ldr", 0x200C5234)
    literal(0x0C1B4626, "ldr", 0x002C2E49)
    literal(0x0C100060, "ldr", 0x200FE334)
    literal(0x0C0FFC82, "ldr", 0x200FE334)
    literal(0x0C1B58D2, "ldr", 0x002C32B9)
    literal(0x002C47D2, "ldr", 0x0C0E1C19, SPANS[0][0])

    # The four fixed records become coefficient/state blocks per lane.
    expect(unpack_from("<3I", d, 0x016CBC) == (0, 0, 4), "factor-2 table header")
    expect(all(unpack_from("<I", d, 0x016CC8+24*i)[0] == 1 for i in range(4)), "four fixed tags")
    expect(unpack_from("<5I", d, 0x016CCC) ==
           (0xBF1F44AB, 0x3E1A95B1, 0x3CCA93F7, 0x3D1DD5B3, 0x3C955252), "first coefficient row")
    for pc, op, args in (
        (0x0C1B492A, "bl", 0x0C0E1A20),
        (0x0C0E1A66, "str", "r3, [r4, #0x1c]"),
        (0x0C0E1AA4, "lsls", 4), (0x0C0E1AB6, "add.w", "r0, r0, r0, lsl #2"),
        (0x0C0E1ABC, "lsls", 2),
        (0x0C0E1BB0, "vldr", "s4, [r4, #0x14]"), (0x0C0E1BB4, "vldr", "s3, [r4, #0x10]"),
        (0x0C0E1BB8, "vldr", "s2, [r4, #0x20]"), (0x0C0E1BBC, "vldr", "s1, [r4, #0x1c]"),
        (0x0C0E1BC0, "vldr", "s0, [r4, #0x18]"), (0x0C0E1BC6, "bl", 0x0C0E13A8),
        (0x0C0E13AA, "vstr", "s0, [r0, #8]"), (0x0C0E13AE, "vstr", "s1, [r0, #0xc]"),
        (0x0C0E13B2, "vstr", "s2, [r0, #0x10]"), (0x0C0E13B6, "vstr", "s3, [r0]"),
        (0x0C0E13BA, "vstr", "s4, [r0, #4]"),
        (0x0C0E1B2A, "add.w", "r2, r2, r5, lsl #4"),
        (0x0C0E1B2E, "vstr", "s16, [r2]"), (0x0C0E1B32, "vstr", "s16, [r2, #4]"),
        (0x0C0E1B36, "vstr", "s16, [r2, #8]"), (0x0C0E1B3A, "vstr", "s16, [r2, #0xc]"),
        (0x0C0E1B48, "str", "r2, [r3]"), (0x0C0E1B50, "str", "r2, [r3, #4]"),
        (0x0C0E1B56, "vneg.f32", "s14, s14"), (0x0C0E1B5A, "vneg.f32", "s15, s15"),
        (0x0C0E1B60, "vstr", "s14, [r3, #0xc]"), (0x0C0E1B64, "vstr", "s15, [r3, #0x10]"),
        (0x0C0E1B68, "str", "r2, [r3, #8]"),
    ):
        ins(pc, op, args)

    # Signed PCM conversion, len/lanes and float stride, one phase and state write-back.
    for pc, op, args in (
        (0x0C0E1C3E, "ldrsh", "r3, [r1, #2]!"), (0x0C0E1C4A, "vcvt.f32.s32", "s15, s15"),
        (0x0C0E1C4E, "vmul.f32", "s15, s15, s14"), (0x0C0E1C58, "vstr", "s15, [r3]"),
        (0x0C0E1CB8, "sdiv", "r3, r6, r1"), (0x0C0E1CBC, "add.w", "r2, r2, sb, lsl #2"),
        (0x0C0E1CC2, "str", "r1, [sp]"), (0x0C0E1CC6, "bl", 0x0C1B64E0),
        (0x0035D466, "ldr", "r7, [sp, #0x40]"), (0x0035D47E, "bne.w", 0x0035D5F6),
        (0x0035D60C, "lsl.w", 2), (0x0035D620, "vldr", "s7, [fp, #-0x14]"),
        (0x0035D624, "vldr", "s6, [fp, #-0x10]"), (0x0035D628, "vldr", "s5, [fp, #-0xc]"),
        (0x0035D62C, "vldr", "s9, [fp, #-8]"), (0x0035D630, "vldr", "s8, [fp, #-4]"),
        (0x0035D634, "vldr", "s10, [sl, #-0x10]"), (0x0035D638, "vldr", "s11, [sl, #-0xc]"),
        (0x0035D63C, "vldr", "s14, [sl, #-8]"), (0x0035D640, "vldr", "s15, [sl, #-4]"),
        (0x0035D64E, "vmul.f32", "s12, s8, s15"), (0x0035D652, "vfma.f32", "s12, s5, s11"),
        (0x0035D656, "vfma.f32", "s12, s6, s10"), (0x0035D65A, "vldr", "s3, [r3]"),
        (0x0035D65E, "vfma.f32", "s12, s9, s14"), (0x0035D666, "vfma.f32", "s12, s7, s3"),
        (0x0035D66E, "vstr", "s12, [r2]"), (0x0035D672, "add.w", "lr, r3, ip"),
        (0x0035D752, "vstr", "s10, [sl, #-0x10]"), (0x0035D758, "vstr", "s11, [sl, #-0xc]"),
        (0x0035D75C, "vstr", "s14, [sl, #-8]"), (0x0035D760, "vstr", "s15, [sl, #-4]"),
        (0x0035D764, "add.w", 20), (0x0035D768, "add.w", 16),
        (0x0C0E1C94, "vrinta.f32", "s15, s15"), (0x0C0E1C98, "vcvt.s32.f32", "s15, s15"),
        (0x0C0E1CA0, "ssat", "r3, #0x10, r3"), (0x0C0E1CA8, "strh", "r3, [r2, #2]!"),
        (0x002C2E7C, "sxth", "r2, r3"), (0x002C2E82, "mul", "r2, r5, r2"),
        (0x002C2EE6, "add", "lr, r2"), (0x002C2EEA, "add", "r3, r5"),
        (0x002C2EEC, "bgt", 0x002C2EA2),
        (0x002C2F02, "ldrsh", "sl, [r0], #2"), (0x002C2F08, "strh", "sl, [ip, #2]!"),
    ):
        ins(pc, op, args)
    literal(0x0C1B64E2, "ldr", 0x0035D461)
    print("Signed-16 mode 4: four binary32 direct-form-I sections per lane; i16 quantization precedes 2x group decimation")
    print("One exact Main RAM2 veneer literal / 4 documented bytes")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        p.error(str(exc))
