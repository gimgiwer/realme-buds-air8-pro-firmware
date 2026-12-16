#!/usr/bin/env python3
"""Verify the spatial PCM fade recurrence and the high-rate float expansion."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d: bytes) -> None:
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(addr: int, mnemonic: str, args: str | int | None):
        p = addr - XIP
        i = next(md.disasm(d[p:p + 4], addr, count=1), None)
        need(i is not None and i.mnemonic == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} target {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    for load, reg, va, bits in (
        (0x0C0DF32C, "s13", 0x0C0DF4A4, 0x3DCCCCCD),
        (0x0C0DFEEC, "s10", 0x0C0DFD80, 0x3F666666),
        (0x0C0DFEF0, "s9", 0x0C0DFD84, 0x3DCCCCCD),
        (0x0C0E00CC, "s10", 0x0C0DFD80, 0x3F666666),
        (0x0C0E00D0, "s9", 0x0C0DFD84, 0x3DCCCCCD),
        (0x0C0DEF6A, "s6", 0x0C0DEFD4, 0x3E2FB0CD),
        (0x0C0DEF6E, "s9", 0x0C0DEFD8, 0x3E95F61A),
        (0x0C0DEF72, "s7", 0x0C0DEFDC, 0x3F15F61A),
        (0x0C0DEF76, "s8", 0x0C0DEFE0, 0xA5800000),
    ):
        i = ins(load, "vldr", None)
        dest, ptr = i.operands
        need(i.reg_name(dest.reg) == reg and ptr.type == ARM_OP_MEM and
             ptr.mem.base == ARM_REG_PC and ((load + 4) & ~3) + ptr.mem.disp == va,
             f"{load:#x} literal load")
        need(unpack_from("<I", d, va - XIP)[0] == bits, f"{load:#x} literal value")

    # The initializer's terminal diagnostic is followed by padding and a
    # three-word pool. The first word is the numerator loaded at 0x0c0df32c.
    for load, reg, va, value, text in (
        (0x0C0DF49A, "r1", 0x0C0DF4A8, 0x2C1B6B68, b"stereo_surround_init\0"),
        (0x0C0DF49C, "r0", 0x0C0DF4AC, 0x2C1BFA50, b"%s not support ap+cp under stereo mode\0"),
    ):
        i = ins(load, "ldr", None)
        dest, ptr = i.operands
        need(i.reg_name(dest.reg) == reg and ptr.type == ARM_OP_MEM and
             ptr.mem.base == ARM_REG_PC and ((load + 4) & ~3) + ptr.mem.disp == va,
             f"{load:#x} diagnostic operand")
        start = value - 0x2C018000
        need(unpack_from("<I", d, va - XIP)[0] == value and d[start:start + len(text)] == text,
             f"{load:#x} diagnostic literal")
    ins(0x0C0DF49E, "bl", 0x0C1B60C0)

    for addr, mnemonic, args in (
        (0x0C0DF264, "mov", "r7, r0"),
        (0x0C0DF266, "mov", "r6, r1"),
        (0x0C0DF284, "movw", "r3, #0xbb80"),
        (0x0C0DF288, "cmp", "r7, r3"),
        (0x0C0DF28A, "it", "le"),
        (0x0C0DF292, "itt", "gt"),
        (0x0C0DF2B0, "str", "r5, [r4, #0x64]"),
        (0x0C0DF328, "vmov", "s15, r6"),
        (0x0C0DF330, "vcvt.f32.s32", "s14, s15"),
        (0x0C0DF334, "mov.w", "r2, #0x3f800000"),
        (0x0C0DF338, "vdiv.f32", "s15, s13, s14"),
        (0x0C0DF33C, "movs", "r3, #0"),
        (0x0C0DF33E, "vstr", "s15, [r4, #0xe8]"),
        (0x0C0DF342, "str.w", "r2, [r4, #0xe4]"),
        (0x0C0DF348, "str.w", "r3, [r4, #0xe0]"),
        (0x0C0DF3BE, "strd", "r3, r3, [r4, #0x210]"),
        (0x0C0DF63A, "ldr.w", "r3, [r0, #0xa0]"),
        (0x0C0DF63E, "cmp", "r3, r1"),
        (0x0C0DF640, "beq", 0x0C0DF65C),
        (0x0C0DF642, "cmp", "r1, #1"),
        (0x0C0DF648, "beq", 0x0C0DF660),
        (0x0C0DF64E, "movs", "r1, #0"),
        (0x0C0DF658, "str.w", "r1, [r0, #0xe4]"),
        (0x0C0DF672, "mov.w", "r1, #0x3f800000"),
        (0x0C0DF67E, "str.w", "r1, [r4, #0xe4]"),
        (0x0C0DFB4E, "ldr.w", "r0, [r4, #0x214]"),
        (0x0C0DFC14, "ldr.w", "r0, [r4, #0x214]"),
        (0x0C0DFE5C, "ldr", "r2, [r4, #0x60]"),
        (0x0C0DFE5E, "movw", "r3, #0xbb80"),
        (0x0C0DFE62, "cmp", "r2, r3"),
        (0x0C0DFE64, "bgt.w", 0x0C0E0034),
        (0x0C0E0034, "ldr.w", "r2, [r4, #0xcc]"),
        (0x0C0E0038, "ldr", "r1, [r4, #0x64]"),
        (0x0C0E003A, "ldr.w", "r0, [r4, #0x80]"),
        (0x0C0E003E, "bl", 0x0C0DEF28),
        (0x0C0E038E, "ldr.w", "r2, [r4, #0xd0]"),
        (0x0C0E0392, "ldr", "r1, [r4, #0x64]"),
        (0x0C0E0394, "ldr.w", "r0, [r4, #0x84]"),
        (0x0C0E0398, "bl", 0x0C0DEF28),
        # Low-rate preblend filters the wet value before the ramp mix.
        (0x0C0DFE74, "ldr", "r2, [r4, #0x78]"),
        (0x0C0DFE76, "vldr", "s11, [r4, #0x48]"),
        (0x0C0DFE82, "ldr.w", "r2, [r4, #0x80]"),
        (0x0C0DFE86, "vldr", "s13, [r4, #0x4c]"),
        (0x0C0DFE92, "vmul.f32", "s15, s15, s11"),
        (0x0C0DFE96, "vldr", "s14, [r4, #0x50]"),
        (0x0C0DFE9A, "vfma.f32", "s15, s12, s13"),
        (0x0C0DFE9E, "vmul.f32", "s15, s14, s15"),
        (0x0C0DFEA2, "vstr", "s15, [r2]"),
        (0x0C0E0070, "vmul.f32", "s15, s15, s11"),
        (0x0C0E0078, "vfma.f32", "s15, s12, s13"),
        (0x0C0E007C, "vmul.f32", "s15, s14, s15"),
        # Both ramps use strict target comparisons, then one update per sample.
        (0x0C0DFEF8, "vldr", "s15, [r4, #0xe4]"),
        (0x0C0DFEFC, "vcmpe.f32", "s15, s10"),
        (0x0C0DFF00, "vmrs", "apsr_nzcv, fpscr"),
        (0x0C0DFF04, "ble.w", 0x0C0E000E),
        (0x0C0DFF08, "vldr", "s14, [r4, #0xe0]"),
        (0x0C0DFF0C, "vldr", "s13, [r4, #0xe8]"),
        (0x0C0DFF10, "vadd.f32", "s14, s14, s13"),
        (0x0C0DFF14, "vminnm.f32", "s15, s14, s15"),
        (0x0C0DFF18, "vstr", "s15, [r4, #0xe0]"),
        (0x0C0E000E, "vcmpe.f32", "s15, s9"),
        (0x0C0E0012, "vmrs", "apsr_nzcv, fpscr"),
        (0x0C0E0016, "bmi", 0x0C0E001E),
        (0x0C0E0018, "vldr", "s15, [r4, #0xe0]"),
        (0x0C0E0026, "vsub.f32", "s14, s14, s13"),
        (0x0C0E002A, "vmaxnm.f32", "s15, s14, s15"),
        (0x0C0E002E, "vstr", "s15, [r4, #0xe0]"),
        (0x0C0DFF1E, "vsub.f32", "s14, s11, s15"),
        (0x0C0DFF2E, "vmul.f32", "s14, s14, s12"),
        (0x0C0DFF3A, "vfma.f32", "s14, s13, s15"),
        (0x0C0DFF46, "cmp", "r2, #0"),
        (0x0C0DFF48, "beq", 0x0C0DFFF6),
        (0x0C0DFF4A, "vldr", "s14, [r4, #0xe0]"),
        (0x0C0DFF68, "vfma.f32", "s15, s14, s13"),
        (0x0C0DFF70, "ldr", "r2, [r4, #0x64]"),
        (0x0C0DFF76, "blt", 0x0C0DFEF8),
        (0x0C0E00D8, "vldr", "s15, [r4, #0xe4]"),
        (0x0C0E00DC, "vcmpe.f32", "s15, s10"),
        (0x0C0E00E0, "vmrs", "apsr_nzcv, fpscr"),
        (0x0C0E00E4, "ble", 0x0C0E0166),
        (0x0C0E00EE, "vadd.f32", "s14, s14, s13"),
        (0x0C0E00F2, "vminnm.f32", "s15, s14, s15"),
        (0x0C0E00F6, "vstr", "s15, [r4, #0xe0]"),
        (0x0C0E0118, "vfma.f32", "s14, s13, s15"),
        (0x0C0E0120, "ldr", "r3, [r4, #0x70]"),
        (0x0C0E0124, "cbz", 0x0C0E0184),
        (0x0C0E0126, "vldr", "s14, [r4, #0xe0]"),
        (0x0C0E0144, "vfma.f32", "s15, s14, s13"),
        (0x0C0E014C, "ldr", "r3, [r4, #0x64]"),
        (0x0C0E0150, "cmp.w", "r2, r3, lsl #1"),
        (0x0C0E0166, "vcmpe.f32", "s15, s9"),
        (0x0C0E016A, "vmrs", "apsr_nzcv, fpscr"),
        (0x0C0E016E, "bmi", 0x0C0E0190),
        (0x0C0E0170, "vldr", "s15, [r4, #0xe0]"),
        (0x0C0E0188, "cmp.w", "r2, r3, lsl #1"),
        (0x0C0E0198, "vsub.f32", "s14, s14, s13"),
        (0x0C0E019C, "vmaxnm.f32", "s15, s14, s15"),
        (0x0C0E01A0, "vstr", "s15, [r4, #0xe0]"),
        (0x0C0DFF80, "vcmpe.f32", "s14, s15"),
        (0x0C0DFF84, "vmrs", "apsr_nzcv, fpscr"),
        (0x0C0DFF88, "bpl", 0x0C0DFF90),
        (0x0C0DFF8C, "str.w", "r3, [r4, #0xa0]"),
        (0x0C0DFFAA, "vcvt.s32.f32", "s15, s15"),
        (0x0C0DFFB2, "ssat", "r2, #0x18, r2"),
        # The high-rate helper doubles before applying the persistent filter.
        (0x0C0DEF2C, "vldr", "s13, [r2]"),
        (0x0C0DEF30, "vldr", "s11, [r2, #4]"),
        (0x0C0DEF34, "vldr", "s14, [r2, #8]"),
        (0x0C0DEF38, "vldr", "s10, [r2, #0xc]"),
        (0x0C0DEF40, "add.w", "r4, r0, r1, lsl #2"),
        (0x0C0DEF44, "add.w", "r3, r0, r1, lsl #3"),
        (0x0C0DEF48, "ldr", "lr, [r4, #-0x4]!"),
        (0x0C0DEF54, "sub.w", "r3, r3, #8"),
        (0x0C0DEF58, "str.w", "lr, [r3]"),
        (0x0C0DEF5C, "str.w", "lr, [r3, #4]"),
        (0x0C0DEF60, "bne", 0x0C0DEF48),
        (0x0C0DEF62, "lsls", "r1, r1, #1"),
        (0x0C0DEF7C, "vmov.f32", "s14, s15"),
        (0x0C0DEF80, "vmov.f32", "s13, s12"),
        (0x0C0DEF84, "vnmul.f32", "s15, s6, s10"),
        (0x0C0DEF88, "vfma.f32", "s15, s11, s9"),
        (0x0C0DEF8C, "vfma.f32", "s15, s13, s7"),
        (0x0C0DEF90, "vldr", "s12, [r0]"),
        (0x0C0DEF94, "vfms.f32", "s15, s14, s8"),
        (0x0C0DEF98, "vfma.f32", "s15, s12, s9"),
        (0x0C0DEFA0, "vmov.f32", "s10, s14"),
        (0x0C0DEFA4, "vmov.f32", "s11, s13"),
        (0x0C0DEFA8, "vstmia", "r0!, {s15}"),
        (0x0C0DEFAC, "bne", 0x0C0DEF7C),
        (0x0C0DEFAE, "vstr", "s12, [r2]"),
        (0x0C0DEFB2, "vstr", "s13, [r2, #4]"),
        (0x0C0DEFB6, "vstr", "s15, [r2, #8]"),
        (0x0C0DEFBA, "vstr", "s14, [r2, #0xc]"),
    ):
        ins(addr, mnemonic, args)

    # Check predication by decoding the whole IT blocks together.
    p = 0x0C0DF28A - XIP
    decoded = tuple((m, args) for _, _, m, args in md.disasm_lite(d[p:p + 0x10], 0x0C0DF28A))
    need(decoded == (("it", "le"), ("movle", "r5, r6"), ("mov.w", "r2, #0"),
                     ("itt", "gt"), ("addgt.w", "r5, r6, r6, lsr #31"),
                     ("asrgt", "r5, r5, #1")), "stored block count at the rate split")

    def f32(x: float) -> float:
        return unpack("<f", pack("<f", x))[0]

    low, high = (f32(v) for v in (0.1, 0.9))

    def advance(w: float, goal: float, step: float) -> float:
        if goal > high:
            return min(f32(w + step), goal)
        if goal < low:
            return max(f32(w - step), goal)
        return w

    for w, goal, step, expected in ((0.75, 1.0, 0.5, 1.0), (0.125, 0.0, 0.25, 0.0),
                                    (0.5, low, 0.125, 0.5), (0.5, high, 0.125, 0.5)):
        need(advance(w, goal, step) == expected, f"example ramp at stored target {goal}")
    prepared = 0.5 * (16 * 0.25 + 48 * 0.5)
    need(prepared == 14 and 16 * 0.5 + prepared * 0.5 == 15, "preblend precedes ramp mix")

    # The first two outputs from a duplicated unit input and zero history.
    a, b, c, other = unpack_from("<4f", d, 0x0C0DEFD4 - XIP)
    x1 = x2 = y1 = y2 = 0.0
    values = []
    for x in (1.0, 1.0):
        y = f32(-a * y2)
        y = f32(b * x2 + y)
        y = f32(c * x1 + y)
        y = f32(y - other * y1)
        y = f32(b * x + y)
        values.append(unpack("<I", pack("<f", y))[0])
        x1, x2 = x, x1
        y1, y2 = y, y1
    need(tuple(values) == (0x3E95F61A, 0x3F60F127), "example high-rate duplicated unit input")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: spatial PCM target deadband, rate-dependent ramp, and high-rate expansion filter")


if __name__ == "__main__":
    main()
