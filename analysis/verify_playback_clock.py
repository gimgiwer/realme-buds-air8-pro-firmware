#!/usr/bin/env python3
"""Read-only static check of playback clock control in the 1.1.0.90 unpacked image."""
import argparse
import hashlib
import math
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000


def need(condition, label):
    if not condition:
        raise ValueError(f"Mismatch: {label}")


def f32(n):
    return struct.unpack("<f", struct.pack("<f", n))[0]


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

    def literal(a, expected, mnemonic="ldr"):
        m = ins(a, mnemonic).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x} literal load")
        p = ((a & ~3) + 4 + m.mem.disp) - XIP
        word, = struct.unpack_from("<I", image, p)
        if isinstance(expected, bytes):
            need(image.startswith(expected, word - FLASH), f"{a:#x} string")
        else:
            need(word == expected, f"{a:#x} literal {word:#x}")
        return word

    # Startup reference/bounds, and PID coefficients with reset history.
    imm(0x0C120276, "bl", 0x0C1267A0)
    literal(0x0C1267AC, 0x20105558)
    hi_raw = literal(0x0C1267AE, 0x3A03126F)
    ref_raw = literal(0x0C1267B2, 0x3F7FFAC2)
    lo_raw = literal(0x0C1267B4, 0xBA03126F)
    stores = (
        (0x0C1267BE, "ip, [r4, #4]"), (0x0C1267C2, "ip, [r4, #0x14]"),
        (0x0C1267C6, "r3, [r4]"), (0x0C1267C8, "r7, [r4, #8]"),
        (0x0C1267CA, "r7, [r4, #0x18]"), (0x0C1267CC, "r3, [r4, #0x10]"),
        (0x0C1267CE, "r3, [r4, #0x8c]"),
        (0x0C126800, "r0, [r4, #0x2c]"), (0x0C126802, "r1, [r4, #0x24]"),
        (0x0C12680A, "r2, [r4, #0x28]"), (0x0C12680C, "r3, [r4, #0x30]"),
        (0x0C12680E, "r3, [r4, #0x34]"), (0x0C126810, "r3, [r4, #0x38]"),
        (0x0C126812, "r3, [r4, #0x3c]"),
    )
    for a, operands in stores:
        ins(a, "str", operands)
    literal(0x0C1267DC, b"app_tws_ibrt_audio_sync_pid_setup\0")
    imm(0x0C1267EA, "mov", 0x3E800000)
    literal(0x0C1267FC, 0x3ECCCCCD)
    literal(0x0C1267FE, 0x3B03126F)

    # Mode transitions use an error-state average, not two different PID gains.
    imm(0x0C12660A, "cmp", 9)
    imm(0x0C126622, "cmp", 59)
    imm(0x0C126624, "ble", 0x0C126616)
    imm(0x0C126658, "adds", 30)
    imm(0x0C12665A, "cmp", 60)
    imm(0x0C12665C, "bhi", 0x0C126616)
    imm(0x0C126636, "mov", 0x3E800000)
    imm(0x0C12666E, "mov", 0x3E800000)
    for a in (0x0C126640, 0x0C126678):
        literal(a, 0x3B03126F)
    for a in (0x0C126648, 0x0C126680):
        literal(a, 0x3ECCCCCD)

    # Numeric update, state writes and both clamps.
    literal(0x0C126D30, 0x2010557C)
    imm(0x0C126D36, "bl", 0x0C10174C)
    for a, mnemonic, args in (
        (0x0C101760, "vsub", "s11, s0, s14"),
        (0x0C101770, "vfms", "s15, s14, s7"),
        (0x0C101774, "vmul", "s0, s0, s8"),
        (0x0C10177C, "vadd", "s15, s15, s9"),
        (0x0C101780, "vfma", "s0, s10, s11"),
        (0x0C101788, "vfma", "s0, s12, s15"),
        (0x0C10178C, "vadd", "s0, s0, s13"),
        (0x0C101790, "vstr", "s14, [r0, #0x14]"),
        (0x0C101794, "vstr", "s0, [r0, #0x18]"),
        (0x0C126D42, "vmov", "s12, #5.000000e-01"),
        (0x0C126D4E, "vfma", "s13, s11, s12"),
        (0x0C126D52, "vadd", "s15, s14, s15"),
        (0x0C126D66, "vstr", "s15, [r4, #0x8c]"),
        (0x0C126FCC, "vadd", "s15, s14, s15"),
    ):
        ins(a, mnemonic, args)
    imm(0x0C126D62, "ble", 0x0C126FC8)
    imm(0x0C126FD8, "bmi", 0x0C126D66)
    imm(0x0C126DA4, "bl", 0x0C101638)
    ins(0x0C101660, "vcmp", "s15, s16")
    imm(0x0C10166C, "beq", 0x0C10168E)
    ins(0x0C10166E, "vstr", "s16, [r4, #0x10]")
    ins(0x0C10167E, "vsub", "s0, s16, s0")
    imm(0x0C101682, "bl", 0x0C1A7690)

    # Counted holdoff: writes 50, guarded subtract, and suppresses two sync branches.
    imm(0x0C126974, "mov", 50)
    literal(0x0C126980, 0x200CDA48)
    ins(0x0C1269A4, "str", "sb, [r8]")
    literal(0x0C1276CC, 0x200CDA48)
    literal(0x0C1276D0, b"app_tws_ibrt_audio_sync_tune_skip_next_cnt\0")
    literal(0x0C1276F4, 0x200CDA48)
    literal(0x0C127700, 0x200CDA48)
    imm(0x0C127706, "cmp", 0)
    ins(0x0C127708, "itt", "gt")
    imm(0x0C12770A, "add", -1)
    ins(0x0C12770E, "str", "r3, [r2]")
    imm(0x0C1261EE, "bl", 0x0C127700)
    for a in (0x0C1012DC, 0x0C125776):
        imm(a, "bl", 0x0C1276F4)
    imm(0x0C1012E0, "cbz", 0x0C1012EE)
    imm(0x0C12577A, "cbz", 0x0C125786)

    # Initial flag points to fractional-step route. Alternative clamps before clock trim.
    imm(0x0C1A76DE, "bl", 0x0C1AA520)
    imm(0x0C1AA520, "b", 0x0C1A5D88)
    literal(0x0C1A5D76, b"af_codec_direct_tune\0")
    imm(0x0C1A5DA4, "bl", 0x0C1A5D30)
    imm(0x0C1A5D40, "bl", 0x0C09ADE4)
    literal(0x0C09ADE4, 0x200C8DA9)
    need(image[0x23E104 + (0x200C8DA9 - 0x200C8180)] == 1, "initial route byte")
    imm(0x0C1A5D48, "cbz", 0x0C1A5D68)
    imm(0x0C1A5D58, "b", 0x0C09F4B0)
    imm(0x0C1A5D70, "b", 0x0C0A411C)
    literal(0x0C09F4B0, 0x200D8CFF)
    literal(0x0C09F4BE, 0x40300000)
    imm(0x0C09F4DE, "bic", 0x100)
    literal(0x0C09F51A, 0x4E800000, "vldr")
    ins(0x0C09F50C, "vdiv", "s15, s17, s14")
    ins(0x0C09F522, "vcvt", "s15, s15")
    ins(0x0C09F532, "vcvt", "s0, s0")
    ins(0x0C09F53C, "add", "r2, r3")
    ins(0x0C09F540, "str", "r2, [r4, #0xec]")
    imm(0x0C09F54C, "orr", 0x100)
    literal(0x0C0A4140, 0x3BA3D70A, "vldr")
    literal(0x0C0A4198, 0xBBA3D70A, "vldr")
    ins(0x0C0A4172, "vmul", "s15, s15, s16")
    ins(0x0C0A4182, "adds", "r0, r4, r0")
    ins(0x0C0A4184, "adc", "r1, r5, r1")
    imm(0x0C0A418E, "b", 0x0C018C14)

    # Host arithmetic only: check both saturating signs against rounded initial bounds.
    ref, upper, lower = (struct.unpack("<f", struct.pack("<I", n))[0]
                         for n in (ref_raw, hi_raw, lo_raw))
    hi, lo = f32(ref + upper), f32(ref + lower)
    need(math.isclose(ref, 0.99992, abs_tol=2e-8), "reference ratio")
    need(lo < ref < hi, "initial bounds")
    for e, expected in ((0.01, hi), (-0.01, lo)):
        y = 0.25 * e + 0.002 * e + 0.4 * e  # zero error history and previous output
        q = min(hi, max(lo, f32(ref + 0.5 * y)))
        need(q == expected, "initial saturating example")
    print(f"OK: playback clock, PID, holdoff and routes; initial bounds [{lo:.9f}, {hi:.9f}]")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
