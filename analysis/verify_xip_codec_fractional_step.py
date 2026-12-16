#!/usr/bin/env python3
"""Check ordinary playback and capture fractional-step arithmetic statically."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
MASK = 0xFFFFFFFF
ANNOTATIONS = (
    (0x0875F8, 0x087614, "xip-codec-fractional-step-literals"),
    (0x19DB5C, 0x19DB60, "xip-codec-reference-clock-veneer-literal"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def fbits(n):
    return unpack("<I", pack("<f", n))[0]


def synthesize(capture, row, reference, correction):
    """Host model used on the two ordinary stored-row examples."""
    clock, ref = f32(row), f32(reference)
    ratio = f32(ref / clock if capture else clock / ref)
    if ratio < 4.0:
        base = int(f32(ratio * (1 << 30)))
        scale = f32(base)
    else:
        base, scale = MASK, f32(1 << 32)
    delta = int(f32(correction * scale))
    step = (base - delta if capture else base + delta) & MASK
    return fbits(ratio), base, delta, step


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(a):
        if 0x002B0200 <= a < 0x002B96F8:
            return 0x0020B0 + a - 0x002B0200
        need(XIP <= a < 0x0C1C1B64, f"local code alias {a:#x}")
        return a - XIP

    def ins(a, mnemonic, args=None):
        p = off(a)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i is not None and i.mnemonic.split(".")[0] == mnemonic, f"{a:#x}: {mnemonic}")
        if args is not None:
            need(i.op_str == args, f"{a:#x}: {args} vs {i.op_str}")
        return i

    def branch(a, mnemonic, target):
        last = ins(a, mnemonic).operands[-1]
        need(last.type == ARM_OP_IMM and last.imm == target, f"{a:#x}: target {target:#x}")

    def literal(a, mnemonic, value, file_p=None):
        source = ins(a, mnemonic).operands[1]
        need(source.type == ARM_OP_MEM and source.mem.base == ARM_REG_PC, f"{a:#x}: PC load")
        p = off(((a + 4) & ~3) + source.mem.disp)
        need((file_p is None or p == file_p) and unpack_from("<I", image, p)[0] == value,
             f"{a:#x}: literal {value:#x} at {p:#x}")

    for a, mnemonic, target in (
        (0x0C1A5DA4, "bl", 0x0C1A5D30),
        (0x0C1A5D3A, "bhi", 0x0C1A5D74),
        (0x0C1A5D40, "bl", 0x0C09ADE4),
        (0x0C1A5D48, "cbz", 0x0C1A5D68),
        (0x0C1A5D4C, "beq", 0x0C1A5D5C),
        (0x0C1A5D58, "b", 0x0C09F4B0),
        (0x0C1A5D64, "b", 0x0C09F6D8),
        (0x0C09F4B6, "beq", 0x0C09F55A),
        (0x0C09F4C8, "cbz", 0x0C09F4D4),
        (0x0C09F4CC, "bmi", 0x0C09F55C),
        (0x0C09F4D6, "bpl", 0x0C09F4CE),
        (0x0C09F4F8, "bl", 0x0C1B5B50),
        (0x0C09F518, "bge", 0x0C09F5E2),
        (0x0C09F56E, "bl", 0x0C1B5B50),
        (0x0C09F5A0, "bge", 0x0C09F5EC),
        (0x0C09F5EA, "b", 0x0C09F52E),
        (0x0C09F5F4, "b", 0x0C09F5B6),
    ):
        branch(a, mnemonic, target)

    for a, mnemonic, args in (
        (0x0C1A5D32, "cmp", "r0, #2"),
        (0x0C1A5D38, "mov", "r4, r0"),
        (0x0C1A5D4A, "cmp", "r4, #2"),
        (0x0C1A5D52, "mov", "r0, r4"),
        (0x0C09ADE6, "ldrb", "r0, [r3]"),
        (0x0C09F4B2, "ldrb", "r3, [r3]"),
        (0x0C09F4B4, "cmp", "r3, #0"),
        (0x0C09F4C0, "vmov", "s16, s0"),
        (0x0C09F4C4, "ldr", "r2, [r3, #0xe4]"),
        (0x0C09F4CA, "lsls", "r2, r2, #0x14"),
        (0x0C09F4D4, "lsls", "r1, r2, #0x17"),
        (0x0C09F4DE, "bic", "r2, r2, #0x100"),
        (0x0C09F4E2, "str", "r2, [r3, #0xe4]"),
        (0x0C09F4EE, "ldrb", "r2, [r2]"),
        (0x0C09F4F0, "add", "r3, r3, r2, lsl #4"),
        (0x0C09F4F4, "vldr", "s17, [r3, #4]"),
        (0x0C09F4FC, "vmov", "s15, r0"),
        (0x0C09F500, "vcvt", "s17, s17"),
        (0x0C09F504, "vcvt", "s14, s15"),
        (0x0C09F508, "vmov", "s13, #4.000000e+00"),
        (0x0C09F50C, "vdiv", "s15, s17, s14"),
        (0x0C09F510, "vcmpe", "s15, s13"),
        (0x0C09F514, "vmrs", "apsr_nzcv, fpscr"),
        (0x0C09F51E, "vmul", "s15, s15, s14"),
        (0x0C09F522, "vcvt", "s15, s15"),
        (0x0C09F526, "vmov", "r3, s15"),
        (0x0C09F52A, "vcvt", "s0, s15"),
        (0x0C09F52E, "vmul", "s0, s16, s0"),
        (0x0C09F532, "vcvt", "s0, s0"),
        (0x0C09F536, "vmov", "r2, s0"),
        (0x0C09F53C, "add", "r2, r3"),
        (0x0C09F540, "str", "r2, [r4, #0xec]"),
        (0x0C09F548, "ldr", "r3, [r4, #0xe4]"),
        (0x0C09F54C, "orr", "r3, r3, #0x100"),
        (0x0C09F550, "str", "r3, [r4, #0xe4]"),
        (0x0C09F562, "bic", "r2, r2, #0x800"),
        (0x0C09F566, "str", "r2, [r3, #0xe4]"),
        (0x0C09F576, "ldrb", "r3, [r3, #1]"),
        (0x0C09F578, "vmov", "s15, r0"),
        (0x0C09F57C, "add", "r3, r3, r3, lsl #1"),
        (0x0C09F580, "add", "r3, r2, r3, lsl #2"),
        (0x0C09F584, "vldr", "s14, [r3, #4]"),
        (0x0C09F588, "vcvt", "s13, s15"),
        (0x0C09F58C, "vcvt", "s14, s14"),
        (0x0C09F590, "vmov", "s12, #4.000000e+00"),
        (0x0C09F594, "vdiv", "s15, s13, s14"),
        (0x0C09F598, "vcmpe", "s15, s12"),
        (0x0C09F59C, "vmrs", "apsr_nzcv, fpscr"),
        (0x0C09F5A6, "vmul", "s15, s15, s14"),
        (0x0C09F5AA, "vcvt", "s15, s15"),
        (0x0C09F5AE, "vmov", "r3, s15"),
        (0x0C09F5B2, "vcvt", "s0, s15"),
        (0x0C09F5B6, "vmul", "s0, s16, s0"),
        (0x0C09F5BA, "vcvt", "s0, s0"),
        (0x0C09F5BE, "vmov", "r2, s0"),
        (0x0C09F5C4, "subs", "r3, r3, r2"),
        (0x0C09F5C6, "str", "r3, [r4, #0xf0]"),
        (0x0C09F5D0, "ldr", "r3, [r4, #0xe4]"),
        (0x0C09F5D4, "orr", "r3, r3, #0x800"),
        (0x0C09F5D8, "str", "r3, [r4, #0xe4]"),
        (0x0C09F5E6, "mov", "r3, #-1"),
        (0x0C09F5F0, "mov", "r3, #-1"),
        (0x0C1B5B54, "mov", "ip, r0"),
        (0x0C1B5B58, "bx", "ip"),
        (0x002B6E7E, "ldr", "r0, [r3]"),
        (0x002B6E80, "bx", "lr"),
    ):
        ins(a, mnemonic, args)

    # Suffixes matter: unsigned input/base, signed delta, explicit toward-zero VCVT.
    for a, want in (
        (0x0C09F500, "vcvt.f32.u32"), (0x0C09F504, "vcvt.f32.u32"),
        (0x0C09F522, "vcvt.u32.f32"), (0x0C09F52A, "vcvt.f32.u32"),
        (0x0C09F532, "vcvt.s32.f32"), (0x0C09F588, "vcvt.f32.u32"),
        (0x0C09F58C, "vcvt.f32.u32"), (0x0C09F5AA, "vcvt.u32.f32"),
        (0x0C09F5B2, "vcvt.f32.u32"), (0x0C09F5BA, "vcvt.s32.f32"),
    ):
        need(ins(a, "vcvt").mnemonic == want, f"{a:#x}: {want}")

    for a, mnemonic, value, p in (
        (0x0C09F4B0, "ldr", 0x200D8CFF, 0x0875F8),
        (0x0C09F4BE, "ldr", 0x40300000, 0x0875FC),
        (0x0C09F53A, "ldr", 0x40300000, 0x0875FC),
        (0x0C09F5C2, "ldr", 0x40300000, 0x0875FC),
        (0x0C09F4EA, "ldr", 0x200D8D28, 0x087600),
        (0x0C09F572, "ldr", 0x200D8D28, 0x087600),
        (0x0C09F4EC, "ldr", 0x2C1D96E0, 0x087604),
        (0x0C09F51A, "vldr", 0x4E800000, 0x087608),
        (0x0C09F5A2, "vldr", 0x4E800000, 0x087608),
        (0x0C09F574, "ldr", 0x2C1D9610, 0x08760C),
        (0x0C09F5E2, "vldr", 0x4F800000, 0x087610),
        (0x0C09F5EC, "vldr", 0x4F800000, 0x087610),
        (0x0C1B5B52, "ldr", 0x002B6E7D, 0x19DB5C),
        (0x002B6E7C, "ldr", 0x200B96E8, 0x008D34),
        (0x0C09ADE4, "ldr", 0x200C8DA9, 0x082DEC),
    ):
        literal(a, mnemonic, value, p)

    need(image[0x23ED2D] == 1, "fractional-route initializer")
    reference = unpack_from("<I", image, 0x00B598)[0]
    need(reference == 24_000_000, "reference clock initializer")
    for capture, address, stride, index, p, expected in (
        (False, 0x2C1D96E0, 16, 11, 0x1C1790, (0x3F83126F, 0x41893780, 0x41893, 0x418D5013)),
        (True, 0x2C1D9610, 12, 9, 0x1C167C, (0x3F7A0000, 0x3E800000, 0x3E800, 0x3E7C1800)),
    ):
        need(address - FLASH + stride * index == p, "stored 48 kHz row offset")
        rate, row = unpack_from("<II", image, p)
        need((rate, row) == (48_000, 24_576_000), "stored 48 kHz row values")
        got = synthesize(capture, row, reference, 2 ** -12)
        need(got == expected, f"synthetic direction {capture}: {got!r}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Codec fractional step: verified two opposite clock ratios and signed step updates")
