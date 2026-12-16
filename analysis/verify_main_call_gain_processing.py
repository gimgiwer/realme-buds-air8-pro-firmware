#!/usr/bin/env python3
"""Check stock call-playback preset gain bits and local signed-24 quantization."""
import argparse
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import error, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UPPER = 0x0C018000, 0x0035C000
SPANS = (
    (0x0E842C, 0x0E8430, "call-gain-8k-frame-count-literal"),
    (0x0E8458, 0x0E845C, "call-gain-non-8k-frame-count-literal"),
)
COEFFS = (0x40549A78, 0xC2FC0000, 0, 0x42F28C51, 0x409AF5F8, 0x41DDD2FE, 0x3FBEBC8D, 0x4B000000)


def as_f32(bits):
    return Fraction(unpack("<f", pack("<I", bits))[0])


def rn32(x):
    """Round a finite rational to binary32 with nearest/even significand."""
    x = Fraction(x)
    if x == 0:
        return x
    negative = x < 0
    x = abs(x)
    power = x.numerator.bit_length()-x.denominator.bit_length()
    if x < Fraction(2)**power:
        power -= 1
    ulp = Fraction(2)**max(-149, power-23)
    q, remainder = divmod(x, ulp)
    q += remainder*2 > ulp or (remainder*2 == ulp and bool(q & 1))
    value = q*ulp
    if value >= Fraction(2)**128:
        raise ValueError("outside finite range of checked numeric model")
    return -value if negative else value


def modeled_gain_bits(db, scale, coeffs):
    c, low, zero, a, b, d, e, unit = map(as_f32, coeffs)
    x = rn32(rn32(db*scale)*c)
    t = max(x, low)
    z = rn32(rn32(t-rn32(int(t))) + (1 if x < zero else 0))
    left = rn32(t+a)
    right = rn32(d/rn32(b-z))
    mixed = rn32(left+right)
    fused_subtract = rn32(mixed-z*e)
    return int(rn32(unit*fused_subtract))


def verify(d):
    def expect(test, what):
        if not test:
            raise ValueError(f"Evidence mismatch: {what}")

    expect(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(v):
        if XIP <= v < XIP+len(d):
            return v-XIP
        if UPPER <= v < UPPER+(0x01D0C8-0x019B88):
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

    def literal(pc, mnemonic, value, pos):
        op = ins(pc, mnemonic).operands[1]
        expect(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {pc:#x}")
        p = off(((pc+4)&~3)+op.mem.disp)
        expect(p == pos and unpack_from("<I", d, p)[0] == value, f"literal value and position at {pc:#x}")

    expect(all(a < b for a,b,_ in SPANS) and SPANS[0][1] <= SPANS[1][0], "disjoint data spans")
    literal(0x0C1002E4, "ldr", 0x200CC388, 0x0E842C)
    literal(0x0C1003EE, "ldr", 0x200CC388, 0x0E842C)
    literal(0x0C1002E6, "ldr.w", 0x200CC38C, 0x0E8458)
    literal(0x0C1003A6, "ldr", 0x200FF30C, 0x0E8454)
    literal(0x0C1003FC, "ldr", 0x200FF30C, 0x0E8454)
    literal(0x0C10051A, "ldr", 0x200FF30C, 0x0E853C)
    literal(0x0C100314, "ldr", 0x2C21E0D4, 0x0E8430)
    literal(0x0C1002C4, "ldr", 0x10624DD3, 0x0E8428)
    literal(0x0C0E1A34, "vldr", 0x3D4CCCCD, 0x0C9C04)
    literal(0x0C1B5F52, "ldr", 0x0035EDF9, 0x19DF5C)

    # Constructor branches against the intermediate rate; match reader/writer state fields.
    ins(0x0C0FFF5C, "movs", "r3, #0xf")
    ins(0x0C0FFF62, "mov", "r2, r3")
    ins(0x0C0FFF6A, "bl", 0x0C1002B8)
    for pc, op, args in (
        (0x0C1002BE, "mov", "r5, r1"), (0x0C1002C0, "mov", "r6, r3"),
        (0x0C1002C2, "mov", "fp, r2"), (0x0C1002C8, "smull", "r2, r3, r7, r4"),
        (0x0C1002D0, "smull", "r7, r2, r7, r5"), (0x0C1002D6, "rsb", "r7, r7, r3, asr #6"),
        (0x0C1002DC, "rsb", "r3, r3, r2, asr #6"), (0x0C1002E0, "mul", "r3, r6, r3"),
        (0x0C1002EA, "str", "r3, [r2]"), (0x0C1002EC, "mul", "r3, fp, r7"),
        (0x0C1002F0, "str.w", "r3, [sb]"), (0x0C1002FE, "ldr.w", "sl, [sb]"),
        (0x0C100310, "mov.w", 1020), (0x0C100392, "cmp.w", 8000), (0x0C10039A, "beq", 0x0C1003EE),
        (0x0C10039C, "mov", "r1, sl"), (0x0C10039E, "adds", 0x24),
        (0x0C1003A2, "bl", 0x0C1B49A4), (0x0C1003A8, "str", "r0, [r3]"),
        (0x0C1003F0, "add.w", 0x210), (0x0C1003F4, "ldr", "r1, [r3]"),
        (0x0C1003F8, "bl", 0x0C1B49A4), (0x0C1003FE, "str", "r0, [r3]"),
        (0x0C1B49C0, "b.w", 0x0C1B4938), (0x0C1B497C, "strd", "r7, r6, [r4, #8]"),
        (0x0C1B498A, "bl", 0x0C0E1A20), (0x0C0E1A3A, "vldr", "s0, [r1, #4]"),
        (0x0C0E1A3E, "vmul.f32", "s0, s0, s15"), (0x0C0E1A44, "bl", 0x0C1B5F50),
        (0x0C1B5F58, "bx", "ip"), (0x0C0E1A4A, "vstr", "s0, [r7, #0x14]"),
        (0x0C1A7F9A, "bl", 0x0C0FFB68), (0x0C0FFBE6, "bl", 0x0C100510),
        (0x0C100518, "cbnz", 0x0C10052A), (0x0C100520, "ldr", "r0, [r3]"),
        (0x0C100522, "bl", 0x0C0E1CF4), (0x0C0E1CFA, "ldr", "r2, [r0, #0xc]"),
        (0x0C0E1CFE, "cmp", "r2, r6"), (0x0C0E1D02, "ldr", "r5, [r0]"),
        (0x0C0E1D06, "cbnz", 0x0C0E1D82), (0x0C0E1D18, "vldr", "s14, [r4, #0x14]"),
        (0x0C0E1D1C, "vcvt.f32.s32", "s15, s15"), (0x0C0E1D20, "vmul.f32", "s15, s15, s14"),
        (0x0C0E1D30, "vstr", "s15, [r2]"), (0x0C0E1D9A, "bl", 0x0C1B64E0),
        (0x0C0E1D68, "vrinta.f32", "s15, s15"), (0x0C0E1D6C, "vcvt.s32.f32", "s15, s15"),
        (0x0C0E1D74, "ssat", "r3, #0x18, r3"), (0x0C0E1D7C, "str", "r3, [r2, #4]!"),
    ):
        ins(pc, op, args)

    # Source constants and exact evaluation order for the gain helper.
    constants_sites = (0x0035EDF8,0x0035EDFC,0x0035EE04,0x0035EE20,0x0035EE32,0x0035EE3A,0x0035EE46,0x0035EE4E)
    for i, (pc, word) in enumerate(zip(constants_sites, COEFFS)):
        literal(pc, "vldr", word, 0x01C9E8+4*i)
    for pc, op, args in (
        (0x0035EE00, "vmul.f32", "s0, s0, s11"),
        (0x0035EE08, "vmaxnm.f32", "s15, s0, s15"), (0x0035EE0C, "vcmpe.f32", "s0, s10"),
        (0x0035EE10, "vcvt.s32.f32", "s11, s15"), (0x0035EE14, "vmrs", "apsr_nzcv, fpscr"),
        (0x0035EE18, "vcvt.f32.s32", "s11, s11"), (0x0035EE1C, "vmov.f32", None),
        (0x0035EE24, "it", "pl"), (0x0035EE26, "vmov.f32", "s12, s10"),
        (0x0035EE2A, "vadd.f32", "s14, s15, s14"), (0x0035EE2E, "vsub.f32", "s15, s15, s11"),
        (0x0035EE36, "vadd.f32", "s15, s15, s12"), (0x0035EE3E, "vsub.f32", "s13, s13, s15"),
        (0x0035EE42, "vdiv.f32", "s0, s7, s13"), (0x0035EE4A, "vadd.f32", "s0, s0, s14"),
        (0x0035EE52, "vfms.f32", "s0, s15, s8"), (0x0035EE56, "vmul.f32", "s0, s0, s9"),
        (0x0035EE5A, "vcvt.u32.f32", "s0, s0"), (0x0035EE5E, "bx", "lr"),
    ):
        ins(pc, op, args)

    coeffs = unpack_from("<8I", d, 0x01C9E8)
    scale = as_f32(unpack_from("<I", d, 0x0C9C04)[0])
    for offset, rate, count, db, word in ((0x2060F8,16000,9,-21,0x3DB68780),
                                         (0x2062E4,8000,5,-13,0x3E653C40)):
        zero, bits, sections = unpack_from("<3I", d, offset)
        expect(zero == 0 and sections == count and as_f32(bits) == db, f"{rate} Hz stored EQ header")
        expect(modeled_gain_bits(as_f32(bits), scale, coeffs) == word, f"{rate} Hz exact nominal f32 bit model")
        print(f"{rate} Hz, {db} dB: {word:#010x} = {float(as_f32(word)):.11f} pre-filter multiplier (model)")
    print(f"{len(SPANS)} exact Main XIP frame-count pointer words / {sum(b-a for a,b,_ in SPANS)} bytes")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        p.error(str(exc))
