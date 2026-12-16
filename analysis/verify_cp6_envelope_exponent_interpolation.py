#!/usr/bin/env python3
"""Check ordinary LLAC envelope conversion and synthetic binary32 examples."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT, RAM, FLASH = 0x00200B80, 0x20010300, 0x2C018000


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def word(x):
    return unpack("<I", pack("<f", x))[0]


def real(bits):
    return unpack("<f", pack("<I", bits))[0]


def rne(x):
    """Round an exact rational to nearest-even binary32 in the modeled range."""
    x = Fraction(x)
    if not x:
        return 0.0
    pos = abs(x)
    p = pos.numerator.bit_length() - pos.denominator.bit_length()
    if pos < Fraction(2) ** p:
        p -= 1
    unit = Fraction(2) ** max(p - 23, -149)
    return float(round(x / unit) * unit)


def mul(a, b):
    return rne(Fraction(a) * Fraction(b))


def fma(a, b, c):
    return rne(Fraction(a) * Fraction(b) + Fraction(c))


def gain(x, frac, integer):
    n = abs(int(x))
    if x < 0:
        residue = rne(Fraction(n) + Fraction(x))
        j = -int(mul(residue, 100))
        w = fma(-residue, 100, -j)
    else:
        residue = rne(Fraction(x) - n)
        t = mul(residue, 100)
        j = int(t)
        w = rne(Fraction(t) - j)
    blend = fma(frac[j], rne(1 - Fraction(w)), mul(w, frac[j + 1]))
    a = mul(integer[n], blend)
    return n, j, word(w), word(rne(1 / Fraction(a)) if x < 0 else a)


def fold(values, p):
    k = 64 - p
    return [mul(rne(Fraction(values[2 * i]) + Fraction(values[2 * i + 1])), 0.5)
            for i in range(k)] + values[2 * k:]


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    lay = unpack_from("<52I", data, 0x1C1414)
    start, end, ds, de = (lay[i] - FLASH for i in (32, 45, 6, 19))
    need((start, end, ds, de) == (0x02D13C, 0x039884, 0x050F24, 0x05A4C8), "slot 6 layout")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def of(pc):
        out = start + pc - TEXT
        need(start <= out <= end - 4, f"text alias {pc:#x}")
        return out

    def ins(pc, expected):
        off = of(pc)
        op = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(op and f"{op.mnemonic} {op.op_str}" == expected, f"{pc:#x} {expected}")
        return op

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(of(((pc + 4) & ~3) + ref.mem.disp) == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    for pc, op in (
        (0x00200F9C, "bl #0x207ef0"),
        (0x00207EF4, "mov r5, r1"), (0x00207EFC, "mov r7, r2"),
        (0x00207F30, "add.w r6, r7, #0xf0"), (0x00207F98, "cmp r6, lr"),
        (0x00207FCE, "bgt #0x20807c"), (0x00207FC8, "cmp r5, #0x3f"),
        (0x00207FD0, "rsb.w r1, r5, #0x40"), (0x00207FD4, "cmp r1, #0x1f"),
        (0x00207FD6, "bgt.w #0x20816e"), (0x00207FDA, "vmov.f32 s13, #5.000000e-01"),
        (0x00207FE2, "lsl.w ip, r1, #1"), (0x00207FE6, "add.w r0, r7, r1, lsl #3"),
        (0x00207FEA, "vldr s15, [r6]"), (0x00207FEE, "vldr s14, [r6, #4]"),
        (0x00207FF2, "vadd.f32 s15, s15, s14"), (0x00207FF6, "vmul.f32 s15, s15, s13"),
        (0x00207FFA, "adds r6, #8"), (0x00207FFC, "cmp r0, r6"),
        (0x00207FFE, "vstmia r2!, {s15}"), (0x00208002, "bne #0x207fea"),
        (0x00208010, "lsls r2, r1, #2"), (0x00208016, "ldr lr, [r6, #8]!"),
        (0x0020801A, "str lr, [r0], #4"), (0x00208022, "sub.w r1, ip, r1"),
        (0x00208026, "add.w r1, r7, r1, lsl #2"), (0x0020802A, "add.w r0, r7, ip, lsl #2"),
        (0x0020802E, "ldr r6, [r0], #4"), (0x00208032, "add.w ip, ip, #1"),
        (0x00208036, "cmp.w ip, #0x40"), (0x0020803A, "str r6, [r1], #4"),
        (0x00208048, "bl #0x2b0298"), (0x0020804C, "mov.w r2, #0x194"),
        (0x00208054, "bl #0x2b0298"), (0x00208058, "movs r2, #0x68"),
        (0x0020805E, "bl #0x2b0298"), (0x00208064, "bgt #0x208096"),
        (0x00208080, "mov.w r2, #0x194"), (0x00208088, "bl #0x2b0298"),
        (0x0020808C, "movs r2, #0x68"), (0x00208092, "bl #0x2b0298"),
        (0x00208096, "movs r2, #0"), (0x0020809C, "vmov.f32 s12, #1.000000e+00"),
        (0x002080A0, "vldmia r4!, {s15}"), (0x002080A4, "vcmpe.f32 s15, #0"),
        (0x002080AC, "vcvt.s32.f32 s14, s15"), (0x002080B0, "blt #0x208102"),
        (0x002080B2, "vcvt.f32.s32 s13, s14"), (0x002080B6, "vsub.f32 s15, s15, s13"),
        (0x002080BA, "vmul.f32 s15, s15, s11"), (0x002080C2, "vcvt.s32.f32 s13, s15"),
        (0x002080C6, "add.w r3, r7, r3, lsl #2"), (0x002080CA, "vldr s14, [r3]"),
        (0x002080D6, "add.w r1, r6, r3, lsl #2"), (0x002080DA, "vldr s9, [r1, #4]"),
        (0x002080DE, "vsub.f32 s15, s15, s13"), (0x002080E2, "vldr s10, [r1]"),
        (0x002080E6, "vsub.f32 s13, s12, s15"), (0x002080EA, "vmul.f32 s15, s15, s9"),
        (0x002080EE, "vfma.f32 s15, s10, s13"), (0x002080F2, "vmul.f32 s15, s14, s15"),
        (0x002080F6, "adds r2, #1"), (0x002080F8, "cmp r5, r2"),
        (0x002080FA, "vstr s15, [r4, #-4]"), (0x002080FE, "bne #0x2080a0"),
        (0x00208106, "rsbs r3, r3, #0"), (0x00208110, "vadd.f32 s15, s13, s15"),
        (0x00208114, "vmul.f32 s13, s15, s11"), (0x00208118, "vcvt.s32.f32 s14, s13"),
        (0x0020811C, "add.w r3, r7, r3, lsl #2"), (0x00208120, "vldr s10, [r3]"),
        (0x00208128, "rsbs r1, r3, #0"), (0x00208132, "rsb.w r3, r3, #1"),
        (0x00208136, "add.w r3, r6, r3, lsl #2"), (0x0020813A, "vldr s9, [r3]"),
        (0x0020813E, "vfnma.f32 s14, s15, s11"), (0x00208142, "add.w r1, r6, r1, lsl #2"),
        (0x00208146, "vsub.f32 s15, s12, s14"), (0x0020814A, "vldr s13, [r1]"),
        (0x0020814E, "vmul.f32 s14, s14, s9"), (0x00208152, "vfma.f32 s14, s13, s15"),
        (0x00208156, "vmul.f32 s14, s14, s10"), (0x0020815A, "vdiv.f32 s15, s12, s14"),
        (0x0020815E, "adds r2, #1"), (0x00208160, "cmp r5, r2"),
        (0x00208162, "vstr s15, [r4, #-4]"), (0x00208166, "bne #0x2080a0"),
    ):
        ins(pc, op)
    frac_off, int_off, after = 0x05237C, 0x052510, 0x052578
    frac_ptr, int_ptr = (RAM + off - ds for off in (frac_off, int_off))
    literal(0x00208050, "ldr r1, [pc, #0x12c]", 0x03473C, frac_ptr)
    literal(0x0020805C, "ldr r1, [pc, #0x124]", 0x034740, int_ptr)
    literal(0x00208084, "ldr r1, [pc, #0xf8]", 0x03473C, frac_ptr)
    literal(0x00208090, "ldr r1, [pc, #0xf0]", 0x034740, int_ptr)
    literal(0x00208098, "vldr s11, [pc, #0xec]", 0x034744, 0x42C80000)
    need(int_off - frac_off == 101 * 4 and after - int_off == 26 * 4, "two table extents")
    frac = unpack_from("<101f", data, frac_off)
    integer = unpack_from("<26f", data, int_off)
    need(all(word(f) == word(2 ** (j / 100)) for j, f in enumerate(frac)), "fractional entries")
    need(integer == tuple(float(2 ** n) for n in range(26)), "integer entries")
    for bits, expected in (
        (0x3FB00000, (1, 37, 0x3F000000, 0x4025FF18)),
        (0xBFB00000, (1, 37, 0x3F000000, 0x3EC566DC)),
        (0x3D75C28F, (0, 6, 0x00000000, 0x3F856F85)),
        (0xBD75C28F, (0, 6, 0xB4100000, 0x3F759255)),
        (0x3F7FFFFF, (0, 99, 0x3F7FFF80, 0x3FFFFFFF)),
        (0x41CFFFFF, (25, 99, 0x3F7FF380, 0x4C7FFFEA)),
    ):
        need(gain(real(bits), frac, integer) == expected, f"synthetic q bits {bits:#010x}")
    need(mul(real(0x3F7FFFFF), 100) < 100 and int(real(0x41CFFFFF)) == 25,
         "nominal table bound witnesses")
    # First four interpolated values for two initial knots (-2, 6).
    vals = [-2.0, -2.0, -1.0, 1.0, 3.0, 5.0] + [6.0] * 58
    for p in range(33, 65):
        k = 64 - p
        result = fold(vals, p)
        need(len(result) == p and result[k:] == vals[2 * k:], f"fold footprint P={p}")
    need(fold(vals, 62)[:4] == [-2.0, 0.0, 3.0, 5.0], "synthetic pair means")
    need(gain(fold(vals, 62)[1], frac, integer)[-1] == 0x3F800000, "fold before exponent")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("CP6 envelope exponent interpolation: fold order, two bounded tables and signed paths passed")


if __name__ == "__main__":
    main()
