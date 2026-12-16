#!/usr/bin/env python3
"""Verify the finite local CP0 beamformer complex bin calculation."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ()


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def host_fma(a, b, c):
    z = Fraction(a) * Fraction(b) + Fraction(c)
    as_f64 = float(z)
    need(Fraction(as_f64) == z, "exact dyadic intermediate in FMA fixture")
    return f32(as_f64)


def check_host_arithmetic(image):
    floor_det, zero, eps = unpack_from("<3f", image, 0x02278C)

    def mix(p1, p2, cr, ci, phase, x, y):
        a, b = phase
        det = f32(f32(p1 * p2) - host_fma(cr, cr, f32(ci * ci)))
        t = f32(1.0 / max(det, floor_det))
        j, rr, u = -f32(t*ci), -f32(t*cr), f32(t*p1)
        w1i = host_fma(u, b, -j)
        w1r = host_fma(u, a, rr)
        w0r = host_fma(t, p2, host_fma(rr, a, -f32(j*b)))
        w0i = f32(host_fma(b, rr, f32(j*a)) + zero)
        proj = host_fma(w1r, a, f32(b*w1i))
        denom = f32(f32(proj + w0r) + eps)
        k = f32(1.0 / denom)
        w0r, w0i, w1r, w1i = (f32(k*w) for w in (w0r, w0i, w1r, w1i))

        def contribution(v, wr, wi):
            vr, vi = v
            return host_fma(vr, wr, f32(vi*wi)), host_fma(vi, wr, -f32(vr*wi))

        xr, xi = contribution(x, w0r, w0i)
        yr, yi = contribution(y, w1r, w1i)
        return tuple(map(bits, (det, denom, w0r, w0i, w1r, w1i, f32(xr+yr), f32(xi+yi))))

    x, y = (1.0, 0.5), (0.25, -1.0)
    need(mix(2.0, 2.0, 0.0, -1.0, (1.0, 0.0), x, y)
         == (0x40400000, 0x3FAAAAAB, 0x3F000000, 0x3E800000, 0x3F000000, 0xBE800000,
             0x3F800000, 0xBEE00000),
         "finite unit-phase fixture with distinct reciprocal and conjugate signs")
    need(mix(2.0, 3.0, 0.5, -0.25, (0.75, -0.5), x, y)
         == (0x40B60000, 0x3F39AB9B, 0x3F2AAAAB, 0x3DD9364E, 0x3E783E10, 0xBE9B26CA,
             0x3F8AAAAB, 0x3D783E10),
         "nonzero complex cross term and both phase components")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation, p, raw in (
        (0x0020548C, "vldr s23, [pc, #0x1d4]", 0x02278C, 0x26901D7D),
        (0x00205490, "vldr s18, [pc, #0x1d4]", 0x022790, 0x00000000),
        (0x00205494, "vldr s17, [pc, #0x1d4]", 0x022794, 0x0DA24260),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock scalar word")

    instructions = """
2057c0 mov r3, r8
2057c2 ldr r0, [r4, #0x14]
2057c4 mov r2, r7
2057c6 mov r1, r5
2057c8 bl #0x205444
20544e mov r5, r1
205476 vmov.f32 s22, #1.000000e+00
20547a ldrd r4, r1, [sl, #4]
205498 mov sb, r1
20549a mov r6, r2
20549c mov r8, r3
2054ac vmul.f32 s14, s15, s12
2054b0 vmul.f32 s13, s16, s16
2054b4 adds r7, #1
2054b6 vfma.f32 s13, s20, s20
2054ba add.w r8, r8, #8
2054be add.w sb, sb, #8
2054c2 adds r5, #8
2054c4 vsub.f32 s14, s14, s13
2054c8 adds r6, #8
2054ca vcmpe.f32 s14, s23
2054ce vmrs apsr_nzcv, fpscr
2054d2 it mi
2054d4 vmov.f32 s14, s23
2054d8 vdiv.f32 s10, s22, s14
2054de add.w r4, r4, #0x10
2054e2 vnmul.f32 s16, s10, s16
2054e6 vmul.f32 s13, s10, s15
2054ea vnmul.f32 s20, s10, s20
2054ee vmov.f32 s15, s16
2054f2 vfnms.f32 s15, s13, s29
2054f6 vnmul.f32 s14, s16, s29
2054fa vmov.f32 s11, s20
2054fe vfma.f32 s11, s13, s30
205502 vfma.f32 s14, s20, s30
205506 vmul.f32 s13, s29, s15
20550a vfma.f32 s14, s10, s12
20550e vfma.f32 s13, s11, s30
205512 vmul.f32 s16, s16, s30
205516 vadd.f32 s13, s13, s14
20551a vfma.f32 s16, s29, s20
20551e vadd.f32 s12, s13, s17
205522 vadd.f32 s16, s16, s18
205526 vdiv.f32 s13, s22, s12
20552a vmul.f32 s16, s13, s16
20552e vmul.f32 s15, s13, s15
205532 vmul.f32 s14, s13, s14
205536 vmul.f32 s12, s21, s15
20553a vmul.f32 s13, s13, s11
20553e vmul.f32 s11, s27, s16
205542 vnmul.f32 s16, s16, s28
205546 vnmul.f32 s15, s15, s26
20554a vfma.f32 s11, s28, s14
20554e vfma.f32 s16, s27, s14
205552 vmov.f32 s14, s12
205556 vfma.f32 s14, s26, s13
20555a vfma.f32 s15, s21, s13
20555e vadd.f32 s14, s14, s11
205562 vadd.f32 s15, s15, s16
205566 vstr s14, [r8, #-8]
20556a vstr s15, [r8, #-4]
205574 vldr s28, [r5]
205578 vldr s21, [r6, #4]
20557c vldr s27, [r5, #4]
205580 vldr s26, [r6]
205584 vldr s30, [sb]
205588 vldr s29, [sb, #4]
20558c vldr s15, [r4]
205590 vldr s12, [r4, #4]
205594 vldr s20, [r4, #8]
205598 vldr s16, [r4, #0xc]
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic(image)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 beamformer determinant, weight normalization and conjugate bin sum.")


if __name__ == "__main__":
    main()
