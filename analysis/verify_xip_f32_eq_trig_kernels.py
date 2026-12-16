#!/usr/bin/env python3
"""Verify XIP EQ's finite binary32 sine/cosine setup, kernels and host examples."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def f(x):
    return unpack("<f", pack("<I", x))[0]


def rn(x):
    return f(bits(x))


def fused(x, y, a):
    """Round an exact finite dyadic product-plus-add on the checked normal domain."""
    exact = Fraction(x) * Fraction(y) + Fraction(a)
    if not exact:
        return 0.0
    word = bits(float(exact))
    need(0x00800000 < word & 0x7FFFFFFF < 0x7F7FFFFF, "host fixture fused result is normal")
    # The adjacent words remove any exact-midpoint ambiguity from the host f64 seed.
    best = min((word-1, word, word+1), key=lambda w: (abs(Fraction(f(w)) - exact), w & 1))
    return f(best)


def sine_kernel(x, y, tail, coeff, fma=fused):
    if bits(x) & 0x7FFFFFFF < 0x32000000:
        return x
    z = rn(x*x)
    v = rn(x*z)
    h = coeff[0]
    for c in coeff[1:5]:
        h = fma(z, h, c)
    if not tail:
        return fma(v, fma(z, h, coeff[5]), x)
    d = fma(y, 0.5, -rn(v*h))
    d = fma(z, d, -y)
    d = fma(v, coeff[6], d)
    return rn(x-d)


def cosine_kernel(x, y, coeff, lo, hi, fma=fused):
    hx = bits(x) & 0x7FFFFFFF
    if hx < 0x32000000:
        return 1.0
    z = rn(x*x)
    p = coeff[0]
    for c in coeff[1:]:
        p = fma(z, p, c)
    r = rn(z*p)
    t = fma(z, r, -rn(x*y))
    if hx <= lo:
        return rn(1.0 - fma(0.5, z, -t))
    q = f(hx - 0x1000000) if hx <= hi else 0.28125
    a = rn(1.0 - q) if hx <= hi else 0.71875
    return rn(a - rn(fma(0.5, z, -q) - t))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    dis.detail = True

    def one(pc):
        p = pc - XIP
        return next(dis.disasm(data[p:p+4], pc, count=1), None)

    def ops(pc, *expected):
        for exp in expected:
            ins = one(pc)
            need(ins is not None, f"instruction at {pc:#x}")
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{pc:#x}: {exp}")
            pc += ins.size

    def words(off, *expected):
        need(unpack_from(f"<{len(expected)}I", data, off) == expected, f"words at {off:#x}")

    def literals(*pairs):
        for pc, off in pairs:
            ins = one(pc)
            op = ins.operands[-1]
            need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load at {pc:#x}")
            need(((pc + 4) & ~3) + op.mem.disp - XIP == off, f"literal load at {pc:#x}")

    words(0x0C97CC, 0x40C90FDB)
    words(0x19AFA8, 0x3F490FD8, 0)
    words(0x19B034, 0x3F490FD8, 0)
    words(0x19BBD4, 0xAD47D74E, 0x310F74F6, 0xB493F27C, 0x37D00D01, 0xBAB60B61, 0x3D2AAAAB,
          0x3E999999, 0x3F480000)
    words(0x19C2E4, 0x2F2EC9D3, 0xB2D72F34, 0x3638EF1B, 0xB9500D01, 0x3C088889, 0xBE2AAAAB, 0x3E2AAAAB)
    literals((0x0C0E17F0, 0x0C97CC), (0x0C1B2F2C, 0x19AFA8), (0x0C1B2F6E, 0x19AFAC),
             (0x0C1B2FB4, 0x19B034), (0x0C1B2FFA, 0x19B038))
    ops(0x0C0E17F4, "vcvt.f32.s32 s15, s15", "vcvt.f32.s32 s14, s14", "vmul.f32 s15, s15, s13",
        "vdiv.f32 s19, s15, s14", "vmov.f32 s0, s19", "bl #0xc1b2fb0")
    ops(0x0C0E1886, "vmov.f32 s0, s19", "bl #0xc1b2f28")
    ops(0x0C1B2F2E, "bic r3, r3, #0x80000000", "cmp r3, r2", "ble #0xc1b2f6e")
    ops(0x0C1B2F48, "bl #0xc1b303c", "and r0, r0, #3", "cmp r0, #1", "beq #0xc1b2f76",
        "cmp r0, #2", "beq #0xc1b2f96", "cbz r0, #0xc1b2f88", "movs r0, #1")
    ops(0x0C1B2F64, "bl #0xc1b4270")
    ops(0x0C1B2F72, "b.w #0xc1b3af0")
    ops(0x0C1B2F7E, "bl #0xc1b4270", "vneg.f32 s0, s0")
    ops(0x0C1B2F90, "bl #0xc1b3af0")
    ops(0x0C1B2F9E, "bl #0xc1b3af0", "vneg.f32 s0, s0")
    ops(0x0C1B2FB6, "bic r3, r3, #0x80000000", "cmp r3, r2", "ble #0xc1b2ff8")
    ops(0x0C1B2FD0, "bl #0xc1b303c", "and r0, r0, #3", "cmp r0, #1", "beq #0xc1b3002",
        "cmp r0, #2", "beq #0xc1b3020", "cbz r0, #0xc1b3010")
    ops(0x0C1B2FEA, "bl #0xc1b3af0", "vneg.f32 s0, s0")
    ops(0x0C1B2FF8, "movs r0, #0", "vldr s1, [pc, #0x3c]", "b.w #0xc1b4270")
    ops(0x0C1B300A, "bl #0xc1b3af0")
    ops(0x0C1B3010, "movs r0, #1", "vldr s1, [sp, #4]", "vldr s0, [sp]", "bl #0xc1b4270")
    ops(0x0C1B3020, "movs r0, #1", "vldr s1, [sp, #4]", "vldr s0, [sp]", "bl #0xc1b4270", "vneg.f32 s0, s0")

    literals((0x0C1B428C, 0x19C2E4), (0x0C1B4290, 0x19C2E8), (0x0C1B4294, 0x19C2EC),
             (0x0C1B429C, 0x19C2F0), (0x0C1B42A0, 0x19C2F4), (0x0C1B42B6, 0x19C2F8),
             (0x0C1B42C8, 0x19C2FC))
    ops(0x0C1B4278, "cmp.w r3, #0x32000000", "bge #0xc1b4288", "vcvt.s32.f32 s15, s0",
        "vmov r3, s15", "cbz r3, #0xc1b42e0", "vmul.f32 s15, s0, s0")
    ops(0x0C1B42E0, "bx lr")
    ops(0x0C1B4298, "vfma.f32 s11, s15, s10")
    ops(0x0C1B42A4, "vmul.f32 s10, s0, s15", "vfma.f32 s12, s11, s15", "vfma.f32 s13, s12, s15",
        "vfma.f32 s14, s13, s15", "cbnz r0, #0xc1b42c4", "vldr s13, [pc, #0x40]",
        "vfma.f32 s13, s15, s14", "vfma.f32 s0, s13, s10", "bx lr")
    ops(0x0C1B42C4, "vnmul.f32 s14, s14, s10", "vldr s13, [pc, #0x30]", "vmov.f32 s12, #5.000000e-01",
        "vfma.f32 s14, s1, s12", "vfnms.f32 s1, s14, s15", "vfma.f32 s1, s10, s13", "vsub.f32 s0, s0, s1")

    literals((0x0C1B3B5C, 0x19BBD4), (0x0C1B3B60, 0x19BBD8), (0x0C1B3B64, 0x19BBDC),
             (0x0C1B3B6C, 0x19BBE0), (0x0C1B3B70, 0x19BBE4), (0x0C1B3B74, 0x19BBE8),
             (0x0C1B3B78, 0x19BBEC), (0x0C1B3B92, 0x19BBF0), (0x0C1B3B0E, 0x19BBD4),
             (0x0C1B3B12, 0x19BBD8), (0x0C1B3B16, 0x19BBDC), (0x0C1B3B1E, 0x19BBE0),
             (0x0C1B3B22, 0x19BBE4), (0x0C1B3B26, 0x19BBE8))
    ops(0x0C1B3AF8, "cmp.w r3, #0x32000000", "bge #0xc1b3b58", "vcvt.s32.f32 s15, s0",
        "vmov r3, s15", "cmp r3, #0", "beq #0xc1b3bcc")
    ops(0x0C1B3BCC, "vmov.f32 s0, #1.000000e+00", "bx lr")
    ops(0x0C1B3B68, "vfma.f32 s10, s14, s13")
    ops(0x0C1B3B7A, "cmp r3, r2", "vfma.f32 s11, s10, s14", "vfma.f32 s12, s11, s14",
        "vfma.f32 s15, s12, s14", "vfma.f32 s13, s15, s14", "vmul.f32 s13, s13, s14", "ble #0xc1b3b3e")
    ops(0x0C1B3B3E, "vnmul.f32 s1, s1, s0", "vmov.f32 s15, #5.000000e-01", "vmov.f32 s0, #1.000000e+00",
        "vfma.f32 s1, s14, s13", "vfnms.f32 s1, s14, s15", "vsub.f32 s0, s0, s1")
    ops(0x0C1B3B94, "cmp r3, r2", "bgt #0xc1b3bc2", "add.w r3, r3, #-0x1000000", "vmov.f32 s12, #1.000000e+00",
        "vmov s15, r3", "vsub.f32 s12, s12, s15", "vmov.f32 s11, #5.000000e-01", "vnmul.f32 s1, s1, s0",
        "vfnms.f32 s15, s14, s11", "vfma.f32 s1, s14, s13", "vsub.f32 s1, s15, s1", "vsub.f32 s0, s12, s1")
    ops(0x0C1B3BC2, "vmov.f32 s12, #7.187500e-01", "vmov.f32 s15, #2.812500e-01", "b #0xc1b3ba8")

    sine = unpack_from("<7f", data, 0x19C2E4)
    cosine = unpack_from("<6f", data, 0x19BBD4)
    lo, hi = unpack_from("<II", data, 0x19BBEC)
    k = unpack_from("<f", data, 0x0C97CC)[0]
    for freq, angle, sw, cw in (
        (1175, 0x3E1D7F9F, 0x3E1CE0D7, 0x3F7CFA59),
        (2000, 0x3E860A92, 0x3E8483EE, 0x3F7746EA),
        (5000, 0x3F278D37, 0x3F1BD7CB, 0x3F4B1934),
        (5985, 0x3F488F2C, 0x3F34A9DE, 0x3F355FDA),
    ):
        x = rn(rn(rn(freq)*k) / rn(48000))
        s, c = sine_kernel(x, 0.0, False, sine), cosine_kernel(x, 0.0, cosine, lo, hi)
        need((bits(x), bits(s), bits(c)) == (angle, sw, cw), f"direct host example {freq}")
    x = f(0x3E1D7F9F)
    need(bits(sine_kernel(x, 0.0, False, sine, lambda a, b, d: rn(rn(a*b)+d))) == 0x3E1CE0D6,
         "separate multiply/add yields a different sine")
    need(bits(sine_kernel(-0.0, 0.0, False, sine)) == 0x80000000 and
         cosine_kernel(-0.0, 0.0, cosine, lo, hi) == 1.0, "tiny signed zero")
    need(bits(sine_kernel(0.5, 0.0, True, sine)) == 0x3EF57744 and
         bits(sine_kernel(0.5, 2**-24, True, sine)) == 0x3EF57745, "reduced sine tail")
    need(bits(cosine_kernel(rn(0.65), 0.0, cosine, lo, hi)) == 0x3F4BCC26 and
         bits(cosine_kernel(rn(0.65), 2**-25, cosine, lo, hi)) == 0x3F4BCC25, "cosine tail")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("EQ angle, finite binary32 trigonometry and fused host examples: OK")


if __name__ == "__main__":
    main()
