#!/usr/bin/env python3
"""Verify finite Main XIP type-9/type-10 EQ scratch coefficients."""
from argparse import ArgumentParser
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_xip_f32_eq_trig_kernels import (
    bits,
    cosine_kernel,
    f,
    fused,
    rn,
    sine_kernel,
)
from verify_xip_f32_medium_angle_reduction import reduce_finite

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
AMP = (0x3DAA152D, 0xC2FC0000, 0, 0x42F28C51, 0x409AF5F8, 0x41DDD2FE, 0x3FBEBC8D, 0x4B000000)
DATA_LOADS = (
    (0x0C0E13FA, 0x0C97C8), (0x0C0E18DC, 0x0C97CC),
    (0x0C0E1416, 0x0C97D0), (0x0C0E1426, 0x0C97D4), (0x0C0E1432, 0x0C97D8), (0x0C0E144E, 0x0C97DC),
    (0x0C0E1460, 0x0C97E0), (0x0C0E1468, 0x0C97E4), (0x0C0E1474, 0x0C97E8), (0x0C0E147C, 0x0C97EC),
    (0x0C0E18F8, 0x0C97D0), (0x0C0E18FC, 0x0C97D4), (0x0C0E1904, 0x0C97D8), (0x0C0E1928, 0x0C97DC),
    (0x0C0E1946, 0x0C97E0), (0x0C0E194E, 0x0C97E4), (0x0C0E195A, 0x0C97E8), (0x0C0E1962, 0x0C97EC),
    (0x0C1B5842, 0x19D84C),
)

EXAMPLES = (
    (2000, 6, 0x3E860A92, 0x3FB4CE40,
     (0xBFD9FCF9, 0x3F3ECEF4, 0x3F88123C, 0xBFD74AFE, 0x3F340E73),
     (0xBFCA85C7, 0x3F29604D, 0x3FF03F34, 0xC04C92FA, 0x3FB3111F)),
    (2000, -6, 0x3E860A92, 0x3F353C40,
     (0xBFCA85DC, 0x3F296067, 0x3F70D0C8, 0xBFCD0EE4, 0x3F337D8E),
     (0xBFD9FCEB, 0x3F3ECEDF, 0x3F086559, 0xBF57CE95, 0x3EB47C8A)),
    (8000, 6, 0x3F860A92, 0x3FB4CE40,
     (0xBF4FAA8A, 0x3E9FE5DA, 0x3FA21DEC, 0xBF0FD3D5, 0x3E971B93),
     (0xBEE31E7B, 0x3E6E9D87, 0x3FC9A61C, 0xBFA393A7, 0x3EFBE674)),
    (2000, 0, 0x3E860A92, 0x3F800000,
     (0xBFD2E393, 0x3F34A819, 0x3F800000, 0xBFD2E393, 0x3F34A819),
     (0xBFD2E393, 0x3F34A819, 0x3F800000, 0xBFD2E393, 0x3F34A819)),
)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def arguments(data, freq, rate, gain):
    """Use the verified finite trig and type-8 gain reduction primitives."""
    turn, scale, floor, zero, base, den, num, mult, bias = unpack_from("<9f", data, 0x0C97CC)
    x = rn(rn(rn(freq) * turn) / rn(rate))
    u0 = rn(gain * scale)
    u = max(u0, floor)
    v = rn(rn(u - rn(int(u))) + (1.0 if u0 < zero else zero))
    t = rn(rn(num / rn(den - v)) + rn(u + base))
    amp = f(int(rn(fused(-v, mult, t) * bias)))

    lim0, lim1, p1, near, t1, lim2 = unpack_from("<6I", data, 0x19B270)
    p2, t2, inv, _, p3, t3 = unpack_from("<6I", data, 0x19B290)
    const = (lim0, lim1, f(p1), near, f(t1), lim2, f(p2), f(t2), f(inv), f(p3), f(t3))
    n, y0, y1, passes = reduce_finite(x, const, unpack_from("<32I", data, 0x180BC))
    sk = sine_kernel(y0, y1, passes != 0, unpack_from("<7f", data, 0x19C2E4))
    lo, hi = unpack_from("<2I", data, 0x19BBEC)
    ck = cosine_kernel(y0, y1, unpack_from("<6f", data, 0x19BBD4), lo, hi)
    sine, cosine = ((sk, ck), (ck, -sk), (-sk, -ck), (-ck, sk))[n & 3]
    return x, amp, sine, cosine


def coefficients(a, s, c, q, typ):
    """Replay the finite VFP coefficients, plus the two alternative rounded b0/b2 pairs."""
    h = rn(rn(s * 0.5) / q)
    w, b = rn(h + h), rn(sqrt(a))
    plus, minus = fused(b, w, 1.0), fused(-b, w, 1.0)
    ell, j, p1 = rn(a - 1.0), rn(1.0 - a), rn(a + 1.0)
    p, m = fused(ell, c, a), fused(j, c, a)
    u, v = fused(c, p1, ell), fused(-c, p1, ell)
    if typ == 9:
        den, num = p, m
        lhs, rhs = rn(-2.0 * u), rn(rn(a + a) * v)
    else:
        den, num = m, p
        lhs, rhs = rn(v + v), rn(rn(-2.0 * a) * u)
    d, n0, n2 = rn(den + plus), rn(num + plus), rn(num + minus)
    r = rn(1.0 / d)
    before = tuple(rn(rn(n * a) * r) for n in (n0, n2))
    after = tuple(rn(rn(n * r) * a) for n in (n0, n2))
    if typ == 9:
        b0, b2 = after
        swapped = before
        divided = tuple(rn(rn(n / d) * a) for n in (n0, n2))
    else:
        b0, b2 = before
        swapped = after
        divided = tuple(rn(rn(n * a) / d) for n in (n0, n2))
    row = rn(lhs * r), rn(rn(den + minus) * r), b0, rn(rhs * r), b2
    return tuple(map(bits, row)), tuple(map(bits, swapped)), tuple(map(bits, divided))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    dis.detail = True

    def ops(pc, *expected, base=XIP):
        off = pc - base
        insns = list(dis.disasm(data[off:off+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count at {pc:#x}")
        for ins, exp in zip(insns, expected, strict=True):
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{ins.address:#x}: {exp}")

    for pc, off in DATA_LOADS:
        ins = next(dis.disasm(data[pc-XIP:pc-XIP+4], pc, count=1), None)
        need(ins is not None, f"literal instruction {pc:#x}")
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load {pc:#x}")
        need(((pc + 4) & ~3) + op.mem.disp - XIP == off, f"literal offset {pc:#x}")
    need(unpack_from("<10I", data, 0x0C97C8) == (0x40C90FDB, 0x40C90FDB, *AMP), "turn and amplitude pool")
    need(unpack_from("<I", data, 0x19D84C)[0] == 0x0035ED69, "state clear Thumb pointer")

    ops(0x0C0E13C6, "subs r3, #2", "vpush {d8, d9}", "mov r4, r0", "vmov.f32 s16, s1", "vmov s14, r1",
        "vmov s15, r2", "vmov.f32 s17, s0", "cmp r3, #8", "bhi.w #0xc0e1a10", "tbh [pc, r3, lsl #1]")
    for header, n, kinds in (
        (0x2060F8, 9, (3, 8, 8, 8, 8, 8, 8, 8, 8)),
        (0x2062E4, 5, (3, 8, 2, 8, 8)),
    ):
        count = unpack_from("<I", data, header+8)[0]
        need(count == n, "stock call active slot count")
        need(tuple(data[header+12+24*i] for i in range(count)) == kinds, "stock call slot types")
    j9, j10 = unpack_from("<2H", data, 0x0C93F6)
    need((j9, j10) == (0x027A, 0x0009), "shelf table halfwords")
    need(tuple(0x0C0E13E8 + 2*j for j in (j9, j10)) == (0x0C0E18DC, 0x0C0E13FA), "shelf table destinations")
    for pc in (0x0C0E13FE, 0x0C0E18E0):
        ops(pc, "vcvt.f32.s32 s15, s15", "vcvt.f32.s32 s14, s14", "vmul.f32 s15, s15, s13",
            "vdiv.f32 s19, s15, s14", "vmov.f32 s0, s19", "bl #0xc1b2fb0")
    ops(0x0C0E1436, "vcmpe.f32 s17, s12", "vdiv.f32 s17, s11, s16", "vcvt.s32.f32 s11, s15")
    ops(0x0C0E141E, "vmul.f32 s17, s17, s6", "vmov.f32 s11, s0", "vldr s15, [pc, #0x3ac]",
        "vmul.f32 s11, s11, s7", "vmaxnm.f32 s15, s17, s15")
    ops(0x0C0E1442, "vmov.f32 s18, #1.000000e+00", "vcvt.f32.s32 s11, s11", "vmrs apsr_nzcv, fpscr",
        "vldr s14, [pc, #0x38c]", "it mi", "vmovmi.f32 s12, s18", "vadd.f32 s14, s15, s14",
        "vsub.f32 s15, s15, s11", "vldr s13, [pc, #0x37c]", "vadd.f32 s15, s15, s12")
    ops(0x0C0E1900, "vmul.f32 s17, s17, s14", "vldr s11, [pc, #-0x130]", "vmaxnm.f32 s15, s17, s15",
        "vmov.f32 s10, s0", "vmov.f32 s6, #5.000000e-01", "vcmpe.f32 s17, s11", "vmul.f32 s14, s10, s6",
        "vcvt.s32.f32 s10, s15", "vmov.f32 s18, #1.000000e+00", "vcvt.f32.s32 s10, s10")
    ops(0x0C0E1930, "vdiv.f32 s17, s14, s16", "vadd.f32 s14, s15, s13", "ite pl",
        "vmovpl.f32 s13, s11", "vmovmi.f32 s13, s18")
    ops(0x0C0E1478, "vadd.f32 s16, s16, s14", "vldr s10, [pc, #0x36c]", "vfms.f32 s16, s15, s9",
        "vmul.f32 s16, s16, s10", "vcvt.u32.f32 s16, s16", "vmov.f32 s0, s19", "bl #0xc1b2f28")
    ops(0x0C0E195E, "vadd.f32 s16, s16, s14", "vldr s9, [pc, #-0x178]", "vfms.f32 s16, s15, s8",
        "vmul.f32 s16, s16, s9", "vcvt.u32.f32 s16, s16", "vmov.f32 s0, s19", "bl #0xc1b2f28")

    ops(0x0C0E1494, "vadd.f32 s17, s17, s17", "vsqrt.f32 s12, s16", "vmov.f32 s14, #-2.000000e+00",
        "vmov.f32 s10, s18", "vmov.f32 s8, s18", "vsub.f32 s15, s16, s18", "vfma.f32 s10, s12, s17",
        "vsub.f32 s9, s18, s16", "vmul.f32 s13, s16, s14", "vfms.f32 s8, s12, s17", "vmov.f32 s14, s16",
        "vmov.f32 s12, s16", "vadd.f32 s11, s16, s18", "vfma.f32 s14, s15, s0", "vfma.f32 s12, s0, s9",
        "vmov.f32 s7, s15", "vadd.f32 s9, s12, s10", "vfma.f32 s7, s0, s11", "vfms.f32 s15, s0, s11",
        "vadd.f32 s11, s14, s10", "vadd.f32 s14, s14, s8", "vdiv.f32 s10, s18, s9",
        "vmul.f32 s11, s11, s16", "vmul.f32 s13, s13, s7", "vmul.f32 s16, s14, s16",
        "vadd.f32 s15, s15, s15", "vadd.f32 s12, s12, s8", "vmul.f32 s11, s11, s10",
        "vmul.f32 s14, s13, s10", "vmul.f32 s16, s16, s10", "vmul.f32 s15, s15, s10",
        "vmul.f32 s12, s12, s10", "vstr s11, [r4, #8]", "vstr s14, [r4, #0xc]", "vstr s16, [r4, #0x10]",
        "vstr s15, [r4]", "vstr s12, [r4, #4]")
    ops(0x0C0E197A, "vsub.f32 s10, s18, s16", "vmov.f32 s14, s16", "vsub.f32 s15, s16, s18",
        "vsqrt.f32 s8, s16", "vfma.f32 s14, s10, s0", "vadd.f32 s17, s17, s17", "vmov.f32 s12, s16",
        "vmov.f32 s13, s18", "vmov.f32 s10, s18", "vadd.f32 s9, s16, s18", "vfms.f32 s10, s8, s17",
        "vfma.f32 s13, s8, s17", "vfma.f32 s12, s0, s15", "vmov.f32 s8, s15", "vfma.f32 s15, s0, s9",
        "vfms.f32 s8, s0, s9", "vadd.f32 s9, s12, s13", "vadd.f32 s11, s16, s16", "vadd.f32 s13, s14, s13",
        "vadd.f32 s12, s12, s10", "vadd.f32 s14, s14, s10", "vmov.f32 s7, #-2.000000e+00",
        "vdiv.f32 s10, s18, s9", "vmul.f32 s11, s11, s8", "vmul.f32 s15, s15, s7", "vmul.f32 s13, s13, s10",
        "vmul.f32 s14, s14, s10", "vmul.f32 s13, s13, s16", "vmul.f32 s11, s11, s10", "vmul.f32 s15, s15, s10",
        "vmul.f32 s12, s12, s10", "vmul.f32 s16, s14, s16", "vstr s11, [r4, #0xc]", "vstr s15, [r4]",
        "vstr s12, [r4, #4]", "vstr s13, [r4, #8]", "vstr s16, [r4, #0x10]", "b #0xc0e1528")
    ops(0x0C0E1528, "vpop {d8, d9}", "mov r0, r4", "pop.w {r4, lr}", "movs r1, #1", "b.w #0xc1b5840")
    ops(0x0C1B5840, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x0035ED74, "str r3, [r0, #0x14]", "str r3, [r0, #0x18]", "str r3, [r0, #0x1c]", base=0x00342478)

    for freq, gain, angle, amp, type9, type10 in EXAMPLES:
        x, a, s, c = arguments(data, freq, 48000, gain)
        need((bits(x), bits(a)) == (angle, amp), "angle and amplitude fixtures")
        row9, swap9, div9 = coefficients(a, s, c, 0.75, 9)
        row10, swap10, div10 = coefficients(a, s, c, 0.75, 10)
        need((row9, row10) == (type9, type10), f"native-order fixtures at f={freq}, gain={gain}")
        if (freq, gain) == (2000, -6):
            need((row9[-1], swap9[-1]) == (0x3F337D8E, 0x3F337D8F), "type-9 b2 scale order")
        if (freq, gain) == (2000, 6):
            need((row10[-1], swap10[-1], div10[-1]) == (0x3FB3111F, 0x3FB31120, 0x3FB31120),
                 "type-10 b2 scale order and reciprocal")
        if (freq, gain) == (8000, 6):
            need((row9[2], div9[0]) == (0x3FA21DEC, 0x3FA21DED), "type-9 b0 reciprocal")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("Main XIP finite shelf coefficients for type 9 and type 10: OK")


if __name__ == "__main__":
    main()
