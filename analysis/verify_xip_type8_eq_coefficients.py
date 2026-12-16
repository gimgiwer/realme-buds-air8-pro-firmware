#!/usr/bin/env python3
"""Verify ordinary finite type-8 EQ synthesis and the installed coefficient order."""

from argparse import ArgumentParser
from hashlib import sha256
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
XIP, UPPER = 0x0C018000, 0x0035C000 - 0x019B88


def need(ok, what):
    if not ok:
        raise ValueError(what)


def reference(data, freq, rate, q, gain):
    """Compute ordinary finite synthetic builder and caller words (no execution of image code)."""
    turn, scale, floor, zero, base, den, num, mult, bias = unpack_from("<9f", data, 0x0C97CC)
    x = rn(rn(rn(freq)*turn)/rn(rate))
    u0 = rn(gain*scale)
    u = max(u0, floor)
    v = rn(rn(u-rn(int(u))) + (1.0 if u0 < zero else zero))
    t0 = rn(rn(num/rn(den-v)) + rn(u+base))
    a = f(int(rn(fused(-v, mult, t0)*bias)))

    lim0, lim1, p1, near, t1, lim2 = unpack_from("<6I", data, 0x19B270)
    p2, t2, inv, _, p3, t3 = unpack_from("<6I", data, 0x19B290)
    const = (lim0, lim1, f(p1), near, f(t1), lim2, f(p2), f(t2), f(inv), f(p3), f(t3))
    n, y0, y1, passes = reduce_finite(x, const, unpack_from("<32I", data, 0x180BC))
    sk = sine_kernel(y0, y1, passes != 0, unpack_from("<7f", data, 0x19C2E4))
    lo, hi = unpack_from("<2I", data, 0x19BBEC)
    ck = cosine_kernel(y0, y1, unpack_from("<6f", data, 0x19BBD4), lo, hi)
    s, c = ((sk, ck), (ck, -sk), (-sk, -ck), (-ck, sk))[n & 3]

    alpha = rn(rn(0.5*s)/q)
    t = rn(alpha/a)
    den_inv = rn(1.0/rn(1.0+t))
    a1 = rn(rn(-2.0*c)*den_inv)
    a2 = rn(rn(1.0-t)*den_inv)
    b0 = rn(fused(alpha, a, 1.0)*den_inv)
    b2 = rn(fused(-alpha, a, 1.0)*den_inv)
    builder = (a1, a2, b0, a1, b2)
    caller = (b0, a1, b2, -a1, -a2)
    return bits(x), bits(a), n, tuple(map(bits, builder)), tuple(map(bits, caller))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    dis.detail = True

    def one(pc):
        base = XIP if pc >= XIP else UPPER
        return next(dis.disasm(data[pc-base:pc-base+4], pc, count=1), None)

    def ops(pc, *expected):
        base = XIP if pc >= XIP else UPPER
        insns = list(dis.disasm(data[pc-base:pc-base+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count at {pc:#x}")
        for ins, exp in zip(insns, expected, strict=True):
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{ins.address:#x}: {exp}")

    def literals(*pairs):
        for pc, off in pairs:
            ins = one(pc)
            op = ins.operands[-1]
            need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load at {pc:#x}")
            need(((pc + 4) & ~3) + op.mem.disp - XIP == off, f"literal load at {pc:#x}")

    need(unpack_from("<9I", data, 0x0C97CC) == (
        0x40C90FDB, 0x3DAA152D, 0xC2FC0000, 0, 0x42F28C51, 0x409AF5F8, 0x41DDD2FE, 0x3FBEBC8D, 0x4B000000,
    ), "angle and amplitude words")
    need(unpack_from("<I", data, 0x19D84C)[0] == 0x0035ED69, "state-clear Thumb target")
    off = (0x0C0E13E8-XIP)+(8-2)*2
    need(off == 0x0C93F4 and (0x0C0E13E8 + 2*unpack_from("<H", data, off)[0]) == 0x0C0E17F0,
         "bounded type-8 branch row")
    literals((0x0C0E17F0, 0x0C97CC), (0x0C0E180C, 0x0C97D0), (0x0C0E1810, 0x0C97D4),
             (0x0C0E1818, 0x0C97D8), (0x0C0E1838, 0x0C97DC), (0x0C0E185A, 0x0C97E0),
             (0x0C0E1862, 0x0C97E4), (0x0C0E186E, 0x0C97E8), (0x0C0E1876, 0x0C97EC),
             (0x0C1B5842, 0x19D84C))
    ops(0x0C0DE940, "vldr s15, [r7, #0xe8]", "vcvt.s32.f32 s15, s15", "ldrb.w r3, [r7, #0xe0]",
        "vmov r2, s15", "vldr s1, [r7, #0xec]", "ldr r1, [r4, #4]", "vldmia r8!, {s0}", "add r0, sp, #0x20",
        "bl #0xc0e13c4")
    ops(0x0C0E13C6, "subs r3, #2", "vpush {d8, d9}", "mov r4, r0", "vmov.f32 s16, s1", "vmov s14, r1",
        "vmov s15, r2", "vmov.f32 s17, s0", "cmp r3, #8", "bhi.w #0xc0e1a10", "tbh [pc, r3, lsl #1]")
    ops(0x0C0E17F4, "vcvt.f32.s32 s15, s15", "vcvt.f32.s32 s14, s14", "vmul.f32 s15, s15, s13",
        "vdiv.f32 s19, s15, s14", "vmov.f32 s0, s19", "bl #0xc1b2fb0")
    ops(0x0C0E1814, "vmul.f32 s17, s17, s14", "vldr s11, [pc, #-0x44]", "vmaxnm.f32 s15, s17, s15",
        "vmov.f32 s10, s0", "vmov.f32 s6, #5.000000e-01", "vcmpe.f32 s17, s11", "vmul.f32 s14, s10, s6",
        "vcvt.s32.f32 s10, s15", "vmov.f32 s18, #1.000000e+00", "vldr s13, [pc, #-0x60]", "vmrs apsr_nzcv, fpscr",
        "vcvt.f32.s32 s10, s10", "vdiv.f32 s17, s14, s16", "vadd.f32 s14, s15, s13", "ite pl",
        "vmovpl.f32 s13, s11", "vmovmi.f32 s13, s18", "vsub.f32 s15, s15, s10", "vldr s12, [pc, #-0x7c]",
        "vadd.f32 s15, s15, s13", "vldr s7, [pc, #-0x80]", "vsub.f32 s13, s12, s15", "vdiv.f32 s16, s7, s13",
        "vldr s8, [pc, #-0x88]", "vadd.f32 s16, s16, s14", "vldr s9, [pc, #-0x8c]", "vfms.f32 s16, s15, s8",
        "vmul.f32 s16, s16, s9", "vcvt.u32.f32 s16, s16", "vmov.f32 s0, s19", "bl #0xc1b2f28")
    ops(0x0C0E188E, "vdiv.f32 s15, s17, s16", "vmov.f32 s14, #-2.000000e+00", "vadd.f32 s11, s15, s18",
        "vmov.f32 s12, s18", "vmov.f32 s13, s18", "vmul.f32 s0, s0, s14", "vfma.f32 s12, s17, s16",
        "vdiv.f32 s14, s18, s11", "vfms.f32 s13, s17, s16", "vsub.f32 s15, s18, s15", "vmul.f32 s0, s0, s14",
        "vmul.f32 s12, s12, s14", "vmul.f32 s13, s13, s14", "vmul.f32 s15, s15, s14", "vstr s0, [r4, #0xc]",
        "vstr s12, [r4, #8]", "vstr s13, [r4, #0x10]", "vstr s0, [r4]", "vstr s15, [r4, #4]", "b #0xc0e1528")
    ops(0x0C0E1528, "vpop {d8, d9}", "mov r0, r4", "pop.w {r4, lr}", "movs r1, #1", "b.w #0xc1b5840")
    ops(0x0C1B5840, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x0035ED68, "cmp r1, #0", "ble #0x35ed80", "movs r2, #0", "movs r3, #0", "adds r2, #1", "cmp r1, r2",
        "str r3, [r0, #0x14]", "str r3, [r0, #0x18]", "str r3, [r0, #0x1c]", "add.w r0, r0, #0x20", "bne #0x35ed70", "bx lr")
    ops(0x0C0DE960, "ldr.w r3, [sl, #0x20c]", "ldr r2, [sp, #0x28]", "add.w r1, r6, r6, lsl #2",
        "add.w r3, r3, r1, lsl #2", "str r2, [r3]", "ldr r2, [sp, #0x2c]", "adds r6, #1", "str r2, [r3, #4]",
        "ldr r2, [sp, #0x30]", "adds r7, #0x10", "str r2, [r3, #8]", "vldr s15, [sp, #0x20]", "vneg.f32 s15, s15",
        "vstr s15, [r3, #0xc]", "vldr s15, [sp, #0x24]", "vneg.f32 s15, s15", "vstr s15, [r3, #0x10]")
    for freq, gain, angle, amp, quadrant, builder, caller in (
        (2000, 6, 0x3E860A92, 0x3FB4CE40, 0,
         (0xBFDC5C09, 0x3F484412, 0x3F8DDE26, 0xBFDC5C09, 0x3F2C87C6),
         (0x3F8DDE26, 0xBFDC5C09, 0x3F2C87C6, 0x3FDC5C09, 0xBF484412)),
        (2000, -6, 0x3E860A92, 0x3F353C40, 0,
         (0xBFC6D1CB, 0x3F1BAA8C, 0x3F66F9F9, 0xBFC6D1CB, 0x3F34B094),
         (0x3F66F9F9, 0xBFC6D1CB, 0x3F34B094, 0x3FC6D1CB, 0xBF1BAA8C)),
        (8000, 6, 0x3F860A92, 0x3FB4CE40, 1,
         (0xBF35B94E, 0x3ED6E53D, 0x3FA4F67C, 0xBF35B94E, 0x3E06169C),
         (0x3FA4F67C, 0xBF35B94E, 0x3E06169C, 0x3F35B94E, 0xBED6E53D)),
        (2000, 0, 0x3E860A92, 0x3F800000, 0,
         (0xBFD2E393, 0x3F34A819, 0x3F800000, 0xBFD2E393, 0x3F34A819),
         (0x3F800000, 0xBFD2E393, 0x3F34A819, 0x3FD2E393, 0xBF34A819)),
    ):
        need(reference(data, freq, 48000, 0.75, gain) == (angle, amp, quadrant, builder, caller),
             f"synthetic frequency={freq}, gain={gain} example")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("finite type-8 EQ amplitudes, state clear and installed coefficients: OK")


if __name__ == "__main__":
    main()
