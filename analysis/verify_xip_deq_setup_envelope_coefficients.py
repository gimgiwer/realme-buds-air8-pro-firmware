#!/usr/bin/env python3
"""Verify finite dynamic-EQ header scales and per-band frame smoothing setup."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import exp_model
from verify_xip_f32_eq_trig_kernels import bits, f, fused, rn

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UPPER = 0x0C018000, 0x0035C000 - 0x019B88


def need(ok, what):
    if not ok:
        raise ValueError(what)


def exp2_proxy(x, floor, zero, base, den, num, slope, scale):
    u = max(x, floor)
    t = rn(rn(u-rn(int(u))) + (1.0 if x < zero else zero))
    a = rn(rn(num/rn(den-t)) + rn(u+base))
    return f(int(rn(fused(-t, slope, a)*scale)))


def header_scale(x, init_scale, const):
    src = rn(x*init_scale)
    s, floor, zero, base, den, num, slope, scale = const
    return exp2_proxy(rn(src*s), floor, zero, base, den, num, slope, scale)


def frame_factor(rate, count, factor, initial, const):
    """Use the already verified normal RAM2 exp and then the XIP frame proxy."""
    s, bias, slope, m_off, num, zero, floor, den, den_num, base, tail, scale = const
    arg = rn(initial/rn(rn(rate)*factor))
    e = float(exp_model(Fraction(arg)))
    w = bits(e)
    m = f((w & 0x7FFFFF) | 0x3F000000)
    z = rn(fused(-m, slope, fused(rn(w), s, bias)) - rn(num/rn(m+m_off)))
    frame = rn(z*rn(count))
    return (arg, e, frame, exp2_proxy(frame, floor, zero, base, den, den_num, tail, scale))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    dis.detail = True

    def ops(pc, *expected):
        base = XIP if pc >= XIP else UPPER
        insns = list(dis.disasm(data[pc-base:pc-base+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count at {pc:#x}")
        for ins, exp in zip(insns, expected, strict=True):
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{ins.address:#x}: {exp}")

    def at(pc, off):
        base = XIP if pc >= XIP else UPPER
        q = pc-base
        ins = next(dis.disasm(data[q:q+4], pc, count=1), None)
        need(ins is not None, f"literal load at {pc:#x}")
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and ((pc+4)&~3)+op.mem.disp-base == off,
             f"literal operand at {pc:#x}")

    for pc, off in ((0x0C0DE38A, 0x0C65D4), (0x0C0DE3C8, 0x0C65D8), (0x0C1B5F52, 0x19DF5C),
                    (0x0C1B5882, 0x19D88C), (0x0C0DE41E, 0x0C65DC), (0x0C0DE426, 0x0C65E0), (0x0C0DE42A, 0x0C65E4),
                    (0x0C0DE42E, 0x0C65E8), (0x0C0DE432, 0x0C65EC), (0x0C0DE436, 0x0C65F0), (0x0C0DE43A, 0x0C65F4),
                    (0x0C0DE43E, 0x0C65F8), (0x0C0DE442, 0x0C65FC), (0x0C0DE446, 0x0C6600), (0x0C0DE44A, 0x0C6604),
                    (0x0C0DE44E, 0x0C6608), (0x0035EDF8, 0x01C9E8), (0x0035EDFC, 0x01C9EC), (0x0035EE04, 0x01C9F0),
                    (0x0035EE20, 0x01C9F4), (0x0035EE32, 0x01C9F8), (0x0035EE3A, 0x01C9FC), (0x0035EE46, 0x01CA00),
                    (0x0035EE4E, 0x01CA04)):
        at(pc, off)
    need(unpack_from("<12I", data, 0x0C65DC) == (
        0x34000000, 0xC2F87377, 0x3FBFBF75, 0x3EB444F9, 0x3FDCE9A3, 0, 0xC2FC0000,
        0x409AF5F8, 0x41DDD2FE, 0x42F28C51, 0x3FBEBC8D, 0x4B000000,
    ), "frame proxy constant words")
    need(unpack_from("<8I", data, 0x01C9E8) == (
        0x40549A78, 0xC2FC0000, 0, 0x42F28C51, 0x409AF5F8, 0x41DDD2FE, 0x3FBEBC8D, 0x4B000000,
    ), "upper-RAM scale constant words")
    need(unpack_from("<2I", data, 0x0C65D4) == (0x3D4CCCCD, 0xC5095333), "two upstream setup words")
    need(unpack_from("<I", data, 0x19DF5C)[0] == 0x0035EDF9 and unpack_from("<I", data, 0x19D88C)[0] == 0x002B9E61,
         "separate base-10-like and natural exponential veneers")
    ops(0x0C0DE392, "vldr s0, [r1, #8]", "vmul.f32 s0, s0, s16", "mov r7, r0", "mov r4, r1", "bl #0xc1b5f50",
        "vstr s0, [r7, #0x2c]", "vldr s0, [r4, #0xc]", "vmul.f32 s0, s0, s16", "bl #0xc1b5f50", "vstr s0, [r7, #0x30]")
    ops(0x0C0DE3BE, "ldr.w sb, [r7, #4]", "mov r6, r4", "vmov s15, sb", "vldr s16, [pc, #0x20c]", "vcvt.f32.s32 s17, s15")
    ops(0x0C0DE3D6, "add.w r8, r7, #0x14", "ldr r3, [r5, #0x24]", "adds r5, #0x1c", "str r3, [r8], #4",
        "vldr s0, [r5, #0xc]", "vmul.f32 s0, s17, s0", "vdiv.f32 s0, s16, s0", "bl #0xc1b5880", "vstr s0, [r8, #0x68]",
        "vldr s0, [r5, #0x10]", "vmul.f32 s0, s17, s0", "vdiv.f32 s0, s16, s0", "bl #0xc1b5880", "vstr s0, [r8, #0x80]",
        "ldr r3, [r4, #0x10]", "add.w sl, sl, #1", "cmp r3, sl", "bgt #0xc0de3da")
    ops(0x0C0DE41A, "vldr s15, [r7, #8]", "vldr s0, [pc, #0x1bc]", "vcvt.f32.s32 s12, s15")
    ops(0x0C0DE454, "add.w r0, r7, #0x80", "add.w r2, r7, #0x98", "vldr s15, [r0]", "vmov r3, s15",
        "ubfx r3, r3, #0, #0x17", "orr r3, r3, #0x3f000000", "vmov s14, r3", "vcvt.f32.u32 s13, s15", "vmov.f32 s15, s1",
        "vadd.f32 s17, s14, s3", "vfma.f32 s15, s13, s0", "vdiv.f32 s13, s4, s17", "vfms.f32 s15, s14, s2", "vsub.f32 s15, s15, s13",
        "vmul.f32 s15, s15, s12", "vmaxnm.f32 s13, s15, s6", "vcmpe.f32 s15, #0", "vcvt.s32.f32 s14, s13", "vmrs apsr_nzcv, fpscr",
        "vmov.f32 s16, #1.000000e+00", "vcvt.f32.s32 s14, s14", "ite pl", "vmovpl.f32 s15, s5", "vmovmi.f32 s15, s16",
        "vadd.f32 s17, s13, s9", "vsub.f32 s13, s13, s14", "vadd.f32 s13, s13, s15", "vsub.f32 s14, s7, s13", "vdiv.f32 s15, s8, s14",
        "vadd.f32 s15, s15, s17", "vfms.f32 s15, s13, s10", "vmul.f32 s15, s15, s11", "vcvt.u32.f32 s15, s15", "vstmia r0!, {s15}")
    ops(0x0C0DE4DA, "vldr s15, [r2]", "vmov r3, s15", "ubfx r3, r3, #0, #0x17", "orr r3, r3, #0x3f000000",
        "vmov s13, r3", "vcvt.f32.u32 s14, s15", "vmov.f32 s15, s1", "vadd.f32 s17, s13, s3", "vfma.f32 s15, s14, s0",
        "vdiv.f32 s14, s4, s17", "vfms.f32 s15, s13, s2", "vsub.f32 s15, s15, s14", "vmul.f32 s15, s15, s12",
        "vmaxnm.f32 s14, s15, s6", "vcmpe.f32 s15, #0", "vcvt.s32.f32 s13, s14", "vmrs apsr_nzcv, fpscr", "vcvt.f32.s32 s13, s13",
        "vadd.f32 s17, s14, s9", "it pl", "vmovpl.f32 s16, s5", "vsub.f32 s14, s14, s13", "vadd.f32 s14, s14, s16",
        "vsub.f32 s13, s7, s14", "vdiv.f32 s15, s8, s13", "vadd.f32 s15, s15, s17", "vfms.f32 s15, s14, s10", "vmul.f32 s15, s15, s11",
        "vcvt.u32.f32 s15, s15", "vstmia r2!, {s15}")
    ops(0x0035EE00, "vmul.f32 s0, s0, s11", "vldr s10, [pc, #0x60]", "vmaxnm.f32 s15, s0, s15", "vcmpe.f32 s0, s10",
        "vcvt.s32.f32 s11, s15", "vmrs apsr_nzcv, fpscr", "vcvt.f32.s32 s11, s11", "vmov.f32 s12, #1.000000e+00", "vldr s14, [pc, #0x48]",
        "it pl", "vmovpl.f32 s12, s10", "vadd.f32 s14, s15, s14", "vsub.f32 s15, s15, s11", "vldr s13, [pc, #0x3c]", "vadd.f32 s15, s15, s12",
        "vldr s7, [pc, #0x38]", "vsub.f32 s13, s13, s15", "vdiv.f32 s0, s7, s13", "vldr s8, [pc, #0x30]", "vadd.f32 s0, s0, s14",
        "vldr s9, [pc, #0x2c]", "vfms.f32 s0, s15, s8", "vmul.f32 s0, s0, s9", "vcvt.u32.f32 s0, s0", "bx lr")
    ops(0x0C0DE300, "vldr s15, [r2, #0xc8]", "vcmpe.f32 s15, s12", "vmrs apsr_nzcv, fpscr", "vmov.f32 s0, #1.000000e+00",
        "ite gt", "vldrgt s14, [r2, #0x80]", "vldrle s14, [r2, #0x98]", "vsub.f32 s0, s0, s14", "vmul.f32 s0, s0, s12", "vfma.f32 s0, s15, s14")
    ops(0x0C0DE9F6, "vldr s14, [r4, #0x30]")
    ops(0x0C0DEB02, "vldr s14, [r4, #0x2c]")

    h = unpack_from("<2f", data, 0x23B278)
    fast_const = unpack_from("<8f", data, 0x01C9E8)
    init_scale, initial = unpack_from("<2f", data, 0x0C65D4)
    need(tuple(map(bits, h)) == (0x4079999A, 0), "existing header values")
    need(tuple(bits(header_scale(v, init_scale, fast_const)) for v in h) == (0x3FC88A80, 0x3F800000), "header factors")
    frame_const = unpack_from("<12f", data, 0x0C65DC)
    groups = tuple(unpack_from("<2f", data, 0x23B298+28*j) for j in range(3))
    need(groups == ((20.0, 200.0),)*3, "existing per-band factor pairs")
    for n, t, arg, sample, v, k in (
        (120, 20.0, 0xBB15FEDA, 0x3F7F6A2D, 0xBECB55C0, 0x3F426580),
        (120, 200.0, 0xB96FFE2A, 0x3F7FF101, 0xBD23D400, 0x3F78FF00),
        (240, 20.0, 0xBB15FEDA, 0x3F7F6A2D, 0xBF4B55C0, 0x3F139C80),
        (240, 200.0, 0xB96FFE2A, 0x3F7FF101, 0xBDA3D400, 0x3F722F80),
        (480, 20.0, 0xBB15FEDA, 0x3F7F6A2D, 0xBFCB55C0, 0x3EAA3E00),
        (480, 200.0, 0xB96FFE2A, 0x3F7FF101, 0xBE23D400, 0x3F651E80),
    ):
        res = tuple(map(bits, frame_factor(48000, n, t, initial, frame_const)))
        need(res == (arg, sample, v, k), f"frame fixture N={n}, input={t}")
    direct_exp = float(exp_model(Fraction(rn(240*f(0xBB15FEDA)))))
    need(bits(direct_exp) == 0x3F13CD76, "direct exponential is a different result")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("dynamic-EQ setup header scales and exact frame smoothing approximation: OK")


if __name__ == "__main__":
    main()
