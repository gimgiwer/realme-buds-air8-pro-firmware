#!/usr/bin/env python3
"""Verify nominal dynamic-EQ analysis-band construction and state reuse."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_xip_f32_eq_trig_kernels import bits, fused, rn
from verify_xip_type9_type10_eq_coefficients import arguments

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

FIXTURES = (
    (100.0, 0.5, 0x3DCCCCCD, 0x3C567750, (0xBFF04103, 0x3F608C8F, 0x3D7B9B94, 0, 0xBD7B9B94)),
    (3000.0, 1.0, 0x40400001, 0x3EC90FDB, (0xBFDE552A, 0x3F614D62, 0x3D7594F5, 0, 0xBD7594F5)),
    (6000.0, 1.0, 0x40C00001, 0x3F490FDB, (0xBFAAF23C, 0x3F63824C, 0x3D63EDA6, 0, 0xBD63EDA6)),
)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def case(data, fs, f):
    """Apply the shared native trig model to the distinct type-5 band."""
    scale = unpack_from("<f", data, 0x0C660C)[0]
    q = rn(f * scale)
    theta, _, sine, cosine = arguments(data, int(f), fs, 0)
    alpha = rn(rn(0.5 * sine) / q)
    m = rn(1.0 / rn(1.0 + alpha))
    b0 = rn(alpha * m)
    row = rn(rn(-2.0 * cosine) * m), rn(rn(1.0 - alpha) * m), b0, 0.0, -b0
    return q, theta, row


def feed(values, row, state):
    a1, a2, b0, b1, b2 = row
    d2, d1 = state
    out = []
    for x in values:
        y = fused(b0, x, d1)
        t = fused(b1, x, d2)
        d1 = fused(-a1, y, t)
        d2 = fused(b2, x, -rn(a2 * y))
        out.append(y)
    return tuple(map(bits, out)), (d2, d1)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected):
        p = pc-XIP
        insns = list(cs.disasm(d[p:p+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count {pc:#x}")
        for i, exp in zip(insns, expected, strict=True):
            need(f"{i.mnemonic} {i.op_str}" == exp, f"{i.address:#x}: {exp}")

    for site, file, word in ((0x0C0DE58A, 0x0C660C, 0x3A83126F), (0x0C0E1686, 0x0C97C8, 0x40C90FDB)):
        p = site-XIP
        i = next(cs.disasm(d[p:p+4], site, count=1), None)
        need(i is not None and i.mnemonic == "vldr", f"literal load {site:#x}")
        op = i.operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load {site:#x}")
        need(((site+4) & ~3) + op.mem.disp - XIP == file, f"literal position {site:#x}")
        need(unpack_from("<I", d, file)[0] == word, f"literal value {file:#x}")
    need(unpack_from("<I", d, 0x0C97CC)[0] == 0x40C90FDB, "angle word matches shared trig model")
    need(unpack_from("<I", d, 0x23B270+0x10)[0] == 3, "stock count of analysis/output bands")
    half = unpack_from("<H", d, 0x0C93EE)[0]
    need(half == 0x014F and 0x0C0E13E8+2*half == 0x0C0E1686, "type-5 table entry")

    ops(0x0C0DE562, "ldrb r1, [r3, #0x14]", "adds r2, #0x10", "strb.w r1, [r2, #0xd0]",
        "ldr r1, [r3, #0x18]", "adds r3, #0x1c", "str.w r1, [r2, #0xd4]", "ldr r1, [r3]",
        "adds r0, #1", "str.w r1, [r2, #0xd8]", "ldr r1, [r3, #4]", "str.w r1, [r2, #0xdc]")
    ops(0x0C0DE58A, "vldr s16, [pc, #0x80]", "movs r5, #0", "add.w r8, r7, #0x144", "b #0xc0de59a",
        "ldr.w sb, [r7, #4]", "vldr s15, [r6, #0x1c]", "vmul.f32 s1, s15, s16", "vcvt.s32.f32 s15, s15",
        "vldr s0, [r6, #0x18]", "mov r0, r8", "movs r3, #5", "mov r1, sb", "vmov r2, s15",
        "bl #0xc0e13c4", "ldr r3, [r4, #0x10]", "adds r5, #1", "cmp r3, r5", "add.w r6, r6, #0x1c",
        "add.w r8, r8, #0x20", "bgt #0xc0de596")
    ops(0x0C0E13C6, "subs r3, #2", "vpush {d8, d9}", "mov r4, r0", "vmov.f32 s16, s1", "vmov s14, r1",
        "vmov s15, r2", "vmov.f32 s17, s0", "cmp r3, #8", "bhi.w #0xc0e1a10", "tbh [pc, r3, lsl #1]")
    ops(0x0C0E168A, "vcvt.f32.s32 s15, s15", "vcvt.f32.s32 s14, s14", "vmul.f32 s15, s15, s13",
        "vdiv.f32 s17, s15, s14", "vmov.f32 s0, s17", "bl #0xc1b2fb0",
        "vmov.f32 s14, #5.000000e-01", "vmov.f32 s15, s0", "vmul.f32 s15, s15, s14",
        "vmov.f32 s0, s17", "vdiv.f32 s17, s15, s16", "bl #0xc1b2f28",
        "vmov.f32 s13, #1.000000e+00", "vadd.f32 s12, s17, s13", "vmov.f32 s15, #-2.000000e+00",
        "vdiv.f32 s14, s13, s12", "vmul.f32 s0, s0, s15", "vsub.f32 s15, s13, s17",
        "vmul.f32 s17, s17, s14", "vmul.f32 s0, s0, s14", "vmul.f32 s15, s15, s14",
        "movs r3, #0", "vneg.f32 s14, s17", "vstr s17, [r4, #8]", "vstr s0, [r4]",
        "vstr s15, [r4, #4]", "vstr s14, [r4, #0x10]", "str r3, [r4, #0xc]", "b #0xc0e1528")
    ops(0x0C0E1528, "vpop {d8, d9}", "mov r0, r4", "pop.w {r4, lr}", "movs r1, #1", "b.w #0xc1b5840")

    ops(0x0C0DE880, "mov r7, fp", "movs r6, #0", "vmov.f32 s16, #1.000000e+00", "ldr r3, [r4, #8]",
        "add.w r8, r4, #0x144")
    ops(0x0C0DE8BE, "movs r1, #1", "mov r0, r8", "ldr.w r2, [r4, #0x24c]", "bl #0xc1b5e70")
    ops(0x0C0DE902, "vstmia r7!, {s15}", "add.w r8, r8, #0x20", "bgt #0xc0de88e", "ldr r7, [r4, #0x10]",
        "add.w sb, sb, #1", "cmp sb, r7", "bge.w #0xc0deaf8", "cmp r2, #0", "add.w fp, fp, #0x18",
        "bgt #0xc0de880")
    ops(0x0C0DEBCE, "vmov.f32 s17, #1.000000e+00", "mov r8, fp", "movs r7, #0", "ldr r3, [r4, #8]",
        "add.w sb, r4, #0x144")
    ops(0x0C0DEC0C, "movs r1, #1", "mov r0, sb", "ldr.w r2, [r4, #0x24c]", "bl #0xc1b5e70")
    ops(0x0C0DEC50, "vstmia r8!, {s14}", "add.w sb, sb, #0x20", "bgt #0xc0debdc", "ldr r7, [r4, #0x10]",
        "adds r6, #1", "cmp r6, r7", "bge.w #0xc0dee40", "cmp r2, #0", "add.w fp, fp, #0x18", "bgt #0xc0debce")

    for i, (f, out_q, expect_q, expect_theta, expect_words) in enumerate(FIXTURES):
        typ, _, freq, q = unpack_from("<I3f", d, 0x23B284+28*i)
        need((typ, freq, q) == (8, f, out_q), "stored output row differs from analysis")
        calc_q, theta, row = case(d, 48000, f)
        need((bits(calc_q), bits(theta), tuple(map(bits, row))) == (expect_q, expect_theta, expect_words),
             f"native-order type-5 row at {f:g} Hz")
    _, _, row = case(d, 48000, 100.0)
    first, state = feed((0.25, 0.0), row, (0.0, 0.0))
    second, _ = feed((-0.125, 0.0), row, state)
    fresh, _ = feed((-0.125, 0.0), row, (0.0, 0.0))
    need(first == (0x3C7B9B94, 0x3CEC21C0) and second == (0x3C902964, 0x3BFDDE98)
         and fresh == (0xBBFB9B94, 0xBC6C21C0), "shared analysis history changes the second lane")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("dynamic-EQ analysis type-5 construction and state reuse: OK")


if __name__ == "__main__":
    main()
