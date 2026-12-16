#!/usr/bin/env python3
"""Verify the finite CP8 scalar exponent conditioner and approximate gain."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_xip_f32_eq_trig_kernels as fp
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
RANGES = ((0x2051E8, 0x2051F4), (0x205BE6, 0x205BF6), (0x208D5C, 0x208DB8),
          (0x209098, 0x209110))
OPS = """
002051e8 vstr s16, [r6]
002051ec vldr s15, [pc, #0x1ac]
002051f0 vmul.f32 s15, s16, s15
00205be6 bl #0x208d5c
00205bea bl #0x209098
00205bee vmov.f32 s16, s0
00205bf2 b.w #0x2051e8
00208d5c cmp.w r0, #0x1f8
00208d60 blt #0x208d9c
00208d62 rsb.w r3, r1, #0x1f8
00208d66 vmov s12, r3
00208d6a vmov s15, r1
00208d6e sub.w r0, r0, #0x1f8
00208d72 vcvt.f32.s32 s12, s12
00208d76 vmov s14, r0
00208d7a vcvt.f32.s32 s15, s15
00208d7e vcvt.f32.s32 s14, s14
00208d82 vfma.f32 s15, s12, s0
00208d86 vmov.f32 s11, #3.000000e+01
00208d8a vadd.f32 s0, s14, s15
00208d8e vcmp.f32 s0, s11
00208d92 vmrs apsr_nzcv, fpscr
00208d96 vselgt.f32 s0, s11, s0
00208d9a bx lr
00208d9c subs r0, r0, r1
00208d9e vmov s15, r0
00208da2 vcvt.f32.s32 s14, s15
00208da6 vmov s15, r1
00208daa vcvt.f32.s32 s15, s15
00208dae vfma.f32 s15, s14, s0
00208db2 vmov.f32 s0, s15
00208db6 bx lr
00209098 vldr s12, [pc, #0x74]
0020909c vldr s13, [pc, #0x74]
002090a0 vcmpe.f32 s0, s12
002090a4 vldr s15, [pc, #0x70]
002090a8 vmrs apsr_nzcv, fpscr
002090ac vldr s11, [pc, #0x6c]
002090b0 vmov.f32 s14, #1.000000e+00
002090b4 vcmpe.f32 s0, s13
002090b8 it pl
002090ba vmovpl.f32 s15, s11
002090be it pl
002090c0 vmovpl.f32 s14, s12
002090c4 vmrs apsr_nzcv, fpscr
002090c8 bmi #0x20910a
002090ca vcvt.s32.f32 s11, s0
002090ce vldr s15, [pc, #0x50]
002090d2 vcvt.f32.s32 s11, s11
002090d6 vadd.f32 s13, s0, s15
002090da vsub.f32 s0, s0, s11
002090de vldr s12, [pc, #0x44]
002090e2 vadd.f32 s0, s0, s14
002090e6 vldr s8, [pc, #0x40]
002090ea vsub.f32 s14, s12, s0
002090ee vdiv.f32 s15, s8, s14
002090f2 vldr s9, [pc, #0x38]
002090f6 vadd.f32 s15, s15, s13
002090fa vldr s10, [pc, #0x34]
002090fe vfms.f32 s15, s0, s9
00209102 vmul.f32 s15, s15, s10
00209106 vcvt.u32.f32 s15, s15
0020910a vmov.f32 s0, s15
0020910e bx lr
"""
POOL = (0x00000000, 0xC2FC0000, 0x008000A7, 0x007FFFF0, 0x42F28C51,
        0x409AF5F8, 0x41DDD2FE, 0x3FBEBC8D, 0x4B000000)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def i32(x):
    return ((x + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


def condition(a, b, c):
    b32, c32 = fp.rn(b), fp.rn(c)
    if a < 504:
        return fp.fused(fp.rn(i32(a-b)), c32, b32)
    pivot = fp.fused(fp.rn(i32(504-b)), c32, b32)
    return min(30.0, fp.rn(fp.rn(i32(a-504)) + pivot))


def gain_word(x, pool, split=False):
    zero, threshold, low, _, a, c, b, d, scale = map(fp.f, pool)
    x = fp.rn(x)
    if x < threshold:
        return fp.bits(low), "early"
    need(x <= 30, "checked finite gain domain")
    # Keep the separate conversions, products and additions in instruction order.
    z = fp.rn(fp.rn(x - fp.rn(int(x))) + (1.0 if x < zero else zero))
    h = fp.rn(fp.rn(x + a) + fp.rn(b / fp.rn(c - z)))
    h = fp.rn(h - fp.rn(z * d)) if split else fp.fused(-z, d, h)
    return int(fp.rn(h * scale)), "formula"


def host_checks(pool, scale):
    for a, angle, out in (
        (503, 0x40A0F5C2, 0x4202AF80),
        (504, 0x40A147AE, 0x42039880),
        (529, 0x41F00000, 0x4E7FFF80),
    ):
        x = condition(a, 0, 0.01)
        need(fp.bits(x) == angle and gain_word(x, pool) == (out, "formula"),
             f"conditioned fixture at a={a}")
    need(condition(503, 40, 0.0) == 40 and condition(504, 40, 0.0) == 30,
         "30 cap belongs to the high conditioner branch only")
    for x, want, path in (
        (0xC2FC0001, 0x008000A7, "early"),
        (0xC2FC0000, 0x008000A7, "formula"),
        (0xC2FBFFFF, 0x0080001D, "formula"),
        (0xBF800000, 0x3F0000C0, "formula"),
        (0x80000000, 0x3F800000, "formula"),
        (0x00000000, 0x3F800000, "formula"),
        (0x3F000000, 0x3FB50540, "formula"),
    ):
        need(gain_word(fp.f(x), pool) == (want, path), f"exponent input {x:#x}")
    need(gain_word(-0.09375, pool)[0] == 0x3F6FE2C0
         and gain_word(-0.09375, pool, split=True)[0] == 0x3F6FE280, "fused contrast")
    need(fp.bits(fp.rn(fp.f(0x4202AF80) * scale)) == 0x4782AF80,
         "gain store distinct from scaled value")
    grid = range(-126 * 64, 30 * 64 + 1)
    worst = max((abs(fp.f(gain_word(i/64, pool)[0]) / (2.0 ** (i/64)) - 1), i) for i in grid)
    need(len(grid) == 9985 and worst[1] == 1867 and abs(worst[0] - 6.39434220475e-5) < 1e-14,
         "grid-specific relative error")
    print(f"CP8 local conditioned gain: {len(grid)} finite examples, worst relative error "
          f"{worst[0]:.10g} at {worst[1]/64:.8g}; stored word is unscaled")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def inst(addr):
        off = addr - VIEW
        return next(cs.disasm(d[off:off+4], addr, count=1), None)

    def literal(addr):
        ins = inst(addr)
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal {addr:#x}")
        return (((addr+4) & ~3) + op.mem.disp) - VIEW

    # Decode the four contiguous witnesses, keeping Thumb IT conditions.
    rows = []
    for lo, hi in RANGES:
        cursor = lo
        for ins in cs.disasm(d[lo-VIEW:hi-VIEW], lo):
            need(ins.address == cursor, f"instruction {cursor:#x}")
            rows.append(f"{ins.address:08x} {ins.mnemonic} {ins.op_str}".rstrip())
            cursor += ins.size
        need(cursor == hi, "complete witness span")
    need(rows == OPS.strip().splitlines(), "ordered conditioner and gain opcodes")
    readers = (0x209098, 0x20909C, 0x2090A4, 0x2090AC, 0x2090CE, 0x2090DE,
               0x2090E6, 0x2090F2, 0x2090FA)
    need([literal(r) for r in readers] == list(range(0x041E18, 0x041E3C, 4)), "existing gain pool")
    pool = unpack_from("<9I", d, 0x041E18)
    need(pool == POOL, "exact gain words in storage order")
    need(literal(0x2051EC) == 0x03E0A4 and unpack_from("<I", d, 0x03E0A4)[0] == 0x45000000,
         "already typed 2048 scale")
    host_checks(pool, fp.f(0x45000000))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
