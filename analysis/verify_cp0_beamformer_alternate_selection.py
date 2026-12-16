#!/usr/bin/env python3
"""Verify the finite local CP0 beamformer alternate bin selector."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = ((0x021B58, 0x021B64, "cp0-beamformer-alternate-zero-epsilon-blend"),)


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


def check_fold(md, image):
    """Match the two unrolled expression trees, not merely the load bounds."""
    zero = ("zero",)
    state = {}

    def add(a, b):
        # Finite scalar addition may swap its two operands without regrouping.
        return ("add", *sorted((a, b), key=repr))

    def read(reg):
        return state.get(reg, ("untracked", reg))

    for i in md.disasm(image[0x002046DC-CP0:0x00204966-CP0], 0x002046DC):
        if i.mnemonic == "vldr":
            a, b = i.operands
            base = i.reg_name(b.mem.base)
            if i.address == 0x0020470C:
                state[a.reg] = zero
            elif base in ("r1", "r2") and i.address < 0x00204914:
                state[a.reg] = (base, b.mem.disp)
            else:
                state[a.reg] = ("other-load", i.address)
        elif i.mnemonic == "vmov.f32" and i.operands[1].type == ARM_OP_REG:
            a, b = i.operands
            state[a.reg] = read(b.reg)
        elif i.mnemonic in ("vmul.f32", "vfma.f32", "vadd.f32"):
            a, b, c = i.operands
            pair = read(b.reg), read(c.reg)
            if i.mnemonic == "vadd.f32":
                state[a.reg] = add(*pair)
            elif i.mnemonic == "vfma.f32":
                state[a.reg] = ("fma", read(a.reg), *pair)
            else:
                state[a.reg] = ("mul", *pair)

    aliases = {md.reg_name(i): v for i, v in state.items()}
    for lane, result in (("r1", "s13"), ("r2", "s12")):
        want = zero
        for k in range(2, 16):
            re, im = (lane, 8*k), (lane, 8*k+4)
            want = add(want, ("fma", ("mul", im, im), re, re))
        need(aliases.get(result) == want, f"{lane}: fourteen exact power terms in ascending fold")


def check_host_arithmetic(image):
    zero, eps, blend = unpack_from("<3f", image, 0x021B58)
    alpha = 0.5
    feed = f32(1.0-alpha)

    def power(v):
        re, im = v
        return host_fma(re, re, f32(im*im))

    def track(v, old):
        p = zero
        for j in range(2, 16):
            p = f32(p + power(v[j]))
        return host_fma(old, alpha, f32(feed*p))

    def select(x, y, oldx, oldy):
        tx, ty = track(x, oldx), track(y, oldy)
        d = f32(f32(tx+ty)+eps)
        kx, ky = host_fma(f32(tx/d), blend, 1.0), host_fma(f32(ty/d), blend, 1.0)
        ypicks = [j for j, (a, b) in enumerate(zip(x, y, strict=True))
                  if f32(kx*power(a)) > f32(ky*power(b))]
        out = [y[j] if j in ypicks else x[j] for j in range(len(x))]
        return tx, ty, kx, ky, ypicks, out, 100*len(ypicks)//len(x)

    x, y = [(0.0, 0.0)]*17, [(0.0, 0.0)]*17
    x[0], y[0] = (1.0, 0.0), (0.0, 1.0)
    x[1], y[1] = (0.5, 0.0), (1.0, 0.0)
    x[2], y[15] = (2.0, 0.0), (1.0, 0.0)
    tx, ty, kx, ky, ypicks, out, ret = select(x, y, 0.0, 0.0)
    need((tx, ty, bits(kx), bits(ky)) == (2.0, 0.5, 0x3F9EB852, 0x3F87AE15),
         "distinct own-track scales")
    need(ypicks == [0, 2] and ret == 11 and out[0] == y[0] and out[1] == x[1],
         "whole-pair choice, separate measured window and truncating return")
    tx, ty, kx, ky, ypicks, out, ret = select(x, y, 0.0, 3.0)
    need(tx == ty == 2.0 and kx == ky and ypicks == [2] and out[0] == x[0] and ret == 5,
         "finite equality chooses X with equal updated tracks")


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
        (0x0020470C, "vldr s1, [pc, #0x320]", 0x021B58, 0x00000000),
        (0x00204952, "vldr s8, [pc, #0xe0]", 0x021B5C, 0x0DA24260),
        (0x00204956, "vldr s9, [pc, #0xe0]", 0x021B60, 0x3E99999A),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock scalar word")

    instructions = """
2057d0 str.w fp, [sp]
2057d4 mov r2, r7
2057d6 mov r1, r5
2057da mov r3, sl
2057dc bl #0x2046bc
2057e0 mov r2, r6
2057e2 mov r1, sl
2057e4 mov r0, r8
2057e6 bl #0x2b3014
2046bc push {r3, r4, r5, r6, r7, lr}
2046be vpush {d8}
2046c2 ldr r7, [sp, #0x20]
2046d6 cmp r7, #0xf
2046d8 ble.w #0x204a1e
204728 add.w lr, r2, #4
20472c add.w ip, r1, #4
204914 ldr r2, [r0, #4]
204946 vldr s10, [r2, #0x18]
20494a vldr s6, [r0, #0x48]
20494e vldr s7, [r0, #0x4c]
20495a vmov.f32 s11, #1.000000e+00
204966 vsub.f32 s14, s11, s10
20496a movs r2, #0
20496c vmul.f32 s15, s14, s13
204970 vmul.f32 s14, s14, s12
204974 vfma.f32 s15, s6, s10
204978 mov r4, r2
20497a vfma.f32 s14, s10, s7
20497e vmov.f32 s10, s11
204982 vadd.f32 s13, s15, s14
204986 vstr s14, [r0, #0x4c]
20498a vadd.f32 s13, s13, s8
20498e vstr s15, [r0, #0x48]
204992 vdiv.f32 s12, s14, s13
204996 vdiv.f32 s14, s15, s13
20499a vfma.f32 s10, s12, s9
20499e vfma.f32 s11, s14, s9
2049a2 b #0x2049b8
2049a4 ldm r0, {r0, r1}
2049a6 adds r2, #1
2049a8 cmp r7, r2
2049aa stm.w r6, {r0, r1}
2049ae add.w ip, ip, #8
2049b2 add.w lr, lr, #8
2049b6 beq #0x204a0e
2049b8 vldr s14, [ip]
2049bc vldr s15, [lr]
2049c0 vldr s12, [ip, #-4]
2049c4 vldr s13, [lr, #-4]
2049c8 vmul.f32 s14, s14, s14
2049cc vmul.f32 s15, s15, s15
2049d0 vfma.f32 s14, s12, s12
2049d4 sub.w r0, ip, #4
2049d8 sub.w r1, lr, #4
2049dc vfma.f32 s15, s13, s13
2049e0 add.w r6, r3, r2, lsl #3
2049e4 vmul.f32 s14, s11, s14
2049e8 vmul.f32 s15, s10, s15
2049ec vcmpe.f32 s14, s15
2049f0 vmrs apsr_nzcv, fpscr
2049f4 bls #0x2049a4
2049f6 ldm r1, {r0, r1}
2049f8 adds r2, #1
2049fa cmp r7, r2
2049fc strd r0, r1, [r6]
204a00 add.w r4, r4, #1
204a04 add.w ip, ip, #8
204a08 add.w lr, lr, #8
204a0c bne #0x2049b8
204a12 movs r3, #0x64
204a14 mul r0, r3, r4
204a18 udiv r0, r0, r7
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_fold(md, image)
    check_host_arithmetic(image)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 beamformer alternate power sums, track weights and pair selection (12 bytes).")


if __name__ == "__main__":
    main()
