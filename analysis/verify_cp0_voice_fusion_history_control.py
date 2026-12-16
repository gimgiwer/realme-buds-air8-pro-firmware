#!/usr/bin/env python3
"""Verify the finite local CP0 voice-fusion observations, histories and control."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import sqrt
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
    zero = unpack_from("<f", image, 0x0236EC)[0]
    eps, crossover = unpack_from("<2f", image, 0x0236F4)

    def observation(v, l, h):
        total = zero
        for re, im in v[l:h+1]:
            total = f32(total + host_fma(re, re, f32(im*im)))
        return f32(f32(sqrt(total)) / f32(len(v)))

    x, y = [(0.0, 0.0)]*64, [(0.0, 0.0)]*64
    x[4], y[5] = (3.0, 4.0), (0.0, 2.0)
    x[6], y[7] = (0.0, 4.0), (3.0, 4.0)
    obs = tuple(observation(v, l, h) for l, h in ((4, 5), (6, 7)) for v in (x, y))
    need(obs == (5/64, 2/64, 4/64, 5/64), "split windows divide by entire N after sqrt")

    def history(old, alpha, new):
        return host_fma(old, alpha, f32(f32(new*new)*f32(1.0-alpha)))

    need(history(0.0, 0.5, obs[0]) == 25/8192, "history uses square of observation")
    need(history(0.5, 0.5, obs[1]) == 0.25 + 1/2048, "forward observation mixed with old state")

    def control(h0, h1, h2, h3):
        q0 = min(1.0, f32(h1/f32(h0+eps)))
        q1 = min(1.0, f32(h3/f32(h2+eps)))
        c = max(zero, f32(1.0-q0))
        return q0, q1, c, 1.0 if c >= crossover else c

    eq0 = f32(0.2)
    need(bits(eq0) == 0x3E4CCCCD, "finite equality fixture")
    need(control(1.0, eq0, 1.0, 2.0) == (eq0, 1.0, crossover, 1.0),
         "inclusive crossover and separate ratio cap")
    need(control(1.0, 0.25, 1.0, 2.0) == (0.25, 1.0, 0.75, 0.75),
         "below crossover retains complement")
    need(control(1.0, eq0, 1.0, 0.5) == (eq0, 0.5, crossover, 1.0),
         "second ratio does not drive control")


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
        (0x002062C2, "vldr s16, [pc, #0x300]", 0x0236EC, 0x00000000),
        (0x0020638A, "vldr s11, [pc, #0x240]", 0x0236F4, 0x1E3CE508),
        (0x002063B6, "vldr s15, [pc, #0x20c]", 0x0236EC, 0x00000000),
        (0x002063BA, "vldr s10, [pc, #0x214]", 0x0236F8, 0x3F4CCCCD),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock scalar word")

    instructions = """
20736c ldr r2, [sp, #0x18]
20738a mov r1, r6
20738c bl #0x206278
206294 ldr r3, [r0, #8]
206296 mov r4, r2
2062a2 vldr s17, [r0]
2062a6 vldr s18, [r3, #4]
2062aa vcvt.f32.u32 s17, s17
2062ae mov sb, r1
2062b0 mov fp, r0
2062b2 add.w r8, r0, #0xc
2062b6 mov.w sl, #0
2062ba ldr.w r0, [r8]
2062be ldr r2, [r8, #4]!
2062c6 add r0, sl
2062c8 cmp r2, r0
2062ca vmov.f32 s0, s16
2062ce blo #0x20630e
2062d0 add.w r3, sb, r0, lsl #3
2062d4 add.w ip, r4, r0, lsl #3
2062d8 vldr s14, [r3, #4]
2062dc vldr s15, [ip, #4]
2062e0 vldr s12, [r3]
2062e4 vldr s13, [ip]
2062e8 vmul.f32 s14, s14, s14
2062ec vmul.f32 s15, s15, s15
2062f0 vfma.f32 s14, s12, s12
2062f4 adds r0, #1
2062f6 cmp r2, r0
2062f8 vfma.f32 s15, s13, s13
2062fc add.w r3, r3, #8
206300 add.w ip, ip, #8
206304 vadd.f32 s0, s0, s14
206308 vadd.f32 s16, s16, s15
20630c bhs #0x2062d8
20630e bl #0x2081d8
206312 vdiv.f32 s15, s0, s17
206316 add.w fp, fp, #8
20631a vmov.f32 s0, s16
20631e vstr s15, [fp, #0x20]
206322 bl #0x2081d8
206326 vdiv.f32 s15, s0, s17
20632a add.w r3, sl, #1
20632e cmp r3, #2
206330 mov.w sl, #1
206334 vstr s15, [fp, #0x24]
206338 bne #0x2062ba
2081e6 vsqrt.f32 s0, s15
206376 bmi.w #0x206516
20637a vldr s13, [r5, #0x18]
20637e vldr s9, [r5, #0x1c]
206382 vldr s15, [r5, #0x20]
206386 vldr s10, [r5, #0x24]
206394 vadd.f32 s12, s13, s11
206398 vadd.f32 s15, s15, s11
20639c vdiv.f32 s13, s9, s12
2063a0 vdiv.f32 s12, s10, s15
2063a4 vmov.f32 s14, #1.000000e+00
2063a8 vcmpe.f32 s13, s14
2063ac vmrs apsr_nzcv, fpscr
2063b0 it gt
2063b2 vmov.f32 s13, s14
2063be vstr s13, [r5, #0x38]
2063c2 vsub.f32 s11, s14, s13
2063c6 vcmpe.f32 s12, s14
2063ca vmrs apsr_nzcv, fpscr
2063ce vcmpe.f32 s11, s15
2063d2 it gt
2063d4 vmov.f32 s12, s14
2063d8 vmrs apsr_nzcv, fpscr
2063dc it pl
2063de vmov.f32 s15, s11
2063e2 vcmp.f32 s15, s10
2063e6 vmrs apsr_nzcv, fpscr
2063ea it ge
2063ec vmov.f32 s15, s14
2063f0 vstr s12, [r5, #0x3c]
2063f4 vstr s15, [r5, #0x40]
2064a6 vmov.f32 s16, #5.000000e-01
2064ac cmp r4, #0x60
2064ae bhi #0x206502
2064f4 vldr s15, [r5, #0x40]
2064f8 vcmpe.f32 s15, s16
2064fc vmrs apsr_nzcv, fpscr
206500 bgt #0x2064ac
206516 ldr r3, [sp, #4]
206518 orrs r3, r2
20651a bne.w #0x20637a
20651e vldr s12, [r5, #0x28]
206522 vldr s14, [r5, #0x2c]
206526 vldr s13, [r5, #0x30]
20652a vldr s15, [r5, #0x34]
20652e vldr s9, [r5, #0x1c]
206532 vldr s10, [r5, #0x24]
206536 vmov.f32 s7, #1.000000e+00
20653a vsub.f32 s7, s7, s18
20653e vmul.f32 s11, s14, s14
206542 vmul.f32 s8, s12, s12
206546 vmul.f32 s14, s15, s15
20654a vmul.f32 s12, s13, s13
20654e vldr s15, [r5, #0x20]
206552 vldr s13, [r5, #0x18]
206556 vmul.f32 s8, s8, s7
20655a vmul.f32 s11, s11, s7
20655e vmul.f32 s12, s12, s7
206562 vmul.f32 s14, s14, s7
206566 vfma.f32 s8, s13, s18
20656a vfma.f32 s11, s18, s9
20656e vfma.f32 s12, s15, s18
206572 vfma.f32 s14, s10, s18
206576 vmov.f32 s13, s8
20657a vmov.f32 s9, s11
20657e vmov.f32 s15, s12
206582 vmov.f32 s10, s14
206586 vstr s8, [r5, #0x18]
20658a vstr s11, [r5, #0x1c]
20658e vstr s12, [r5, #0x20]
206592 vstr s14, [r5, #0x24]
206596 b #0x20638a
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
    print("Verified CP0 voice-fusion window magnitudes, history and inclusive phase-control snap.")


if __name__ == "__main__":
    main()
