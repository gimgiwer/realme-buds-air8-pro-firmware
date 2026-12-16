#!/usr/bin/env python3
"""Verify the finite local CP0 beamformer control taper and score fold."""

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
    zero = unpack_from("<f", image, 0x0217DC)[0]
    lo, hi = 1, 32
    k = hi + 1
    amp = f32(2.0 / f32(k))
    ws = {i: f32(f32(1.0-f32(f32(i-lo)/f32(k-1)))*amp) for i in range(lo, hi+1)}
    need(tuple(map(bits, (ws[1], ws[2], ws[17], ws[31], ws[32])))
         == (0x3D783E10, 0x3D707C20, 0x3CF83E10, 0x3B783E10, 0x3AF83E10),
         "distinct K and K-1 and positive inclusive endpoint")
    need(list(ws) == list(range(1, 33)), "weight loop uses bin positions 1 through 32")

    def accumulate(ratios):
        score = zero
        for i in range(lo, hi+1):
            score = host_fma(ws[i], ratios[i], score)
        return bits(score)

    need(accumulate([1.0]*33) == 0x3F800000, "all-one ascending score fold")
    need(accumulate([0.0]*32+[1.0]) == 0x3AF83E10, "last nonzero weight contributes")
    need(accumulate([1.0]+[0.0]*32) == 0x00000000, "bin zero outside loop")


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
        (0x00204558, "vldr s5, [pc, #0x158]", 0x0217DC, 0x00000000),
        (0x00204562, "vldr s2, [pc, #0x154]", 0x0217E0, 0x0DA24260),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock scalar word")

    instructions = """
205692 movs r2, #0x20
205694 movs r1, #1
205698 bl #0x20439c
20569c str r0, [r4, #0xc]
2043a0 adds.w sb, r2, #1
2043a6 mov r7, r2
2043a8 mov r8, r1
2043fa str r0, [r4, #0x14]
2043fe strd r8, r7, [r4, #0x20]
204402 str.w sb, [r4, #0x28]
205704 ldr r0, [r4, #0xc]
205708 bl #0x204418
204424 mov r5, r0
20442a movs r4, #0
204474 ldr r3, [r5, #0x28]
204476 ldr r1, [r5, #0x20]
204478 ldr r7, [r5, #0x24]
20447c cmp r1, r7
20448a vmov s15, r3
20448e vcvt.f32.u32 s15, s15
204492 vmov.f32 s14, #2.000000e+00
204496 vdiv.f32 s12, s14, s15
20449e bhi #0x2044d6
2044a0 subs r3, #1
2044a2 vmov s13, r3
2044a6 ldr r2, [r5, #0x14]
2044a8 vcvt.f32.u32 s13, s13
2044ac mov r3, r4
2044ae vmov.f32 s11, #1.000000e+00
2044b2 add.w r2, r2, r1, lsl #2
2044b6 vmov s15, r3
2044ba vcvt.f32.s32 s14, s15
2044be adds r3, #1
2044c0 vdiv.f32 s15, s14, s13
2044c4 adds r0, r1, r3
2044c6 cmp r0, r7
2044c8 vsub.f32 s15, s11, s15
2044cc vmul.f32 s15, s15, s12
2044d0 vstmia r2!, {s15}
2044d4 bls #0x2044b6
20578a mov r3, r7
20578c mov r2, r5
20578e bl #0x2044f8
204528 cbz r1, #0x20454e
20452a ldr r1, [r4, #0x34]
20454e ldrd r7, sl, [r4, #0x20]
204552 add.w r6, sl, #1
204556 cmp r7, r6
20455c bhs.w #0x2046a2
204560 ldr r6, [r4, #0x14]
20456a add.w ip, r3, r7, lsl #3
20456e add.w r8, r6, r7, lsl #2
204572 add.w r3, r2, r7, lsl #3
204586 add.w r7, r2, #8
20458a vmov.f32 s6, s5
20458e vmov.f32 s4, s5
204594 add.w r7, r7, sl, lsl #3
20459a vldr s11, [r3, #4]
20459e vldr s9, [r3]
2045a2 vldr s15, [ip, #4]
2045aa vldr s10, [ip]
2045ba adds r3, #8
2045bc cmp r3, r7
2045da vmul.f32 s14, s15, s11
2045ea vfma.f32 s14, s10, s9
2045fa vnmul.f32 s15, s9, s15
204602 vfma.f32 s15, s10, s11
204612 vmov.f32 s10, s2
20461a vstr s15, [lr, #-4]
20461e vldr s12, [r5, #-4]
204622 vldr s13, [r0, #-4]
204626 vldmia r8!, {s11}
20462a vmul.f32 s15, s15, s15
20462e vfma.f32 s10, s12, s13
204632 vfma.f32 s15, s14, s14
204636 vadd.f32 s6, s6, s12
20463a vdiv.f32 s14, s15, s10
20463e vadd.f32 s5, s5, s13
204642 vfma.f32 s4, s11, s14
204646 bne #0x20459a
204648 vcmpe.f32 s6, s5
204656 vldr s15, [sb, #8]
20465c vcmpe.f32 s15, s4
20466c vcmpe.f32 s3, s6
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
    print("Verified CP0 beamformer inclusive taper, exact endpoints and weighted score fold.")


if __name__ == "__main__":
    main()
