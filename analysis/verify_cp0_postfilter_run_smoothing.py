#!/usr/bin/env python3
"""Verify the finite local CP0 post-filter run ratios, smoothing and summaries."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = (
    (0x023F14, 0x023F24, "cp0-postfilter-run-gather-cap-and-tail-scale"),
    (0x0241D8, 0x0241E0, "cp0-postfilter-run-transpose-bindings"),
    (0x0241E8, 0x0241EC, "cp0-postfilter-short-aggregate-zero"),
    (0x02B304, 0x02B308, "cp0-postfilter-transpose-veneer-literal"),
    (0x02B354, 0x02B358, "cp0-postfilter-gather-veneer-literal"),
)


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
    zero = unpack_from("<f", image, 0x023F04)[0]
    retention_cap = unpack_from("<f", image, 0x023F10)[0]
    cap, scale, eps = unpack_from("<3f", image, 0x023F1C)

    def sum32(xs):
        a = zero
        for z in xs:
            a = f32(a+z)
        return a

    def ratio(a, b):
        return min(cap, f32(a/f32(b+eps)))

    def retain(p, q):
        return min(retention_cap, host_fma(q, f32(1.0-p), p))

    need((ratio(200.0, 1.0), ratio(0.5, 1.0)) == (100.0, 0.5), "separate per-run ratio cap")
    num = [9.0]*5 + [0.5]*76 + [8.0]*176
    den = [1.0]*257
    q = f32(sum32(num[5:min(len(num), 81)])/f32(sum32(den[5:min(len(den), 81)])+eps))
    lam = retain(0.5, q)
    need(q == 0.5 and lam == 0.75, "inclusive bin 5 and exclusive bin 81 retention input")
    need(bits(retain(0.5, 1.0)) == 0x3F733333, "retention cap independent of ratio cap")
    need(host_fma(0.75, lam, f32(ratio(0.5, 1.0)*f32(1.0-lam))) == 0.6875,
         "separately rounded observation, then fused history blend")
    histories = [0.125]*25 + [0.0]*14 + [0.3125]
    head = f32(sum32(histories[:25])/25.0)
    tail = sum32(histories[25:])
    need(head == 0.125 and bits(f32(f32(tail*scale)/15.0)) == 0x3C4CCCCD,
         "head/tail range and multiply before dividing")
    need(bits(f32(f32(tail/15.0)*scale)) == 0x3C4CCCCE,
         "different order gives a different binary32 result")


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
        (0x00206CBA, "ldr r3, [pc, #0x130]", 0x023F14, 0x2001E2B0),
        (0x00206CBC, "ldr r2, [pc, #0x130]", 0x023F18, 0x200CC610),
        (0x00206CC8, "ldr r3, [pc, #0x120]", 0x023F14, 0x2001E2B0),
        (0x00206CCA, "ldr r2, [pc, #0x124]", 0x023F18, 0x200CC610),
        (0x00206CDE, "vldr s11, [pc, #0x11c]", 0x023F24, 0x2EDBE6FF),
        (0x00206CE2, "vldr s13, [pc, #0x110]", 0x023F1C, 0x42C80000),
        (0x00206D28, "vldr s15, [pc, #0xb0]", 0x023F04, 0x00000000),
        (0x00206D4E, "vldr s13, [pc, #0xac]", 0x023F24, 0x2EDBE6FF),
        (0x00206D62, "vldr s13, [pc, #0x84]", 0x023F10, 0x3F733333),
        (0x00206DAA, "vldr s15, [pc, #0x30]", 0x023F04, 0x00000000),
        (0x00206DCC, "vldr s15, [pc, #0xc]", 0x023F04, 0x00000000),
        (0x00206E0C, "vldr s14, [pc, #-0x18]", 0x023F20, 0x3F19999A),
        (0x00206E20, "vldr s10, [pc, #-0x28]", 0x023F24, 0x2EDBE6FF),
        (0x00206F64, "ldr r3, [pc, #0x148]", 0x0241D8, 0x2001E2B0),
        (0x00206F66, "ldr r2, [pc, #0x14c]", 0x0241DC, 0x200CC610),
        (0x0020709C, "vldr s11, [pc, #0x20]", 0x0241E8, 0x00000000),
        (0x0020707A, "vldr s15, [pc, #0x44]", 0x0241E8, 0x00000000),
        (0x0020E1D2, "ldr r0, [pc, #8]", 0x02B304, 0x0C105D71),
        (0x0020E222, "ldr r0, [pc, #8]", 0x02B354, 0x0C105D25),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock literal word")

    need(0x2001E2B0 - 0x20010300 + 0x042180 == 0x050130, "existing CP0 run table load view")
    need(0x200CC610 - 0x200C8180 + 0x23E104 == 0x242594, "existing initialized weights load view")

    instructions = """
20e1d0 push {r0}
20e1d4 mov ip, r0
20e1d6 pop {r0}
20e1d8 bx ip
20e220 push {r0}
20e224 mov ip, r0
20e226 pop {r0}
20e228 bx ip
2067bc movw r3, #0x101
2067c0 movs r2, #0x28
2067c2 cmp r5, r3
2067c4 str r2, [r0, #8]
20696a ldr.w sb, [r0]
20698c ldr.w sl, [r0, #8]
206c50 ldr r0, [r5, #0x24]
206c5c ldrd r1, r6, [r5, #0x1c]
206c66 mov r4, r0
206c74 vmul.f32 s15, s15, s15
206c7a vfma.f32 s15, s14, s14
206c80 vmul.f32 s15, s18, s15
206c84 vmul.f32 s15, s15, s18
206c88 vstr s15, [r1]
206c8c vldr s14, [r2]
206c90 vmul.f32 s14, s14, s14
206c94 vmul.f32 s14, s14, s15
206c98 vstmia r6!, {s14}
206c9c vldmia r2!, {s15}
206ca0 vldmia r1!, {s14}
206ca4 vsub.f32 s15, s13, s15
206ca8 vmul.f32 s15, s15, s15
206cac vmul.f32 s15, s14, s15
206cb0 vstmia r4!, {s15}
206cb6 strd sb, sl, [sp]
206cbe ldr r1, [r5, #0x10]
206cc0 bl #0x20e220
206cc4 strd sb, sl, [sp]
206ccc ldr r1, [r5, #0xc]
206cce ldr r0, [r5, #0x20]
206cd0 bl #0x20e220
206cd4 ldrd r8, r7, [r5, #0xc]
206ce6 ldr r1, [r5, #0x14]
206ce8 mov r3, r8
206cea mov r2, r7
206cec add.w r0, r8, sl, lsl #2
206cf0 vldmia r2!, {s14}
206cf4 vldmia r3!, {s12}
206cf8 vadd.f32 s14, s14, s11
206cfc vdiv.f32 s15, s12, s14
206d00 vcmpe.f32 s15, s13
206d04 vmrs apsr_nzcv, fpscr
206d08 it gt
206d0a vmov.f32 s15, s13
206d10 vstmia r1!, {s15}
206d14 bne #0x206cf0
206d16 mov r1, sb
206d18 cmp r1, #0x51
206d1a it ge
206d1c movs r1, #0x51
206d1e cmp.w sb, #5
206d22 ble.w #0x20709c
206d26 ldr r3, [r5, #0x24]
206d2c ldr r2, [r5, #0x1c]
206d2e add.w r1, r3, r1, lsl #2
206d32 vmov.f32 s14, s15
206d36 adds r3, #0x14
206d38 adds r2, #0x14
206d3a vldmia r3!, {s12}
206d3e vldmia r2!, {s13}
206d42 cmp r1, r3
206d44 vadd.f32 s14, s14, s12
206d48 vadd.f32 s15, s15, s13
206d4c bne #0x206d3a
206d52 vadd.f32 s15, s15, s13
206d56 vdiv.f32 s11, s14, s15
206d5a ldr r1, [r5, #0x64]
206d5c ldr r6, [r5, #0x18]
206d5e vldr s15, [r1, #0x18]
206d66 vmov.f32 s12, #1.000000e+00
206d6a vsub.f32 s14, s12, s15
206d6e vfma.f32 s15, s14, s11
206d72 vcmpe.f32 s15, s13
206d76 vmrs apsr_nzcv, fpscr
206d7a it le
206d7c vmov.f32 s13, s15
206d86 vsub.f32 s12, s12, s13
206d8a ldr r2, [r5, #0x14]
206d8c mov r3, r6
206d8e add.w r0, r6, sl, lsl #2
206d92 vldmia r2!, {s15}
206d96 vldr s14, [r3]
206d9a vmul.f32 s15, s15, s12
206d9e vfma.f32 s15, s14, s13
206da2 vstmia r3!, {s15}
206da6 cmp r0, r3
206da8 bne #0x206d92
206dae add.w r3, r6, #0x64
206db2 mov r2, r6
206db4 vldmia r2!, {s14}
206db8 cmp r3, r2
206dba vadd.f32 s15, s15, s14
206dbe bne #0x206db4
206dc0 vmov.f32 s14, #2.500000e+01
206dc8 vdiv.f32 s13, s15, s14
206dd2 mov r2, r3
206dd4 add.w r0, r6, sl, lsl #2
206dd8 b #0x206e00
206e00 vldmia r2!, {s14}
206e04 cmp r0, r2
206e06 vadd.f32 s15, s15, s14
206e0a bne #0x206e00
206e10 vmul.f32 s15, s15, s14
206e14 sub.w r2, sl, #0x19
206e18 vmov s14, r2
206e1c vcvt.f32.u32 s14, s14
206e2c vdiv.f32 s9, s15, s14
206e3a vcmpe.f32 s13, s9
206e3e vmrs apsr_nzcv, fpscr
206e42 it le
206e44 vmov.f32 s13, s9
206e48 vadd.f32 s13, s13, s10
206f60 strd sl, sb, [sp]
206f68 ldr r1, [r5, #0x3c]
206f6a mov r0, r8
206f6c bl #0x20e1d0
2070a0 b #0x206d5a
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
    print("Verified CP0 post-filter run bindings, capped ratio and distinct history means (36 bytes).")


if __name__ == "__main__":
    main()
