#!/usr/bin/env python3
"""Read-only check of Elevoc call DRC gain and smoothing in the pinned stock image."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
ANNOTATIONS = (
    (0x0ED30C, 0x0ED310, "xip-call-drc-constructor-vtable-literal"),
    (0x0ED684, 0x0ED690, "xip-call-drc-setup-numeric-literals"),
    (0x0ED8FC, 0x0ED910, "xip-call-drc-process-numeric-literals"),
    (0x206B40, 0x206B4C, "xip-call-drc-method-table"),
    (0x206EF0, 0x206EF8, "xip-call-drc-registry-prefix"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def madd_exact_fixture(a, b, c):
    # All products/sums in these dyadic fixtures fit exactly in binary64.
    q = Fraction(a) * Fraction(b) + Fraction(c)
    n = float(q)
    need(Fraction(n) == q, "exact dyadic synthetic intermediate")
    return f32(n)


def synthetic_checks():
    # The lower knee for the pinned preset uses R=0.25, E=-120 and h=1.
    e, r, h, floor = -120.0, 0.25, 1.0, 0.0
    left, right = f32(e - h), f32(e + h)
    inv = f32(1 / r)
    slope = f32(1 - inv)
    d = f32(f32(f32(left - e) / r) + e)
    gap = madd_exact_fixture(-inv, f32(h + h), f32(right - d))
    h2 = f32(f32(h * 4) * h)
    a = f32(madd_exact_fixture(slope, h, -gap) / f32(h * h2))
    b = f32(madd_exact_fixture(gap, 3.0, -f32(h * f32(slope + slope))) / h2)
    need((a, b, inv, d) == (0.0, -0.75, 4.0, -124.0), "pinned lower knee arithmetic")

    level = -120.0
    t = f32(level - left)
    curve = madd_exact_fixture(madd_exact_fixture(madd_exact_fixture(a, t, b), t, inv), t, d)
    knee = f32(curve - level)
    linear = f32(f32(e - (-122.0)) * slope)
    need((knee, linear, max(floor, knee), max(floor, linear)) == (-0.75, -6.0, 0.0, 0.0),
         "lower knee and lower linear synthetic floor")

    c, target, gain, post_gain = 0.75, 0.5, 1.0, 1.0
    bias = f32(f32(1.0 - c) * target)
    outs, gains = [], []
    for sample in (0.25, -0.25):
        gain = madd_exact_fixture(c, gain, bias)
        gains.append(gain)
        outs.append(f32(f32(sample * gain) * post_gain))
    need(gains == [0.875, 0.78125] and outs == [0.21875, -0.1953125] and gain == 0.78125,
         "two-sample smoothing and feedback")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - XIP
        decoded = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(decoded and f"{decoded.mnemonic} {decoded.op_str}" == exact, f"{a:#x}: {exact}")
        return decoded

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = ((a + 4) & ~3) + m.mem.disp - XIP
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    vtable, mid = unpack_from("<II", image, 0x206EF0)
    need((vtable, mid) == (0x2C21EB40, 0x10800), "DRC registry prefix")
    need(vtable - FLASH == 0x206B40, "DRC vtable position")
    need(unpack_from("<III", image, 0x206B40) == (0x0C10524D, 0x0C105311, 0x0C105109),
         "DRC ctor/process/configure")
    need(unpack_from("<III", image, 0x00A3AC) == (0x200B8240, 48, mid), "RAM1 DRC preset binding")
    need(unpack_from("<IffIIffIIffI", image, 0x00A0F0)
         == (1, -13.0, 12.0, 2, 100, -120.0, 0.25, 10, 100, 10.0, 0.0, 0), "DRC preset")

    instructions = """
c10510e cmp r2, #0x30
c105114 bne.w #0xc10522a
c105118 ldr r3, [r1]
c10511a str r3, [r0, #8]
c10511c ldr r3, [r0, #0x14]
c10511e ldr r0, [r3]
c105120 bl #0xc10544c
c1052b2 str r3, [r4]
c1052be bl #0xc10542c
c1052c4 str.w r0, [r3, r6, lsl #2]
c105370 ldr.w r0, [r0, r7, lsl #2]
c105376 bl #0xc105698
c105464 ldr r3, [r1, #0x28]
c105468 str r2, [r0]
c10546a ldrd sb, r8, [r1, #0xc]
c10546e str r3, [r0, #0x10]
c105474 ldrd r7, r6, [r1, #0x1c]
c105478 bl #0xc1b6330
c105482 mul r3, r3, sb
c10548a vcvt.f32.s32 s15, s15
c10548e vneg.f32 s0, s0
c105492 vmul.f32 s15, s15, s16
c105496 vdiv.f32 s0, s0, s15
c10549a bl #0xc1b5470
c1054a2 vstr s15, [r4, #0x1c]
c1054b0 mul r3, r3, r8
c1054c4 vdiv.f32 s0, s0, s15
c1054c8 bl #0xc1b5470
c1054d0 vstr s15, [r4, #0x20]
c1054de mul r3, r3, r7
c1054f2 vdiv.f32 s0, s0, s15
c1054f6 bl #0xc1b5470
c1054fe vstr s15, [r4, #0x24]
c10550c mul r3, r3, r6
c105524 vdiv.f32 s0, s0, s15
c105528 bl #0xc1b5470
c10552c movs r6, #0
c10552e vldr s13, [r5, #4]
c105532 vldr s7, [r5, #0x14]
c105542 vsub.f32 s15, s13, s7
c10554a vmul.f32 s15, s15, s14
c105552 vcmpe.f32 s15, s3
c10555a it pl
c10555c vmov.f32 s15, s3
c105568 strd r6, r6, [r4, #0x5c]
c105570 vstr s10, [r4, #0x2c]
c1055b0 vstr s0, [r4, #0x28]
c1055bc vstr s12, [r4, #0x14]
c1055dc vstr s11, [r4, #0x30]
c1055e4 vstr s11, [r4, #0x48]
c1055ec vstr s12, [r4, #0x58]
c105600 vfms.f32 s14, s5, s4
c105608 vstr s0, [r4, #0x40]
c10560c vfma.f32 s13, s14, s16
c105610 vfnms.f32 s14, s6, s15
c105620 vstr s3, [r4, #0x64]
c10562c vstr s6, [r4, #0x18]
c105630 vstr s8, [r4, #0x34]
c105634 vstr s2, [r4, #0x38]
c105638 vstr s3, [r4, #0x44]
c10563c vstr s5, [r4, #0x54]
c105640 vstr s12, [r4, #0x50]
c105644 vstr s15, [r4, #0x4c]
c105648 vstr s17, [r4, #0x3c]
c10564c bl #0xc1b5470
c10565a vstr s0, [r4, #0x6c]
c1056a6 ldr r3, [r0]
c1056aa cbnz r3, #0xc1056bc
c1056ac cmp r1, r2
c1056ae beq #0xc1056b8
c1056b4 bl #0xc1b6510
c1056ca vldmia r1!, {s15}
c1056ce vcmpe.f32 s15, #0
c1056d6 it mi
c1056d8 vneg.f32 s15, s15
c1056dc vcmpe.f32 s15, s0
c1056e4 it gt
c1056e6 vmov.f32 s0, s15
c1056ec bne #0xc1056ca
c1056f2 vadd.f32 s0, s0, s15
c1056f6 bl #0xc1b6330
c1056fe vldr s13, [r5, #0x30]
c105702 vldr s12, [r5, #0x34]
c105706 vmul.f32 s14, s0, s15
c10570a vldr s15, [r5, #0x2c]
c10570e vcmpe.f32 s13, s14
c105712 vmrs apsr_nzcv, fpscr
c105716 vcmpe.f32 s14, s15
c10571a bpl #0xc1057d2
c10571c vmrs apsr_nzcv, fpscr
c105720 bpl #0xc1057f6
c105722 vsub.f32 s13, s14, s13
c105726 vldr s10, [r5, #0x3c]
c10572a vldr s11, [r5, #0x40]
c10572e vldr s15, [r5, #0x44]
c105732 vldr s0, [r5, #0x48]
c10573a vfma.f32 s11, s10, s13
c105742 vfma.f32 s15, s11, s13
c10574a vfma.f32 s0, s15, s13
c105752 vsub.f32 s0, s0, s14
c105756 vmul.f32 s0, s0, s9
c10575a vmul.f32 s0, s0, s10
c10575e bpl #0xc10582c
c105760 movs r3, #1
c105762 str r3, [r5, #0x5c]
c105764 bl #0xc1b5470
c105768 vldr s14, [r5, #0x64]
c10576c ldr r3, [r5, #0x5c]
c10576e vcmpe.f32 s14, s0
c105776 bpl #0xc105870
c10577a beq #0xc105878
c10577c vldr s11, [r5, #0x28]
c105786 vsub.f32 s12, s12, s11
c10578c vmul.f32 s12, s12, s0
c105796 vmov.f32 s15, s12
c10579a vfma.f32 s15, s11, s14
c10579e vldr s13, [r5, #0x6c]
c1057a2 vmov.f32 s14, s15
c1057a6 vldmia r1!, {s15}
c1057aa vmul.f32 s15, s15, s14
c1057b0 vmul.f32 s15, s15, s13
c1057b4 vstmia r0!, {s15}
c1057b8 bne #0xc105796
c1057ba vstr s14, [r5, #0x64]
c1057d6 bge #0xc1057f8
c1057d8 vldr s15, [r5, #0x38]
c1057e4 ble #0xc105832
c1057ee bmi #0xc1058ae
c1057f4 b #0xc105764
c105804 vsub.f32 s0, s0, s14
c105808 vmul.f32 s0, s0, s15
c105820 bmi #0xc105760
c10582a bpl #0xc105764
c10582c movs r3, #0
c10582e str r3, [r5, #0x5c]
c10583c vldr s11, [r5, #0xc]
c105840 vldr s10, [r5, #0x18]
c105844 vldr s15, [r5, #0x10]
c105848 vsub.f32 s11, s11, s14
c10584c vmul.f32 s11, s11, s10
c105854 vcmpe.f32 s15, s11
c10585c it le
c10585e vmov.f32 s15, s11
c105870 cbz r3, #0xc10587e
c105872 vldr s11, [r5, #0x24]
c105878 vldr s11, [r5, #0x20]
c10587e vldr s11, [r5, #0x1c]
c1058ae vsub.f32 s13, s14, s15
c1058b2 vldr s10, [r5, #0x50]
c1058b6 vldr s15, [r5, #0x4c]
c1058ba vldr s11, [r5, #0x54]
c1058be vldr s12, [r5, #0x58]
c1058c6 vfma.f32 s10, s15, s13
c1058ca vldr s15, [r5, #0x10]
c1058ce vfma.f32 s11, s10, s13
c1058d6 vfma.f32 s12, s11, s13
c1058da vsub.f32 s14, s12, s14
c1058de vcmpe.f32 s15, s14
c1058e6 ite le
c1058e8 vmov.f32 s0, s14
c1058ec vmov.f32 s0, s15
c1058f8 b #0xc105760
"""
    for line in instructions.strip().splitlines():
        a, op = line.split(" ", 1)
        ins(int(a, 16), op)
    for a, op, p, raw in (
        (0x0C1052AA, "ldr r3, [pc, #0x60]", 0x0ED30C, 0x2C21EB40),
        (0x0C10547E, "vldr s16, [pc, #0x204]", 0x0ED684, 0x3A83126F),
        (0x0C1055E0, "vldr s14, [pc, #0xa4]", 0x0ED688, 0x3D4CCCCD),
        (0x0C10561C, "vldr s0, [pc, #0x6c]", 0x0ED68C, 0x40135D8E),
        (0x0C1056C2, "vldr s0, [pc, #0x238]", 0x0ED8FC, 0),
        (0x0C1056EE, "vldr s15, [pc, #0x210]", 0x0ED900, 0x322BCC77),
        (0x0C1056FA, "vldr s15, [pc, #0x208]", 0x0ED904, 0x410AF968),
        (0x0C105736, "vldr s9, [pc, #0x1d0]", 0x0ED908, 0x3D4CCCCD),
        (0x0C105746, "vldr s10, [pc, #0x1c4]", 0x0ED90C, 0x40135D8E),
    ):
        literal(a, op, p, raw)
    synthetic_checks()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Call DRC: verified registered methods, both gain curves, regime choice and smoothing")
