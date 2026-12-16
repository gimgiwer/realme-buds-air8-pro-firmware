#!/usr/bin/env python3
"""Verify the stock local dynamic-EQ level and two gain updates."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def f(n):
    return unpack("<f", pack("<I", n))[0]


def bits(n):
    return unpack("<I", pack("<f", n))[0]


def fma(a, b, c):
    """Round one exact fused operation for the finite normal host fixtures."""
    n = Fraction(a) * Fraction(b) + Fraction(c)
    if not n:
        return 0.0
    q = abs(n)
    e = q.numerator.bit_length() - q.denominator.bit_length()
    if q < Fraction(2)**e:
        e -= 1
    sig = round(q * Fraction(2)**(23 - e))
    if sig == 1 << 24:
        sig >>= 1
        e += 1
    need(-126 <= e <= 127, "fixture normal range")
    return f(((n < 0) << 31) | ((e + 127) << 23) | (sig & 0x7FFFFF))


def target(base, threshold, level):
    if base >= 0:
        return base if level <= threshold else max(0.0, f32(f32(base / threshold) * level))
    return 0.0 if level <= threshold else max(base, fma(f32(-base / threshold), level, base))


def update(level_old, measurement, gain_old, base, threshold, down, up, previous, scale):
    a = f(0x3F666666)
    level = fma(f32(1 - a), level_old, f32(a * measurement))
    u = bits(level)
    m = f((u & 0x7FFFFF) | 0x3F000000)
    h = fma(f32(u), f(0x34000000), f(0xC2F87377))
    h = fma(-m, f(0x3FBFBF75), h)
    d = f32(f32(h - f32(f(0x3FDCE9A3) / f32(m + f(0x3EB444F9)))) * f(0x40C0A8C2))
    t = target(base, threshold, d)
    k = down if gain_old > t else up
    gain = fma(gain_old, k, f32(f32(1 - k) * t))
    built = fma(previous, f(0x3E4CCCCD), f32(f32(gain * f(0x3DA3D70B)) * scale))
    return tuple(map(bits, (level, d, t, gain, built)))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected, base=XIP):
        off = pc - base
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * len(expected)], pc, count=len(expected)))
        need(got == expected, f"instruction block {pc:#x}")

    def literal(pc, expected, off, value, base=XIP):
        ops(pc, expected, base=base)
        ins = next(cs.disasm(data[pc - base:pc - base + 4], pc, count=1))
        ref = ins.operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - base == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    ram2 = 0x002B9B20 - 0x00B5A8
    ops(0x002C4454, "bl #0x2c4850", base=ram2)
    literal(0x002C4852, "ldr r0, [pc, #8]", 0x0162E4, 0x0C0DE815, base=ram2)
    ops(0x002C4854, "mov ip, r0", "pop {r0}", "bx ip", base=ram2)
    ops(0x0C0DE820, "sdiv r3, r2, r7", "ldr r1, [r0, #8]", "sub sp, #0x74",
        "cmp r1, r3", "bne.w #0xc0deee6", "ldr r2, [r0, #0xc]", "mov r4, r0",
        "cmp r2, #0x10", "beq.w #0xc0deb90", "cmp r2, #0x18", "bne.w #0xc0deede",
        "ldr.w r3, [r0, #0x2a0]", "cmp r3, #0", "beq.w #0xc0deae6")
    ops(0x0C0DEEE2, "bl #0xc1b60c0")
    ops(0x0C0DEEEA, "bl #0xc1b60c0")
    ops(0x0C0DE848, "add r3, sp, #0x40", "mov r0, r3", "movs r2, #0x30",
        "movs r1, #0", "mov fp, r3", "str r3, [sp, #4]", "bl #0xc1b5ce0")
    literal(0x0C0DE87A, "vldr s17, [pc, #0x2f8]", 0x0C6B74, 0x34000000)
    ops(0x0C0DE89A, "mla r1, r1, r2, sb", "add.w r1, r5, r1, lsl #2",
        "vldr s15, [r1]", "vcvt.f32.s32 s15, s15", "vmul.f32 s15, s15, s17")
    ops(0x0C0DE8C6, "bl #0xc1b5e70")
    literal(0x0C0DE8DC, "vldr s15, [pc, #0x2a4]", 0x0C6B84, 0)
    ops(0x0C0DE8E0, "vdiv.f32 s13, s16, s14", "ldr.w r1, [r4, #0x24c]",
        "vldmia r1!, {s14}", "vabs.f32 s14, s14", "adds r2, #1", "cmp r2, r3",
        "vfma.f32 s15, s14, s13", "bne #0xc0de8e8")
    ops(0x0C0DEB02, "vldr s14, [r4, #0x2c]", "vcvt.f32.s32 s15, s15",
        "movs r3, #0", "vdiv.f32 s13, s14, s15")
    ops(0x0C0DEB16, "vldmia r8!, {s15}", "vldr s14, [r8, #0x14]", "vadd.f32 s15, s15, s14",
        "vmul.f32 s15, s15, s13")
    for pc, op, off, val in (
        (0x0C0DE2A0, "vldr s15, [pc, #0xb8]", 0x0C635C, 0x34000000),
        (0x0C0DE2A4, "vldr s12, [pc, #0xb8]", 0x0C6360, 0x3EB444F9),
        (0x0C0DE2B0, "vldr s14, [pc, #0xb0]", 0x0C6364, 0xC2F87377),
        (0x0C0DE2C0, "vldr s9, [pc, #0xa4]", 0x0C6368, 0x3FBFBF75),
        (0x0C0DE2C4, "vldr s8, [pc, #0xa4]", 0x0C636C, 0x3FDCE9A3),
        (0x0C0DE2D0, "vldr s6, [pc, #0x9c]", 0x0C6370, 0),
        (0x0C0DE2E4, "vldr s10, [pc, #0x8c]", 0x0C6374, 0x40C0A8C2),
        (0x0C0DE380, "ldr r2, [pc, #0x24c]", 0x0C65D0, 0x3F666666),
        (0x0C0DE38A, "vldr s16, [pc, #0x248]", 0x0C65D4, 0x3D4CCCCD),
        (0x0C0DE3C8, "vldr s16, [pc, #0x20c]", 0x0C65D8, 0xC5095333),
        (0x0C0DEB32, "vldr s4, [pc, #0x54]", 0x0C6B88, 0x3DA3D70B),
        (0x0C0DEB36, "vldr s5, [pc, #0x54]", 0x0C6B8C, 0x3E4CCCCD),
    ):
        literal(pc, op, off, val)

    ops(0x0C0DE278, "vldr s13, [r0, #0x7c]", "vmov.f32 s11, #1.000000e+00",
        "add.w r2, r0, r1, lsl #2", "vldr s7, [r2, #0xb0]", "vsub.f32 s11, s11, s13",
        "vmul.f32 s13, s13, s0", "vfma.f32 s13, s11, s7", "vmov r3, s13",
        "ubfx r3, r3, #0, #0x17", "orr r3, r3, #0x3f000000")
    ops(0x0C0DE2A8, "vstr s13, [r2, #0xb0]", "vcvt.f32.u32 s7, s13")
    ops(0x0C0DE2B4, "vmov s13, r3", "vfma.f32 s14, s7, s15", "vadd.f32 s11, s13, s12")
    ops(0x0C0DE2C8, "add.w r0, r0, r1, lsl #4", "vfms.f32 s14, s13, s9",
        "vldr s6, [pc, #0x9c]", "vldr s12, [r0, #0xe4]", "vdiv.f32 s15, s8, s11",
        "vcmpe.f32 s12, s6", "vsub.f32 s15, s14, s15", "vldr s10, [pc, #0x8c]",
        "vmrs apsr_nzcv, fpscr", "vmul.f32 s15, s15, s10", "vldr s14, [r2, #0x14]",
        "vcmpe.f32 s14, s15", "blt #0xc0de33a", "vmrs apsr_nzcv, fpscr", "blt #0xc0de32c")
    ops(0x0C0DE32C, "vdiv.f32 s13, s12, s14", "vmul.f32 s12, s13, s15",
        "vmaxnm.f32 s12, s12, s6", "b #0xc0de300")
    ops(0x0C0DE33A, "vmrs apsr_nzcv, fpscr", "bge #0xc0de356", "vneg.f32 s11, s12",
        "vdiv.f32 s13, s11, s14", "vmov.f32 s14, s12", "vfma.f32 s14, s13, s15",
        "vmaxnm.f32 s12, s12, s14", "b #0xc0de300", "vmov.f32 s12, s6", "b #0xc0de300")
    ops(0x0C0DE300, "vldr s15, [r2, #0xc8]", "vcmpe.f32 s15, s12", "vmrs apsr_nzcv, fpscr",
        "vmov.f32 s0, #1.000000e+00", "ite gt", "vldrgt s14, [r2, #0x80]",
        "vldrle s14, [r2, #0x98]", "vsub.f32 s0, s0, s14", "vmul.f32 s0, s0, s12",
        "vfma.f32 s0, s15, s14", "vstr s0, [r2, #0xc8]", "bx lr")

    ops(0x0C0DE384, "str r2, [r0, #0x7c]")
    ops(0x0C0DE392, "vldr s0, [r1, #8]", "vmul.f32 s0, s0, s16", "mov r7, r0", "mov r4, r1",
        "bl #0xc1b5f50", "vstr s0, [r7, #0x2c]")
    ops(0x0C0DE3DA, "ldr r3, [r5, #0x24]", "adds r5, #0x1c", "str r3, [r8], #4",
        "vldr s0, [r5, #0xc]", "vmul.f32 s0, s17, s0", "vdiv.f32 s0, s16, s0",
        "bl #0xc1b5880", "vstr s0, [r8, #0x68]", "vldr s0, [r5, #0x10]",
        "vmul.f32 s0, s17, s0", "vdiv.f32 s0, s16, s0", "bl #0xc1b5880",
        "vstr s0, [r8, #0x80]")
    for n in range(3):
        need(unpack_from("<4f", data, 0x23B284 + n * 28 + 12)[1:] == (-50.0, 20.0, 200.0),
             f"stored threshold and smoothing inputs {n}")
        need(unpack_from("<f", data, 0x23B284 + n * 28 + 4)[0] == 10.0, f"stored gain {n}")
    ops(0x0C0DEB3A, "add.w r6, r4, #0x254", "vldmia sl!, {s0}", "mov r0, r4",
        "bl #0xc0de278", "vldr s13, [r6, #0x30]", "vmul.f32 s15, s0, s4",
        "vldr s14, [r6, #0x18]", "vmul.f32 s15, s15, s13", "vfma.f32 s15, s14, s5",
        "vstmia r6!, {s15}", "vstr s15, [r6, #0x14]")
    ops(0x0C0DE93C, "add.w r8, r4, #0x254")
    ops(0x0C0DE950, "vldr s1, [r7, #0xec]", "ldr r1, [r4, #4]", "vldmia r8!, {s0}",
        "add r0, sp, #0x20", "bl #0xc0e13c4")

    for old, base, last in (
        (9, 10, (0x40EB87C0, 0x410CB87C, 0x3F8D7DE8)),
        (5, 10, (0x40EB87C0, 0x40C5C3E0, 0x3F4AA790)),
        (9, -10, (0xC028F080, 0x40F170F8, 0x3F74956A)),
    ):
        need(update(1/256, 1/64, old, base, -50, 0.875, 0.5, 0.25, 1.5)
             == (0x3C6CCCCC, 0xC21334D8, *last), "finite gain fixture")
    need(target(10, -50, -50) == 10 and target(-10, -50, -50) == 0, "threshold equality")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("Playback dynamic EQ: level estimate, target, two gain histories and 56 data bytes")


if __name__ == "__main__":
    main()
