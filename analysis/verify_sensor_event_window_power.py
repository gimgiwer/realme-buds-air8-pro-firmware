#!/usr/bin/env python3
"""Check the nominal sensor-event window RMS and packed spectrum powers."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = ((0x1F03C0, 0x1F03C4, "q15-scale"),)
OPS = """
4c8810 strd r0, r1, [r4, #0x14]
4c881e bl #0x54f070
4c8822 lsls r1, r0, #1
4c882c stm r3!, {r1, r2, r5}
4c8908 ldr r1, [r4, #0x18]
4c890a ldr r0, [r4, #0x40]
4c8910 add r2, sp, #0x14
4c8916 bl #0x4d1d2c
4c891e ldr r3, [sp, #0x14]
4c8920 vmov.f32 s2, #1.000000e+00
4c8924 movs r1, #1
4c8926 lsl.w r3, r1, r3
4c8930 vcvt.f32.s32 s0, s0
4c8936 vsqrt.f32 s0, s0
4c893c vdiv.f32 s0, s2, s0
4c8940 vldr s2, [pc, #0x270]
4c8948 ldr r7, [r4, #0x50]
4c894a add r2, r3
4c894c add.w r2, r7, r2, lsl #2
4c8950 vldr s4, [r2]
4c8954 adds r2, r7, r6
4c8956 vstr s4, [r2]
4c895a adds r5, #1
4c895c ldr r2, [r4, #0x40]
4c895e adds r6, #4
4c8962 sub.w r3, r3, #1
4c8966 bls #0x4c898e
4c8968 add.w r7, r2, r2, lsr #31
4c896c add.w r7, r1, r7, asr #1
4c8970 cmp r5, r7
4c8972 bhs #0x4c8948
4c8974 ldrsh.w r2, [r0, r5, lsl #1]
4c897e vcvt.f32.s32 s4, s4
4c8982 vmul.f32 s4, s4, s2
4c8986 vmul.f32 s4, s4, s0
4c898e ldr r0, [r4, #0x50]
4c8990 add.w r3, r4, #0x54
4c8994 mov r1, r0
4c8996 bl #0x542180
4c899a vldr s0, [r4, #0x40]
4c899e vldr s2, [r4, #0x54]
4c89a2 vcvt.f32.s32 s0, s0
4c89aa vdiv.f32 s0, s2, s0
4c89c2 vsqrt.f32 s0, s0
4c89c6 vstr s0, [r4, #0x54]
4c8a04 ldr r0, [r4, #0x40]
4c8a06 vldr s0, [r4, #0x54]
4c8a10 bl #0x4c845c
4c8a16 str.w r0, [r4, #0xd4]
4c846a mov r7, r0
4c8470 vmov.f32 s16, s0
4c8492 vstr s16, [r4, #0x1c]
4c8496 strd r0, r7, [r4, #0x14]
4c9240 ldr.w r1, [r4, #0xd4]
4c924e bl #0x4c84c8
4c84ce ldr r0, [r0, #0x18]
4c859e lsrs r0, r0, #1
4c85a4 vldr s2, [r4, #0x1c]
4c85ac vmul.f32 s2, s2, s4
4c85b0 vdiv.f32 s0, s0, s2
4c85b4 bl #0x54f12c
4c8b60 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
4c8b64 bl #0x54280c
542812 bl #0x543298
4d1d38 cmp.w r0, #0x100
4d1d3c beq #0x4d1d80
4d1d80 cmp.w ip, #0x77
4d1d86 cmp.w ip, #0x78
4d1d8a beq #0x4d1e10
4d1e10 movw r0, #0x1044
4d1e14 movt r0, #0x202e
4d1e18 movs r1, #0
4d1e1a str r1, [r2]
542182 lsrs r5, r2, #2
542184 vldr s14, [pc, #0x8c]
54218c add.w lr, r0, #0x10
542190 add.w ip, r1, #0x10
542194 vldr s15, [lr, #-0xc]
542198 vldr s7, [ip, #-0xc]
54219c vldr s8, [lr, #-0x10]
5421a0 vldr s9, [ip, #-0x10]
5421a4 vmul.f32 s15, s15, s7
5421b0 vfma.f32 s15, s8, s9
5421bc vfma.f32 s15, s10, s11
5421c0 vfma.f32 s15, s12, s13
5421c6 vadd.f32 s14, s14, s15
5421d2 bne #0x542194
5421dc ands r2, r2, #3
5421e0 beq #0x54220e
54220e vstr s14, [r3]
542212 pop {r4, r5, pc}
4c8cd0 vmov.f32 s16, #1.000000e+00
4c8d20 vmov.f32 s0, s16
4c8d26 bl #0x542218
4c8d36 asrs r2, r2, #1
4c8d38 bl #0x54f26c
4c8da0 vmov.f32 s0, s16
4c8da6 bl #0x542218
4c8db6 asrs r2, r2, #1
4c8db8 bl #0x54f26c
4c8e20 vmov.f32 s0, s16
4c8e26 bl #0x542218
4c8e36 asrs r2, r2, #1
4c8e38 bl #0x54f26c
54f26e vldr s0, [r0]
54f274 vmul.f32 s0, s0, s0
54f278 vstr s0, [r1]
54f27e subs r3, r2, #1
54f284 and ip, r3, #3
54f298 bic lr, r3, #3
54f29c add.w r4, r0, #0x20
54f2a0 sub.w r6, r1, #0x10
54f2a8 vldr s0, [r4, #-0x1c]
54f2ac vldr s2, [r4, #-0x18]
54f2b0 vmul.f32 s0, s0, s0
54f2b4 vmul.f32 s2, s2, s2
54f2ba vadd.f32 s0, s2, s0
54f2c0 vstr s0, [r6, #0x14]
54f2da vstr s0, [r6, #0x18]
54f2f2 vstr s0, [r6, #0x1c]
54f30e vstr s0, [r6, #0x20]
54f316 bne #0x54f2a8
54f318 adds r6, r5, #1
54f320 add.w r3, r0, r3, lsl #2
54f324 add.w r6, r1, r6, lsl #2
54f330 vmul.f32 s0, s0, s0
54f334 vmul.f32 s2, s2, s2
54f33c vadd.f32 s0, s2, s0
54f340 vstr s0, [r6]
54f35e vstr s0, [r6, #4]
54f378 vstr s0, [r6, #8]
54f37c add.w r0, r0, r2, lsl #3
54f380 vldr s0, [r0, #-4]
54f384 add.w r0, r1, r2, lsl #2
54f388 vmul.f32 s0, s0, s0
54f38c vstr s0, [r0]
"""
LAYOUT = ((0x004C0000, 0x1E780C), (0x00540000, 0x1C8EA0))


def file_offset(va):
    base, start = next((base, start) for base, start in reversed(LAYOUT) if va >= base)
    return start + va - base


def word(value):
    return unpack("<I", pack("<f", value))[0]


def rational(bits):
    return Fraction(unpack("<f", pack("<I", bits))[0])


def rn(value):
    """Round positive finite fixture arithmetic with an exact final selection."""
    if not value:
        return 0
    seed = word(float(value))
    return min(range(seed - 1, seed + 2),
               key=lambda i: (abs(rational(i) - value), i & 1))


def root_word(value):
    """Check that the proposed binary32 square root lies in its exact cell."""
    seed = word(sqrt(value))
    mid_lo = (rational(seed - 1) + rational(seed)) / 2
    mid_hi = (rational(seed) + rational(seed + 1)) / 2
    assert mid_lo**2 < value < mid_hi**2
    return seed


def window_fixture(image):
    half = unpack_from("<129h", image, 0x1FB270)
    assert half[:9] == (0,) * 9 and half[128] == 32767
    assert min(half) == 0 and max(half) == 32767
    w = [Fraction(half[min(i, 256 - i)], 32768) for i in range(256)]
    acc = Fraction(0)
    for i in range(0, 256, 4):
        a, b, c, d = (v**2 for v in w[i:i + 4])
        group = rational(rn(b))
        for square in (a, c, d):
            group = rational(rn(group + square))
        acc = rational(rn(acc + group))
    mean_square = rational(rn(acc / 256))
    rms = root_word(mean_square)
    assert rn(acc) == 0x42EFFF73
    assert rn(mean_square) == 0x3EEFFF73
    assert rms == 0x3F2F453B
    assert rn(128 * rational(rms)) == 0x42AF453B
    assert rn(sum(w) / 256) == 0x3F1469F2


def powers_fixture():
    # Nominal 256-word packed spectrum; no transform or target is run.
    v = [Fraction(0)] * 256
    v[0], v[1], v[2], v[255] = map(Fraction, (-2, 3, 4, -5))
    v[253], v[254] = map(rational, (0x3C010204, 0x3D418306))
    p = [rn(v[0]**2)]
    for k in range(1, 128):
        p.append(rn(rational(rn(v[2*k-1]**2)) + rational(rn(v[2*k]**2))))
    p.append(rn(v[-1]**2))
    assert len(p) == 129
    assert [p[i] for i in (0, 1, 127, 128)] == [0x40800000, 0x41C80000, 0x3B165702, 0x41C80000]
    for a, b in ((v[253], v[254]), (v[254], v[253])):
        assert rn(a**2 + rational(rn(b**2))) == 0x3B165703


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    instructions = {}
    for line in OPS.strip().splitlines():
        v, expected = line.split(maxsplit=1)
        va = int(v, 16)
        ofs = file_offset(va)
        i = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert i.mnemonic + " " + i.op_str == expected, (v, i.mnemonic, i.op_str)
        instructions[va] = i
    for use, expected_file, expected_bits in (
        (0x004C8940, 0x1F03C0, 0x38000000),
        (0x00542184, 0x1CB0B4, 0),
    ):
        i = instructions[use]
        op = i.operands[1]
        assert op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
        dest = ((i.address + 4) & ~3) + op.mem.disp
        assert file_offset(dest) == expected_file
        assert unpack_from("<I", image, expected_file)[0] == expected_bits
    window_fixture(image)
    powers_fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor event window power verification failed: {error}\n")
    print("ok: 256 window weights, 64 grouped sums, ENV RMS handoff and 129 packed powers")


if __name__ == "__main__":
    main()
