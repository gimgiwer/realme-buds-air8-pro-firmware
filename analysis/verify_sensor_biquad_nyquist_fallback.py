#!/usr/bin/env python3
"""Verify the sensor-local generated EQ section at the Nyquist boundary."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = (
    (0x1D3B98, 0x1D3B9C, "pre-cascade-gain-exponent-scale"),
    (0x1E6487, 0x1E64A9, "plain-rate-frame-diagnostic"),
    (0x1E64A9, 0x1E64CE, "named-rate-frame-diagnostic"),
    (0x1E64CE, 0x1E64F0, "constructor-name"),
    (0x1E64F0, 0x1E6531, "center-frequency-diagnostic"),
)
STRINGS = (
    b"sample_rate - %d, frame_size - %d\0",
    b"[%s] sample_rate: %d, frame_size: %d\0",
    b"eq_arm_init_with_custom_allocator\0",
    b"center frequency(%d) should not above fs/2(%d), ignore this band\0",
)
OPS = """
557514 movw r1, #0x5949
557518 movw r2, #0x596e
55751c movt r1, #0x2030
557522 movt r2, #0x2030
557526 mov r3, r7
557528 str.w sb, [sp]
55752c blx r4
55753a movw r1, #0x5927
55753e movt r1, #0x2030
557542 movs r0, #2
557544 mov r2, r7
557546 mov r3, sb
557548 blx r5
557552 stm.w r1, {r6, r7, sb}
55755c mov r0, r4
55755e mov r1, r8
557560 bl #0x54aaac
54aac8 vldr s2, [pc, #0x22c]
54aad0 vldr s0, [r1, #4]
54aad6 vmul.f32 s0, s0, s2
54aada bl #0x54f0a4
54aae2 vstr s0, [r8, #0x14]
54ab12 ldr r1, [r7, #8]
54abd8 add.w r0, r6, #8
54abdc vldmia r6, {s3, s4}
54abe0 vldmia r0, {s0, s1, s2}
54abe6 bl #0x54b200
54abf6 str.w r5, [r0, sl]
54abfa strd r5, r5, [r1, #4]
54abfe str r5, [r1, #0xc]
54ac06 str.w r0, [r2, fp]
54ac0e str r0, [r1, #4]
54ac12 adds r6, #0x18
54ac14 str r0, [r1, #8]
54ac16 vldr s0, [sp, #0x18]
54ac1a add.w fp, fp, #0x14
54ac1e vneg.f32 s0, s0
54ac22 add.w sl, sl, #0x10
54ac26 vstr s0, [r1, #0xc]
54ac2a vldr s0, [sp, #0x1c]
54ac2e vneg.f32 s0, s0
54ac32 vstr s0, [r1, #0x10]
54ac36 ldr r0, [r7]
54ac38 cmp r4, r0
54ac3c ldrb r3, [r6, #-0x4]
54ac40 cmp r3, #1
54ac42 beq #0x54abd8
54ac44 ldr.w r1, [r8, #8]
54ac48 vldr s0, [r6]
54ac50 vadd.f32 s2, s0, s0
54ac54 vcvt.f32.s32 s4, s4
54ac58 vcmp.f32 s2, s4
54ac5c vmrs apsr_nzcv, fpscr
54ac60 bge #0x54ac78
54ac62 vcvt.s32.f32 s2, s0
54ac66 vldr s0, [r6, #4]
54ac6a vldr s1, [r6, #8]
54ac6e vmov r2, s2
54ac72 mov r0, sb
54ac74 b #0x54acba
54ac78 ldr.w r0, [r8, #4]
54ac7c cbz r0, #0x54aca6
54ac7e ldr r7, [r0, #0xc]
54ac80 cbz r7, #0x54aca4
54ac8e movw r1, #0x5990
54ac92 asrs r3, r0, #1
54ac96 movt r1, #0x2030
54ac9a blx r7
54ac9c ldr.w r1, [r8, #8]
54aca0 vldr s0, [r6]
54aca4 ldr r7, [sp, #0xc]
54aca6 vcvt.s32.f32 s2, s0
54acb2 vmov r2, s2
54acb6 mov r0, sb
54acb8 movs r3, #0
54acba bl #0x54b3bc
54acbe b #0x54abea
54acf2 bl #0x54280c
542812 bl #0x543298
54b3c2 subs r3, #2
54b3c4 cmp r3, #8
54b3c8 bhi #0x54b460
54b460 mov.w r0, #0x3f800000
54b464 vmov.f32 s0, #1.000000e+00
54b468 strd r0, r0, [r4, #8]
54b46c str r0, [r4, #0x10]
54b46e str r0, [r4]
54b470 b #0x54b9be
54b9c0 vstr s0, [r4, #4]
54b9ce b.w #0x54b9f8
54b9fa cmp r1, #1
54ba48 cmp.w ip, #1
54ba4c strd r1, r1, [r0, #0x14]
54ba50 str r1, [r0, #0x1c]
54b12c vldr s0, [sb, #0x14]
54b138 vmul.f32 s0, s2, s0
54b140 vstr s0, [r3, #0x10]
54b1de mov r0, r7
54b1e0 mov r1, r6
54b1e2 mov r2, r6
54b1e6 bl #0x541404
54140a ldr r7, [sp, #0x40]
54140e cmp r7, #1
541422 bne.w #0x54159a
54143c vldr s7, [r5, #-0x14]
541440 vldr s6, [r5, #-0x10]
541444 vldr s5, [r5, #-0xc]
541448 vldr s9, [r5, #-8]
54144c vldr s8, [r5, #-4]
541450 vldr s10, [r4, #-0x10]
541454 vldr s11, [r4, #-0xc]
541458 vldr s14, [r4, #-8]
54145c vldr s15, [r4, #-4]
54146c vmul.f32 s12, s15, s8
541470 vfma.f32 s12, s11, s5
541474 vfma.f32 s12, s10, s6
54147c vfma.f32 s12, s14, s9
541484 vfma.f32 s12, s3, s7
54148c vstr s12, [r2]
541480 vmul.f32 s13, s14, s8
541488 vfma.f32 s13, s10, s5
541490 vfma.f32 s13, s3, s6
541498 vfma.f32 s13, s4, s7
54149c vfma.f32 s13, s12, s9
5414a0 vstr s13, [r2, #4]
54154e vstr s10, [r4, #-0x10]
541552 vstr s11, [r4, #-0xc]
541556 vstr s14, [r4, #-8]
54155a vstr s15, [r4, #-4]
"""


def word(value):
    return unpack("<I", pack("<f", value))[0]


def exact(bits):
    return Fraction(unpack("<f", pack("<I", bits))[0])


def rn(value):
    if not value:
        return Fraction(0)
    if value < 0:
        return -rn(-value)
    approx = word(float(value))
    best = min(range(approx - 1, approx + 2),
               key=lambda i: (abs(exact(i) - value), i & 1))
    return exact(best)


def fixture():
    # Finite admitted rows, not a reconstruction of other selectors.
    def select(type_byte, f, fs):
        if type_byte == 1:
            return 1, None
        return (type_byte if rn(2*f) < fs else 0), int(f)

    assert select(3, Fraction(31999, 4), 16000) == (3, 7999)
    assert select(3, Fraction(8000), 16000) == (0, 8000)
    assert select(3, Fraction(32001, 4), 16000) == (0, 8000)
    assert select(1, Fraction(8000), 16000) == (1, None)

    a1, a2, b0, b1, b2 = (Fraction(1),) * 5
    c = (b0, b1, b2, -a1, -a2)
    assert c == (1, 1, 1, -1, -1)
    # First two output positions in a cold four-sample float block.
    def first_two(x0, x1):
        y0 = rn(c[0]*x0)
        t = rn(c[1]*x0)
        t = rn(t + c[0]*x1)
        y1 = rn(t + c[3]*y0)
        return y0, y1

    assert first_two(Fraction(3, 2), Fraction(-1, 4)) == (Fraction(3, 2), Fraction(-1, 4))
    x1 = exact(0x3A83126F)
    assert word(first_two(Fraction(1), x1)[1]) == 0x3A831400


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    instructions = {}
    for line in OPS.strip().splitlines():
        v, expected = line.split(maxsplit=1)
        va = int(v, 16)
        ofs = va - 0x00540000 + 0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (v, ins.mnemonic, ins.op_str)
        instructions[va] = ins
    i = instructions[0x54AAC8]
    op = i.operands[1]
    assert op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
    dest = ((i.address + 4) & ~3) + op.mem.disp
    assert dest == 0x54ACF8
    scale_offset = dest - 0x00540000 + 0x1C8EA0
    assert scale_offset == DATA[0][0]
    assert unpack_from("<I", image, scale_offset)[0] == 0x3D4CCCCD
    for (a, b, _), raw, va in zip(DATA[1:], STRINGS,
                                 (0x20305927, 0x20305949, 0x2030596E, 0x20305990), strict=True):
        assert a == va - 0x20300140 + 0x1E0CA0
        assert image[a:b] == raw
    fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor biquad boundary verification failed: {error}\n")
    print("ok: local Nyquist comparison, generated coefficients, state and finite float fixtures")


if __name__ == "__main__":
    main()
