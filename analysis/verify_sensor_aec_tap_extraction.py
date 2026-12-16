#!/usr/bin/env python3
"""Verify local sensor AEC partition tap extraction and its normal inverse scale."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = (
    (0x1C8FCC, 0x1C8FD0, "complex-descriptor-pointer"),
    (0x1C8FD0, 0x1C8FD4, "real-split-pointer"),
    (0x1C9F58, 0x1C9F5C, "initializer-thumb-pointer"),
)
OPS = """
4c1708 movs r2, #1
4c170e bl #0x54ba68
4c1714 str r0, [r5, #0x2c]
4c47b4 ldrb.w r0, [r4, #0x180]
4c47b8 cmp r0, #2
4c47ba bne #0x4c47d8
4c47bc ldrb.w r0, [r4, #0x1c2]
4c47c0 cbnz r0, #0x4c47d8
4c47c2 ldr.w r1, [r4, #0x184]
4c47c6 ldr.w r0, [r4, #0x18c]
4c47ca bl #0x4c1a98
4c47ce ldr.w r1, [r4, #0x184]
4c47d4 bl #0x4c5f24
4c1a98 ldr r0, [r0, #0x2c]
4c1a9a b.w #0x54e9e4
4c5f26 ldr.w r2, [r0, #0x84]
4c5f2e mov r0, r1
4c5f32 movs r2, #0xf0
4c5f34 bl #0x5410c4
4c5f38 ldr.w r0, [r5, #0x88]
4c5f42 ldr.w r3, [r2, #0x3bc]
4c5f46 subs r1, #0x60
4c5f48 str r3, [r0, #-0x5c]
4c5f50 cmn.w r1, #0x3c0
4c6000 ldr.w r2, [r2, #0x360]
4c6004 str r2, [r0], #0x60
4c6008 bne #0x4c5f40
54ba86 ldrb r0, [r6, #1]
54ba8c strd sb, r5, [r4, #0x10]
54ba9a lsls r1, r0, #1
54baa6 str r2, [r4, #0x20]
54bafe ldr r1, [r4, #0x18]
54bb02 mul r0, r1, r6
54bb08 str r0, [r4, #0x40]
54bf64 ldr r0, [r4, #0x18]
54bf66 movs r1, #1
54bf68 bl #0x54f394
54bf6c str.w r0, [r4, #0x98]
54bf76 lsls r0, r1, #2
54bf7a str.w r0, [r4, #0x9c]
54f3a6 str r7, [r0, #0x28]
54f3aa lsls r6, r4, #2
54f3b4 str r0, [r5, #4]
54f3ca add.w r0, r5, #0xc
54f3ce bl #0x541094
54f3d8 str r4, [r5, #0x24]
54109a cmp.w r1, #0x200
54109e beq #0x5410aa
5410aa ldr r3, [pc, #0xc]
5410ac bx r3
540100 mov.w ip, #0x100
540104 mov.w r1, #0x200
540108 ldr r2, [pc, #0x20]
54010a strh.w ip, [r3]
540110 strh r1, [r3, #0x10]
540112 strh r0, [r3, #0xc]
540118 str r0, [r3, #8]
54011a str r2, [r3, #4]
54011c ldr r2, [pc, #0x10]
540120 str r2, [r3, #0x14]
54e9ea ldr.w fp, [r0, #0x14]
54e9ee str r1, [sp, #8]
54e9f8 ldr r5, [r0, #0x10]
54e9fa ldr r1, [r0, #0x18]
54ea02 lsls r0, r5, #2
54ea04 str r0, [sp, #4]
54ea1c ldr r0, [sp, #4]
54ea1e add.w r8, r8, #1
54ea22 cmp r8, fp
54ea24 add sb, r0
54ea26 mov r1, sl
54ea2c mul r1, r8, r1
54ea30 ldr r3, [r4, #0x40]
54ea32 ldrd r0, r2, [r4, #0x98]
54ea36 add.w r1, r3, r1, lsl #2
54ea3a bl #0x54f4e0
54ea4c ldr.w r2, [r4, #0x9c]
54ea56 ldr r2, [r2, #-0xc]
54ea5c str r2, [r3, #-0xc]
54ea84 str.w r2, [sb, r0]
54ea8c bne #0x54ea4c
54f4e4 ldr r3, [r0, #0x28]
54f4e8 cbz r3, #0x54f524
54f4ea ldr r3, [r0, #0x24]
54f4ec ldr r1, [r0, #4]
54f4ee ldr.w r5, [r8]
54f4f2 add.w r4, r8, r3, lsl #2
54f4f6 str r5, [r1]
54f4f8 ldr r5, [r4, #-0x4]
54f4fe str r5, [r1, #4]
54f502 subs r5, r3, #2
54f508 and ip, r5, #3
54f518 adds r0, #0xc
54f51a movs r3, #1
54f520 b.w #0x540fbc
54f534 bic lr, r5, #3
54f540 ldr r7, [r6, #4]
54f544 str r7, [r3, #8]
54f546 ldr r7, [r6, #8]
54f54a str r7, [r3, #0xc]
54f552 ldr r6, [r6, #0x10]
54f558 str r6, [r3, #0x14]
54f55a bne #0x54f53c
54f55c add.w lr, r5, #1
54f566 ldr.w r4, [r8, lr, lsl #2]
54f56e cmp.w ip, #1
54f572 str.w r4, [r1, r3, lsl #2]
54f578 ldr.w r4, [r8, r3, lsl #2]
54f580 cmp.w ip, #2
54f584 str.w r4, [r1, r3, lsl #2]
54f588 beq #0x54f518
540f18 vldr s15, [r1]
540f1c vldr s13, [r1, #4]
540f20 vmov.f32 s8, #5.000000e-01
540f24 vadd.f32 s14, s15, s13
540f28 vsub.f32 s15, s15, s13
540f2c vmul.f32 s14, s14, s8
540f30 vmul.f32 s15, s15, s8
540f42 vstr s14, [r2]
540f46 vstr s15, [r2, #4]
540fc4 cbz r3, #0x540fdc
540fc8 bl #0x540f18
540fcc mov r2, r7
540fce mov r1, sl
540fd6 movs r3, #1
540fd8 b.w #0x540d30
540d34 cmp r2, #1
540d3e ldrh r5, [r0]
540d40 beq #0x540e34
540d42 cmp.w r5, #0x100
540d46 beq #0x540e2a
540d62 cmp.w sb, #1
540d66 beq #0x540dd6
540d86 cmp.w r8, #0
540d8c ldr r0, [r7, #8]
540dd6 vmov s15, r5
540dda vmov.f32 s14, #1.000000e+00
540dde vcvt.f32.u32 s15, s15
540de2 vdiv.f32 s13, s14, s15
540df6 vmul.f32 s14, s14, s13
540dfa vnmul.f32 s15, s15, s13
540e06 vstr s14, [r4, #-0x10]
540e0a vstr s15, [r4, #-0xc]
540e2e bl #0x540894
540e32 b #0x540d5c
540e3c vldr s15, [r2, #-8]
540e40 vneg.f32 s15, s15
540e4c vstr s15, [r2, #-0x10]
540e52 b #0x540d42
"""
LAYOUT = ((0x004C0000, 0x1E780C), (0x00540000, 0x1C8EA0))


def file_offset(va):
    base, start = next((base, start) for base, start in reversed(LAYOUT) if va >= base)
    return va - base + start


def repack(packed):
    """Place both real endpoint words first, retaining the complex pair order."""
    return [packed[0], packed[-1], *packed[1:-1]]


def endpoints_only(stage, m):
    """Exact ideal FFT oracle for a spectrum with only the real endpoints."""
    dc, nyquist, *extra = stage
    assert all(v == 0 for v in extra)
    e = Fraction(dc + nyquist, 2)
    o = Fraction(dc - nyquist, 2)
    return [e/m, o/m]*m


def fixture():
    # The order test is an exact word-copy check, not an inverse fixture.
    arbitrary = list(range(512))
    staged = repack(arbitrary)
    assert staged[:4] == [0, 511, 1, 2]
    assert staged[-4:] == [507, 508, 509, 510]
    assert staged[2:] == arbitrary[1:-1]
    n, m, length, partitions = 512, 256, 240, 2
    bank = [512, *([0]*510), 256, -256, *([0]*510), 512]
    taps = []
    for p in range(partitions):
        staged = repack(bank[p*n:(p+1)*n])
        inverse = endpoints_only(staged, m)
        taps.extend(inverse[:length])
    assert len(taps) == length*partitions
    pos = list(map(Fraction, (1.5, 0.5)))
    neg = list(map(Fraction, (0.5, -1.5)))
    assert taps[:length] == pos*120 and taps[length:] == neg*120
    assert taps[:length][::-1][:4] == [pos[1], pos[0], pos[1], pos[0]]


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    instructions = {}
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ofs = file_offset(va)
        ins = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (p, ins.mnemonic, ins.op_str)
        instructions[va] = ins
    for use, offset, expected in (
        (0x540108, 0x1C8FCC, 0x2030076C),
        (0x54011C, 0x1C8FD0, 0x20301B8C),
        (0x5410AA, 0x1C9F58, 0x005400FD),
    ):
        ins = instructions[use]
        op = ins.operands[1]
        assert op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
        dest = ((use + 4) & ~3) + op.mem.disp
        assert file_offset(dest) == offset
        assert unpack_from("<I", image, offset)[0] == expected
    size, coefficients, permutation, entries = unpack_from("<H2xIIH", image, 0x1E12CC)
    assert (size, coefficients, permutation, entries) == (256, 0x20300B8C, 0x2030037C, 440)
    fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor AEC taps verification failed: {error}\n")
    print("ok: 512-word inverse geometry, endpoint reorder, first 240 outputs and plane stride")


if __name__ == "__main__":
    main()
