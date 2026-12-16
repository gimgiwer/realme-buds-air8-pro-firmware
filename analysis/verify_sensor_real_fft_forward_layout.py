#!/usr/bin/env python3
"""Verify the sensor packed real-forward layouts and their mode witnesses."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = (
    (0x1C8F94, 0x1C8F98, "rfft256-complex-descriptor"),
    (0x1C8F98, 0x1C8F9C, "rfft256-real-split-table"),
    (0x1C9000, 0x1C9004, "rfft128-complex-descriptor"),
    (0x1C9004, 0x1C9008, "rfft128-real-split-table"),
    (0x1C9F5C, 0x1C9F60, "rfft128-initializer-pointer"),
    (0x1C9F60, 0x1C9F64, "rfft256-initializer-pointer"),
)
OPS = """
541094 cmp.w r1, #0x100
541098 beq #0x5410b2
54109a cmp.w r1, #0x200
54109e beq #0x5410aa
5410a0 cmp r1, #0x80
5410a2 beq #0x5410ae
5410aa ldr r3, [pc, #0xc]
5410ac bx r3
5410ae ldr r3, [pc, #0xc]
5410b0 bx r3
5410b2 ldr r3, [pc, #0xc]
5410b4 bx r3
5400c8 mov.w ip, #0x80
5400cc mov.w r1, #0x100
5400d0 ldr r2, [pc, #0x20]
5400d2 strh.w ip, [r3]
5400d6 ldrh r0, [r2, #0xc]
5400d8 strh r1, [r3, #0x10]
5400da strh r0, [r3, #0xc]
5400dc ldr r0, [r2, #8]
5400de ldr r2, [r2, #4]
5400e0 str r0, [r3, #8]
5400e2 str r2, [r3, #4]
5400e4 ldr r2, [pc, #0x10]
5400e8 str r2, [r3, #0x14]
5400ea bx lr
540100 mov.w ip, #0x100
540104 mov.w r1, #0x200
540108 ldr r2, [pc, #0x20]
54010a strh.w ip, [r3]
540110 strh r1, [r3, #0x10]
54011c ldr r2, [pc, #0x10]
540120 str r2, [r3, #0x14]
540138 mov.w ip, #0x40
54013c movs r1, #0x80
54013e ldr r2, [pc, #0x20]
540140 strh.w ip, [r3]
540144 ldrh r0, [r2, #0xc]
540146 strh r1, [r3, #0x10]
540148 strh r0, [r3, #0xc]
54014a ldr r0, [r2, #8]
54014c ldr r2, [r2, #4]
54014e str r0, [r3, #8]
540150 str r2, [r3, #4]
540152 ldr r2, [pc, #0x10]
540156 str r2, [r3, #0x14]
540158 bx lr
54f3a6 str r7, [r0, #0x28]
54f3b4 str r0, [r5, #4]
54f3c8 str r0, [r5, #8]
54f3d8 str r4, [r5, #0x24]
54f416 ldr r6, [r0, #4]
54f418 ldr r0, [r0, #0x28]
54f41a ldr.w r8, [r7, #0x24]
54f41e mov r4, r2
54f420 cmp r0, #0
54f422 mov r5, r2
54f426 it ne
54f428 ldr r5, [r7, #8]
54f42a mov r1, r6
54f42c mov r2, r8
54f42e bl #0x5410c4
54f432 add.w r0, r7, #0xc
54f436 mov r1, r6
54f438 mov r2, r5
54f43a movs r3, #0
54f43c bl #0x540fbc
54f440 ldr r0, [r7, #0x28]
54f442 cmp r0, #0
54f444 it eq
54f446 pop.w {r4, r5, r6, r7, r8, pc}
54f44a ldr r0, [r5]
54f450 sub.w lr, r8, #1
54f454 str r0, [r4]
54f458 sub.w r2, r8, #2
54f462 and ip, r2, #3
54f470 ldr r1, [r5, #4]
54f472 str.w r1, [r4, lr, lsl #2]
54f47c bic r2, r2, #3
54f486 ldr r1, [r6, #8]
54f48a str r1, [r0, #4]
54f48c ldr r1, [r6, #0xc]
54f490 str r1, [r0, #8]
54f498 ldr r1, [r6, #0x14]
54f49e str r1, [r0, #0x10]
54f4a0 bne #0x54f484
54f4aa adds r3, r2, #1
54f4ac ldr.w r7, [r5, r3, lsl #2]
54f4b4 str.w r7, [r4, r2, lsl #2]
54f4bc ldr.w r6, [r5, r7, lsl #2]
54f4c4 str.w r6, [r4, r3, lsl #2]
54f4c8 beq #0x54f470
54f4d4 ldr r1, [r5, #4]
54f4d6 str.w r1, [r4, lr, lsl #2]
540fc4 cbz r3, #0x540fdc
540fdc mov r4, r1
540fde ldrh r1, [r0]
54106a mov r1, r4
54106e bl #0x540894
541072 ldrh r1, [r5, #0xc]
54103a mov r2, sl
541044 b.w #0x540e64
540e66 vldr s15, [r1, #4]
540e6a vadd.f32 s15, s15, s15
540e6e vldr s12, [r1]
540e72 vmov.f32 s13, #2.000000e+00
540e7a vmov.f32 s8, #5.000000e-01
540e7e vfma.f32 s14, s12, s13
540e82 vfnms.f32 s15, s12, s13
540e86 vmul.f32 s14, s14, s8
540e8a vmul.f32 s15, s15, s8
540e94 vstr s14, [r2]
540e98 vstr s15, [r2, #4]
"""
LAYOUT = ((0x004C0000, 0x1E780C), (0x00540000, 0x1C8EA0))


def file_offset(va):
    base, start = next((base, start) for base, start in reversed(LAYOUT) if va >= base)
    return va-base+start


def pack_result(y, flag):
    return [y[0], *y[2:], y[1]] if flag else y.copy()


def fixture():
    # Use integer endpoints for these dyadic input groups; this is not a full FFT replay.
    for n in (128, 256, 512):
        seq = [2, 1]*(n//2)
        even, odd = sum(seq[::2]), sum(seq[1::2])
        dc, nyquist = (2*odd + 2*even)//2, (-2*odd + 2*even)//2
        assert (dc, nyquist) == (sum(seq), sum(seq[::2])-sum(seq[1::2]))
        assert (dc, nyquist) == (3*n//2, n//2)
        native = [dc, nyquist] + [0]*(n-2)
        assert pack_result(native, 0)[:2] == [dc, nyquist]
        assert pack_result(native, 1)[::n-1] == [dc, nyquist]
        words = list(range(n))
        moved = pack_result(words, 1)
        assert moved[1:-1] == words[2:]
        assert moved[0] == words[0] and moved[-1] == words[1]
        assert divmod(n-2, 4) == (n//4-1, 2)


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
        (0x5400D0, 0x1C8F94, 0x2030075C),
        (0x5400E4, 0x1C8F98, 0x2030178C),
        (0x54013E, 0x1C9000, 0x2030077C),
        (0x540152, 0x1C9004, 0x2030158C),
        (0x5410AE, 0x1C9F5C, 0x00540135),
        (0x5410B2, 0x1C9F60, 0x005400C5),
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
    for offset, size, permutation_count in ((0x1E12DC, 64, 56), (0x1E12BC, 128, 208), (0x1E12CC, 256, 440)):
        m, _, _, count = unpack_from("<H2xIIH", image, offset)
        assert (m, count) == (size, permutation_count)
    fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor real forward FFT verification failed: {error}\n")
    print("ok: 128/256/512 initializer pointers and two ordinary real-forward packed layouts")


if __name__ == "__main__":
    main()
