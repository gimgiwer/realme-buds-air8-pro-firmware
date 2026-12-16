#!/usr/bin/env python3
"""Verify the stock MEAN_SQUARE descriptor and finite reduction arithmetic."""

import argparse
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import error, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
DATA = (
    (0x0F2B84, 0x0F2B88),
    (0x0F2BE4, 0x0F2BF8),
    (0x1A2708, 0x1A2720),
    (0x1A2880, 0x1A28A9),
    (0x1A28AC, 0x1A28B8),
    (0x2073EC, 0x2073F8),
)
OPS = """
108db0 ldr r5, [pc, #0xe0]
108dc2 ldr r7, [r5], #4
108ddc ldm.w r7, {r0, r1, r2}
108de0 add.w r3, r3, r3, lsl #1
108de4 add.w r3, ip, r3, lsl #2
108de8 stm.w r3, {r0, r1, r2}
108df0 cmp r4, #0x12
10aa58 ldrh r3, [r0, #0x12]
10aa5a ldr r2, [r0, #0x18]
10aa5c subs r3, #1
10aa5e add.w r3, r3, r3, lsl #2
10aa64 ldr.w r4, [r2, r3, lsl #2]
10aa68 ldr r6, [r2]
10aa6a ldrh r5, [r4, #0xc]
10aa6c ldr r7, [r4, #4]
10aa6e ldr r1, [r6, #0x1c]
10aa70 add.w r3, r2, r3, lsl #2
10aa74 ldrd r4, r3, [r3, #4]
10aa78 lsrs r5, r5, #8
10aa7a add r3, r4
10aa7c mla ip, r5, r3, r7
10aa80 ldrh r3, [r6, #0xc]
10aa82 ldrh r0, [r1]
10aa84 ldrh r1, [r1, #2]
10aa86 cmp.w r3, #0x200
10aa8a beq #0xc10aae8
10aa8c movw r4, #0x403
10aa90 cmp r3, r4
10aa92 beq #0xc10aa98
10aa98 ldrd r3, r2, [r2, #4]
10aa9c ldr r4, [r6, #4]
10aa9e add r3, r2
10aaa4 vmov s15, r1
10aaa8 add.w r4, r4, r3, lsl #2
10aaac vcvt.f32.s32 s13, s15
10aab0 lsl.w lr, r0, #2
10aaba vldr s14, [pc, #0xc8]
10aabe mov r2, r4
10aac0 movs r3, #0
10aac2 vldr s15, [r2]
10aac6 adds r3, #1
10aac8 cmp r1, r3
10aaca vfma.f32 s14, s15, s15
10aace add r2, lr
10aad0 bne #0xc10aac2
10aad2 vdiv.f32 s15, s14, s13
10aad6 adds r5, #1
10aad8 cmp r0, r5
10aada add.w r4, r4, #4
10aade vstmia ip!, {s15}
10aae2 bne #0xc10aaba
10aae8 ldrd r3, r2, [r2, #4]
10aaec add r2, r3
10aaee ldr r3, [r6, #4]
10aaf4 add.w lr, r3, r2, lsl #1
10aaf8 ldrsh.w r2, [r6, #0x10]
10aafc vmov s15, r1
10ab00 rsb.w r2, r2, #0xf
10ab04 movs r3, #1
10ab06 lsls r3, r2
10ab08 vcvt.f32.s32 s12, s15
10ab0c vmov s15, r3
10ab10 vcvt.f32.s32 s15, s15
10ab14 vmov.f32 s14, #1.000000e+00
10ab18 add.w r4, ip, r0, lsl #2
10ab1c vdiv.f32 s13, s14, s15
10ab20 lsls r0, r0, #1
10ab24 mov r2, lr
10ab26 movs r3, #0
10ab2c ldrsh.w r5, [r2]
10ab30 vmov s15, r5
10ab34 vcvt.f32.s32 s15, s15
10ab38 adds r3, #1
10ab3a vmul.f32 s15, s15, s13
10ab3e cmp r1, r3
10ab40 vfma.f32 s14, s15, s15
10ab44 add r2, r0
10ab46 bne #0xc10ab2c
10ab48 vdiv.f32 s15, s14, s12
10ab4c add.w lr, lr, #2
10ab50 vstmia ip!, {s15}
10ab54 cmp ip, r4
10ab56 bne #0xc10ab24
10ab8a ldr r3, [r1, #0x20]
10ab8e ldrh r3, [r3]
10ab90 str r2, [r1, #0x44]
10ab92 cmp r3, #2
10ab94 bne #0xc10abd0
10ab96 ldr r2, [r1, #0x18]
10ab98 ldr r3, [r2]
10ab9a ldrh r3, [r3, #0xc]
10ab9c cmp.w r3, #0x200
10aba0 beq #0xc10abaa
10aba2 movw r0, #0x403
10aba6 cmp r3, r0
10aba8 bne #0xc10abda
10abaa ldrh r3, [r1, #0x12]
10abac subs r3, #1
10abae add.w r3, r3, r3, lsl #2
10abb2 movw r0, #0x403
10abb6 ldr.w r3, [r2, r3, lsl #2]
10abba ldrh r1, [r3, #0xc]
10abbc cmp r1, r0
10abbe it eq
10abc2 bne #0xc10abc6
10abc4 pop {r3, pc}
10abce pop {r3, pc}
10abd8 b #0xc10abcc
10abe2 b #0xc10abcc
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def as_fraction(i):
    return Fraction(unpack("<f", pack("<I", i))[0])


def rn_word(q):
    """Round finite rational examples to a binary32 result word."""
    q = Fraction(q)
    if q == 0:
        return 0
    magnitude = abs(q)
    power = magnitude.numerator.bit_length() - magnitude.denominator.bit_length()
    if magnitude < Fraction(2)**power:
        power -= 1
    ulp = Fraction(2)**max(-149, power-23)
    n, rem = divmod(magnitude, ulp)
    n += 2*rem > ulp or (2*rem == ulp and bool(n & 1))
    value = n*ulp
    return unpack("<I", pack("<f", float(-value if q < 0 else value)))[0]


def synthetic():
    def rounded(x):
        return as_fraction(rn_word(x))

    def reduce_column(values, fused=True):
        acc = Fraction(0)
        for v in values:
            product = v*v
            acc = rounded(acc + (product if fused else rounded(product)))
        return rn_word(acc / len(values))

    rows = ((1, -2), (3, 4), (-5, 6))
    result = tuple(reduce_column(tuple(map(Fraction, col))) for col in zip(*rows, strict=True))
    require(result == (0x413AAAAB, 0x41955555), "two columns of float32 samples")
    scale = Fraction(1, 1 << (15-13))
    signed = ((-8, 4), (0, -12))
    result = tuple(reduce_column(tuple(rounded(s*scale) for s in col))
                   for col in zip(*signed, strict=True))
    require(result == (0x40000000, 0x40A00000), "signed input, float32 output")
    tiny = tuple(map(as_fraction, (0x3C343958, 0x3D8F5C29)))
    require(reduce_column(tiny) == 0x3B248733
            and reduce_column(tiny, fused=False) == 0x3B248734, "fused reduction rounding")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(pc):
        p = pc-XIP
        i = next(md.disasm(data[p:p+4], pc, count=1), None)
        require(i is not None, f"instruction {pc:#x}")
        return i

    for line in OPS.strip().splitlines():
        raw, expected = line.split(maxsplit=1)
        pc = 0x0C000000 + int(raw, 16)
        i = ins(pc)
        require(f"{i.mnemonic} {i.op_str}" == expected, f"{pc:#x}: {expected}")

    require(unpack_from("<I", data, 0x242DDC)[0] == FLASH+0x2073EC, "register-all entry 11")
    require(unpack_from("<3I", data, 0x2073EC) == (0x0202, 0x0C10AB89, 0x2C1BA8AC),
            "MEAN_SQUARE descriptor")
    short_list = unpack_from("<4I", data, 0x24252C)
    require(FLASH+0x2073EC not in short_list, "distinct stock four-entry list")
    for pc, register, p, word in (
        (0x0C108DB0, "r5", 0x0F0E94, 0x200CCE2C),
        (0x0C10AABA, "s14", 0x0F2B84, 0),
        (0x0C10AB28, "s14", 0x0F2B84, 0),
        (0x0C10AB8C, "r2", 0x0F2BE4, 0x0C10AA59),
        (0x0C10ABC6, "r0", 0x0F2BE8, 0x2C1BA890),
        (0x0C10ABCC, "r0", 0x0F2BEC, 0x80000008),
        (0x0C10ABD2, "r0", 0x0F2BF0, 0x2C1BA880),
        (0x0C10ABDC, "r0", 0x0F2BF4, 0x2C1BA708),
    ):
        i = ins(pc)
        o = i.operands[1]
        require(i.mnemonic in ("ldr", "vldr") and i.reg_name(i.operands[0].reg) == register
                and o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC
                and ((pc+4)&~3) + o.mem.disp - XIP == p
                and unpack_from("<I", data, p)[0] == word, f"literal at {pc:#x}")

    for p, label in (
        (0x1A2708, b"invalid input dtype %d\n\0"),
        (0x1A2880, b"invalid dim %d\n\0invalid output dtype %d\n\0"),
        (0x1A28AC, b"MEAN_SQUARE\0"),
    ):
        require(data[p:p+len(label)] == label, f"operator diagnostic/name at {p:#x}")

    previous_end = 0
    for first, last in DATA:
        require(previous_end <= first < last, "disjoint spans")
        previous_end = last
    require(sum(last-first for first,last in DATA) == 113, "typed-byte count")
    synthetic()
    print("OK: MEAN_SQUARE descriptor, both fused per-column means; 6 spans / 113 bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
