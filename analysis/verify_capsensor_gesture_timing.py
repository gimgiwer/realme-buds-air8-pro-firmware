#!/usr/bin/env python3
"""Verify the local capacitive gesture timing gates and three-lane finalizer."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
CONFIG = 0x2C21F4D0
LANE_CODES = 0x20102974
SCALE = 0x200CD9B6
BASELINE_FLAGS = 0x200CD9BC
BRANCH_TABLE = 0x0C10D3C2
DEFAULT = 0x0C10D514

LITERALS = (
    (0x0C10B912, 0x0C10B9A4, LANE_CODES),
    (0x0C10B926, 0x0C10B9A8, SCALE),
    (0x0C10B960, 0x0C10B9A8, SCALE),
    (0x0C10B984, 0x0C10B9A8, SCALE),
    (0x0C10B934, 0x0C10B9AC, CONFIG),
    (0x0C10B96E, 0x0C10B9AC, CONFIG),
    (0x0C10B992, 0x0C10B9AC, CONFIG),
    (0x0C10B940, 0x0C10B9B0, 0x20102B0C),
    (0x0C10B942, 0x0C10B9B4, BASELINE_FLAGS),
    (0x0C10D5EA, 0x0C10D814, CONFIG),
    (0x0C10D686, 0x0C10D814, CONFIG),
    (0x0C10D620, 0x0C10D818, SCALE),
    (0x0C10D726, 0x0C10D818, SCALE),
    (0x0C10D64C, 0x0C10D81C, 0x201029F6),
    (0x0C10D65E, 0x0C10D820, BASELINE_FLAGS),
    (0x0C10D662, 0x0C10D824, 0x201029F5),
    (0x0C10D750, 0x0C10D824, 0x201029F5),
    (0x0C10D8C8, 0x0C10DB44, SCALE),
    (0x0C10D954, 0x0C10DB44, SCALE),
    (0x0C10D9DE, 0x0C10DB44, SCALE),
    (0x0C10DB02, 0x0C10DB44, SCALE),
    (0x0C10D8D0, 0x0C10DB48, CONFIG),
    (0x0C10D95C, 0x0C10DB48, CONFIG),
    (0x0C10D9E6, 0x0C10DB48, CONFIG),
    (0x0C10DB0A, 0x0C10DB48, CONFIG),
    (0x0C10DB90, 0x0C10DC9C, SCALE),
    (0x0C10DC06, 0x0C10DCA0, 0x20102F54),
)

OPS = """
0c10b76e movs r0, #0x19
0c10b774 vmov.f32 s0, #1.700000e+01
0c10b914 ldrb r3, [r2]
0c10b916 ldrb.w ip, [r2, #2]
0c10b91a cmp r3, ip
0c10b91c bhs #0xc10b958
0c10b91e ldrb.w lr, [r2, #4]
0c10b922 cmp ip, lr
0c10b924 blo #0xc10b99e
0c10b928 ldr r3, [r1, #8]
0c10b92a ldr r0, [r0, #8]
0c10b92c ldrh r1, [r4]
0c10b92e subs r3, r3, r0
0c10b930 mul r3, r1, r3
0c10b936 ldrh r1, [r1, #0x10]
0c10b938 cmp r3, r1
0c10b93a blt #0xc10b976
0c10b93c mov r3, ip
0c10b93e movs r1, #0
0c10b944 str r1, [r0]
0c10b946 str r1, [r0, #4]
0c10b948 str r1, [r0, #8]
0c10b94a strb r1, [r2]
0c10b94c strb r1, [r2, #2]
0c10b94e strh r1, [r4]
0c10b950 strb r1, [r4, #2]
0c10b952 strb r1, [r2, #4]
0c10b954 mov r0, r3
0c10b958 ldrb.w lr, [r2, #4]
0c10b95c cmp r3, lr
0c10b95e blo #0xc10b97c
0c10b962 ldr r4, [r0]
0c10b964 ldr r1, [r1]
0c10b966 ldrh r0, [r5]
0c10b968 subs r1, r1, r4
0c10b96a mul r1, r0, r1
0c10b970 ldrh r0, [r0, #0x10]
0c10b972 cmp r1, r0
0c10b974 bge #0xc10b93e
0c10b976 movs r3, #0
0c10b978 mov r0, r3
0c10b97c cmp r3, ip
0c10b97e beq #0xc10b91e
0c10b980 cmp ip, lr
0c10b982 bhi #0xc10b976
0c10b986 ldr r3, [r1, #0x10]
0c10b988 ldr r0, [r0, #0x10]
0c10b98a ldrh r1, [r4]
0c10b98c subs r3, r3, r0
0c10b98e mul r3, r1, r3
0c10b994 ldrh r1, [r1, #0x10]
0c10b996 cmp r3, r1
0c10b998 blt #0xc10b976
0c10b99a mov r3, lr
0c10b99c b #0xc10b93e
0c10b99e cmp r3, lr
0c10b9a0 bhi #0xc10b976
0c10b9a2 b #0xc10b984
0c10d234 cmp r7, #1
0c10d238 beq.w #0xc10d686
0c10d23c cmp r7, #2
0c10d23e beq.w #0xc10d5ea
0c10d24c strb.w ip, [fp]
0c10d3b4 ldrb.w r4, [r1, r2, lsl #1]
0c10d3b8 cmp r4, #0x2a
0c10d3ba bhi.w #0xc10d514
0c10d3be tbh [pc, r4, lsl #1]
0c10d5ec ldr r0, [r5, #4]
0c10d600 bgt.w #0xc10d84c
0c10d612 ldr.w r7, [r0, r2, lsl #3]
0c10d626 ldrh.w ip, [r4]
0c10d62a ldr.w r4, [r3, lr, lsl #3]
0c10d62e subs r4, r7, r4
0c10d630 mul r4, ip, r4
0c10d634 ldrh.w ip, [r5, #0x1a]
0c10d638 ldrh r5, [r5, #0x18]
0c10d63a sub.w r5, ip, r5
0c10d642 cmp r4, r5
0c10d644 strb.w sb, [ip, r2]
0c10d648 blt.w #0xc10d248
0c10d64e ldrb r4, [r5]
0c10d652 bne.w #0xc10da94
0c10d65a strb.w ip, [r5]
0c10d660 strb r4, [r5, r2]
0c10d664 strb.w ip, [r4]
0c10d668 ldrb.w r4, [r1, r2, lsl #1]
0c10d66c cmp r4, #8
0c10d66e beq.w #0xc10dc7c
0c10d672 cmp r4, #9
0c10d674 beq.w #0xc10dc82
0c10d678 cmp r4, #0xa
0c10d67a ite eq
0c10d67c mov.w ip, #0x2e
0c10d680 mov.w ip, #7
0c10d68e ldr.w r4, [r8, #4]
0c10d71c ldr.w r4, [sl, lr, lsl #3]
0c10d728 ldrh.w r7, [r8, #0x18]
0c10d72c ldrh.w ip, [r0]
0c10d730 ldr.w r0, [r3, lr, lsl #3]
0c10d734 subs r0, r4, r0
0c10d736 mul ip, ip, r0
0c10d73a cmp ip, r7
0c10d73c blt.w #0xc10d248
0c10d744 strb r4, [r0, r2]
0c10d746 ldrb.w r0, [r1, r2, lsl #1]
0c10d74a cmp r0, #8
0c10d74c beq.w #0xc10db22
0c10d752 ldrb r0, [r0]
0c10d754 cmp r0, r4
0c10d756 ite ne
0c10d758 mov ip, r4
0c10d75a mov.w ip, #6
0c10d762 strb r2, [r0]
0c10d768 strb r0, [r7, #1]
0c10d770 str.w r0, [sb, #4]
0c10d774 b #0xc10d24c
0c10d8c8 ldr r0, [pc, #0x278]
0c10d8d2 ldrh r0, [r0, #0x16]
0c10d8d4 cmp r0, r2
0c10d8d6 bgt.w #0xc10d512
0c10d8da ldrb r2, [r1, #1]
0c10d8dc ldrb r0, [r1, #3]
0c10d8de ldrb r1, [r1, #5]
0c10d8e0 orrs r2, r0
0c10d8e2 orrs r2, r1
0c10d8e4 bne.w #0xc10db18
0c10d8ec add sp, #0xc
0c10d8ee pop.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c10d8f2 b.w #0xc10b910
0c10d8f6 ldrb.w r4, [fp]
0c10d8fa cmp r4, #1
0c10d8fc beq #0xc10d8ac
0c10d8fe cmp r4, #4
0c10d900 beq #0xc10d8ac
0c10d902 cmp r4, #8
0c10d904 bne.w #0xc10dc1c
0c10d908 movs r6, #0x2a
0c10d90a b #0xc10da0c
0c10d954 ldr r0, [pc, #0x1ec]
0c10d95e ldrh r0, [r0, #0x10]
0c10d960 cmp r0, r2
0c10d962 ble #0xc10d8da
0c10d968 ldrb.w r0, [fp]
0c10d96c cmp r0, #8
0c10d96e bne.w #0xc10d514
0c10d984 strb.w r0, [r1, r2, lsl #1]
0c10d988 movs r0, #4
0c10d998 cmp r4, #8
0c10d99a bne.w #0xc10dc1c
0c10d99e movs r6, #0xc
0c10d9a0 b #0xc10da0c
0c10d9de ldr r0, [pc, #0x164]
0c10d9e8 ldrh r0, [r0, #0x14]
0c10d9ea cmp r0, r2
0c10d9ec ble.w #0xc10d8da
0c10da04 cmp r4, #8
0c10da06 bne.w #0xc10dc1c
0c10da0a movs r6, #0x29
0c10da0c movs r0, #4
0c10da14 strb.w r6, [r1, r2, lsl #1]
0c10daa2 cmp r4, #8
0c10daa4 bne.w #0xc10dc4a
0c10daa8 movs r6, #0xb
0c10daaa b #0xc10da0c
0c10daac cmp r4, #8
0c10daae bne.w #0xc10dc2a
0c10dab2 movs r6, #9
0c10dab4 b #0xc10da0c
0c10dab6 cmp r4, #8
0c10dab8 bne.w #0xc10dc6a
0c10dabc movs r6, #0xa
0c10dabe b #0xc10da0c
0c10dac0 cmp r4, #8
0c10dac2 bne.w #0xc10dc1c
0c10dad4 movs r0, #4
0c10dada b #0xc10d514
0c10db02 ldr r0, [pc, #0x40]
0c10db0c ldrh r0, [r0, #0x12]
0c10db0e cmp r0, r2
0c10db10 ble.w #0xc10d8da
0c10db22 mov.w ip, #0x2b
0c10db26 b #0xc10d75e
0c10db96 ldrh.w ip, [r0]
0c10db9a ldr.w r0, [r3, lr, lsl #3]
0c10db9e subs r0, r5, r0
0c10dba0 mul sb, ip, r0
0c10dbd8 ldrb.w r0, [r1, r2, lsl #1]
0c10dbdc cmp r0, #7
0c10dbde ldrh.w r0, [r8, #0xc]
0c10dbe2 ite hi
0c10dbe4 mov.w ip, #0
0c10dbe8 ldrh.w ip, [r8, #0xe]
0c10dbec cmp sb, r0
0c10dbee bge #0xc10dc44
0c10dbf0 cmp sb, ip
0c10dbf2 ite le
0c10dbf4 mov.w ip, #4
0c10dbf8 mov.w ip, #8
0c10dc0c ldrb r0, [r0]
0c10dc10 cmp r0, #0
0c10dc12 it ne
0c10dc14 mov.w ip, #0
0c10dc18 b.w #0xc10d24c
0c10dc44 mov.w ip, #4
0c10dc48 b #0xc10dbfc
0c10dcb8 str r5, [sp, #0xc]
0c10de24 bl #0xc10d1c0
0c10de28 cbnz r0, #0xc10de5a
0c10de3a ldrd r1, r2, [sp, #0xc]
0c10de42 strb r1, [r2, #4]
0c10de62 ldr.w pc, [r2, r3, lsl #2]
0c10df38 str r0, [sp, #0xc]
0c10df3a b #0xc10de2a
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def offset(va):
    return va-XIP


def ins_at(md, image, va):
    p = offset(va)
    return next(md.disasm(image[p:p+4], va, count=1))


def provisional_release(scaled, saved, lower, upper, suppressed=False):
    return 0 if suppressed else (8 if (0 if saved > 7 else lower) < scaled < upper else 4)


def finalizer(codes, deltas, scale, limit):
    winner = max(range(3), key=lambda k: (codes[k], -k))
    ready = deltas[winner]*scale >= limit
    return (codes[winner], True) if ready else (0, False)


def fixture(rel_max, rel_min, quiet, first, held, final, scale):
    assert (rel_max, rel_min, quiet, first, held, final, scale) == (450, 20, 400, 1600, 5000, 3400, 25)
    for saved, time, suppressed, expected in (
        (0, 20, False, 4), (0, 21, False, 8), (0, 450, False, 4),
        (8, 0, False, 4), (8, 20, False, 8), (8, 20, True, 0),
    ):
        assert provisional_release(time, saved, rel_min, rel_max, suppressed) == expected
    assert scale*63 < first <= scale*64
    assert scale*135 < final <= scale*136
    assert finalizer((8, 9, 9), (50, 15, 20), scale, quiet) == (0, False)
    assert finalizer((8, 9, 9), (50, 16, 20), scale, quiet) == (9, True)
    assert finalizer((8, 8, 8), (16, 15, 14), scale, quiet) == (8, True)


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        ins = ins_at(md, image, int(p, 16))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = ins_at(md, image, va)
        op = ins.operands[1]
        must(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+op.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, offset(literal))[0] == expected, f"word at {literal:#x}")

    base = CONFIG-FLASH
    hi, lo, *quiet, hold, total = unpack_from("<8H", image, base+12)
    must(quiet == [400]*4, "four distinct elapsed-limit halfwords")
    scale = unpack_from("<H", image, 0x24393A)[0]
    fixture(hi, lo, quiet[0], hold, total, total-hold, scale)

    table = unpack_from("<43H", image, offset(BRANCH_TABLE))
    destinations = [BRANCH_TABLE+2*x for x in table]
    expected = [DEFAULT]*43
    for i, t in (
        (0, 0x0C10D968), (8, 0x0C10D90C), (9, 0x0C10D4FA),
        (10, 0x0C10D9A2), (11, 0x0C10D98C), (12, 0x0C10D9F4),
        (41, 0x0C10D8F6), (42, 0x0C10D89E),
    ):
        expected[i] = t
    must(destinations == expected, "full 43-entry local dispatch table")
    must(offset(BRANCH_TABLE)+2*len(table) == 0x0F5418, "exact table end")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"capsensor gesture timing verification failed: {error}\n")
    print("ok: local gesture timing gates, 43 branch entries and three-lane finalizer")


if __name__ == "__main__":
    main()
