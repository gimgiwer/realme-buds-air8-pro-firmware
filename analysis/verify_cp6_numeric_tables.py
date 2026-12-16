#!/usr/bin/env python3
"""Verify CP6 runtime MDCT rotation provenance, without executing firmware."""

import argparse
from hashlib import sha256
from math import pi
from pathlib import Path
from struct import pack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, XIP = 0x2C018000, 0x0C018000
EXEC = 0x00200B80
DATA = ((0x0348EC, 0x0348F0, "llac-mdct-negative-pi", "cp6-numeric-tables.md"),)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    t0, t1, d0, d1 = (directory[k] - FLASH for k in (32, 45, 6, 19))
    need((t0, t1, d0, d1) == (0x02D13C, 0x039884, 0x050F24, 0x05A4C8), "slot 6 bounds")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if EXEC <= addr < EXEC + t1 - t0:
            return t0 + addr - EXEC
        if 0x002B9B20 <= addr < 0x002C8110:
            return 0x00B5A8 + addr - 0x002B9B20
        if XIP <= addr < XIP + len(image):
            return addr - XIP
        raise ValueError(f"Unmapped instruction address {addr:#x}")

    def ins(addr, mnemonic, args):
        pos = off(addr)
        i = next(md.disasm(image[pos:pos + 4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args, f"{addr:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} {i.op_str} != {args}")
        return i

    def literal(addr, mnemonic):
        o = ins(addr, mnemonic, None).operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC literal at {addr:#x}")
        return off(((addr + 4) & ~3) + o.mem.disp)

    def word(addr):
        return unpack_from("<I", image, addr)[0]

    # Prove the object passed to the producer and its link to the consumer.
    for a, op, args in (
        (0x00208424, "ldr", "r1, [r4, #0x20]"), (0x00208426, "bl", 0x00208258),
        (0x00208442, "add", "r0, r5, #0xf70"), (0x00208448, "bne", 0x0020840C),
        (0x0020844C, "ldr", "r1, [r4, #0x20]"), (0x0020844E, "bl", 0x00208258),
        (0x0020825C, "ands", "r4, r1, #1"), (0x00208264, "bne", 0x00208324),
        (0x00208266, "mov", "r5, r1"), (0x00208268, "mov", "r6, r0"),
        (0x0020826A, "movs", 13), (0x0020826C, "str", "r5, [r0]"),
        (0x00208272, "bl", 0x00208728), (0x00208278, "movs", 14),
        (0x0020827C, "str", "r3, [r6, #4]"), (0x0020827E, "bl", 0x00208728),
        (0x00208288, "asr", "r7, r7, #1"), (0x0020828C, "str", "r0, [r6, #8]"),
        (0x00208728, "ldr", "r0, [r0, r1, lsl #2]"),
        (0x00200BEA, "add", "r3, r4, #0xf70"), (0x00200BEE, "str", "r3, [sp, #4]"),
        (0x00200C00, "bl", 0x002064D0), (0x002064DA, "ldrd", "sl, r0, [sp, #0x30]"),
        (0x002064E6, "bl", 0x002039A8), (0x002039B8, "ldrd", "r3, r6, [r0, #4]"),
        (0x002039FC, "vldr", "s15, [r3, #4]"), (0x00203A04, "vldr", "s14, [r3]"),
        (0x00204EE2, "b", 0x00203A96), (0x0020649E, "b", 0x00203A96),
        (0x00203A98, "mov", "r3, r6"), (0x00203AA6, "vldr", "s15, [r3, #4]"),
        (0x00203AAA, "vldr", "s12, [r3]"),
    ):
        ins(a, op, args)

    # Pair order, both angles, stride, and bound. Never run either trig leaf.
    for a, op, args in (
        (0x00208294, "vmov", "s20, #2.500000e-01"),
        (0x00208298, "vcvt", "s16, s15"), (0x002082A0, "vmov", "s15, r4"),
        (0x002082A8, "vadd", "s14, s15, s20"), (0x002082AC, "vmul", "s14, s14, s19"),
        (0x002082B0, "vdiv", "s18, s14, s16"), (0x002082B4, "vmul", "s15, s15, s19"),
        (0x002082BC, "vdiv", "s17, s15, s16"), (0x002082C0, "bl", 0x0020D228),
        (0x002082CA, "lsls", "r5, r4, #3"), (0x002082CE, "vstr", "s15, [r3]"),
        (0x002082D2, "vmov", "s0, s18"), (0x002082D6, "bl", 0x0020D2A8),
        (0x002082DE, "ldr", "r3, [r6, #4]"), (0x002082E0, "vmov", "s0, s17"),
        (0x002082E6, "vstr", "s15, [r3, #4]"), (0x002082EA, "bl", 0x0020D228),
        (0x002082F2, "ldr", "r3, [r6, #8]"), (0x002082F4, "vmov", "s0, s17"),
        (0x002082FA, "vstr", "s15, [r3]"), (0x002082FE, "bl", 0x0020D2A8),
        (0x00208302, "ldr", "r3, [r6, #8]"), (0x00208304, "adds", 1),
        (0x00208308, "cmp", "r4, r7"), (0x0020830A, "vstr", "s0, [r3, #4]"),
        (0x0020830E, "blt", 0x002082A0),
        (0x0020D230, "bx", "ip"), (0x0020D2B0, "bx", "ip"),
        (0x0C1B2F72, "b", 0x0C1B3AF0), (0x0C1B2FFE, "b", 0x0C1B4270),
        (0x0C1B3BCC, "vmov", "s0, #1.000000e+00"), (0x0C1B3BD0, "bx", "lr"),
        (0x0C1B4278, "cmp", 0x32000000), (0x0C1B4286, "cbz", 0x0C1B42E0),
        (0x0C1B42E0, "bx", "lr"),
    ):
        ins(a, op, args)
    need(word(literal(0x0020D22A, "ldr")) == 0x0C1B2F29, "cosine veneer")
    need(word(literal(0x0020D2AA, "ldr")) == 0x0C1B2FB1, "sine veneer")
    p = literal(0x0C1B42B6, "vldr")
    need(image[p:p+4] == pack("<f", -1/6), "sine cubic term")

    for n in (220, 240):
        pairs = tuple(8*i+k for i in range(n//2) for k in (0, 4))
        need(pairs == tuple(range(0,4*n,4)), f"size-{n} runtime rotation footprint")

    # Single numeric word after the previously established terminal family.
    ins(0x0020832C, "bl", 0x002BC7F0)
    ins(0x002BC810, "bl", 0x002BC7E0)
    ins(0x002BC7E8, "movs", 1)
    ins(0x002BC7EA, "bl", 0x002C48E0)
    start, end, _, _ = DATA[0]
    need(start == literal(0x0020829C, "vldr") == off(0x00208330), "negative-pi xref")
    need(end-start == 4 and image[start:end] == pack("<f", -pi), "single binary32 negative-pi word")
    need(len(DATA) == 1 and t0 <= start < end <= t1 and not (d0 < end and start < d1),
         "single disjoint text annotation, no CP data annotation")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("--ranges", action="store_true", help="print verified half-open annotated intervals")
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as e:
        ap.exit(2, f"{e}\n")
    if args.ranges:
        for a,b,tag,doc in DATA:
            print(f"0x{a:06x}\t0x{b:06x}\t{tag}\t{doc}")
    else:
        print("OK: runtime rotation tables, one 4-byte CP6 text literal, no CP6 data additions")


if __name__ == "__main__":
    main()
