#!/usr/bin/env python3
"""Verify CP8 group smoothing and approximate exponential literal operands."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC, LOAD = 0x2C018000, 0x00200B80, 0x20010300
DOC = "cp8-fixed-point-detail.md"
DATA = (
    (0x03D328, 0x03D330, "cp8-adaptive-floor-and-step-pointer", DOC),
    (0x03E0A4, 0x03E0A8, "cp8-gain-2048-scale", DOC),
    (0x041E18, 0x041E3C, "cp8-rational-exp2-literals", DOC),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    t0, t1, d0, d1 = (directory[k] - FLASH for k in (34, 47, 8, 21))
    need((t0, t1, d0, d1) == (0x039888, 0x042168, 0x05A4CC, 0x05BC60), "slot 8 placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        need(EXEC <= addr < EXEC + t1 - t0, f"CP8 instruction view at {addr:#x}")
        return t0 + addr - EXEC

    def ins(addr, mnemonic, args):
        p = off(addr)
        i = next(md.disasm(image[p:p+4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args, f"immediate at {addr:#x}: {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operand {i.op_str} != {args}")
        return i

    def literal_offset(a, op):
        o = ins(a, op, None).operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"literal load at {a:#x}")
        return off(((a+4)&~3)+o.mem.disp)

    def lit(a, op, p, w):
        need(literal_offset(a, op) == p, f"literal offset at {a:#x}")
        need(unpack_from("<I", image, p)[0] == w, f"literal word at {p:#x}")

    for a, op, args in (
        (0x00204CDC, "ldr", "r3, [fp, #0x9a0]"), (0x00204CE0, "bl", 0x002044F8),
        (0x002044FC, "movs", 0), (0x00204512, "str", "r4, [sp, #4]"), (0x0020452E, "ldr", "r7, [sl, r2, lsl #2]"),
        (0x00204538, "rsbs", "r7, r7, #0"), (0x0020453A, "add", "r4, r7"),
        (0x0020453E, "str", "r4, [lr, #4]!"), (0x0020458C, "ldr", "r3, [r6, #4]"), (0x0020458E, "rsbs", "r4, r4, #0"),
        (0x00204590, "smull", "r4, r3, r4, r3"),
        (0x00204594, "lsrs", "r4, r4, #0x1f"), (0x00204596, "orr", "r4, r4, r3, lsl #1"),
        (0x0020459C, "ldr", "r3, [ip, #4]!"), (0x002045A2, "add", "r3, r4"),
        (0x002045A6, "str", "r3, [ip]"), (0x002045B0, "bl", 0x0020922C),
        (0x002045C6, "cmp", 1024), (0x002045CA, "it", "ge"), (0x002045CC, "mov", 1024),
        (0x002045D0, "cmp", "r2, r1"), (0x002045D2, "it", "lt"), (0x002045D4, "mov", "r2, r1"),
        (0x002045D6, "str", "r2, [r5]"), (0x00205848, "ldr", "r2, [fp, #0x9a0]"),
        (0x00205858, "bl", 0x00204628),
    ):
        ins(a, op, args)
    need(d0 <= 0x05A768 < 0x05A868 <= d1, "previously typed step-table span")
    need(all(literal_offset(a, "ldr") == 0x03D324 for a in (0x00204502, 0x002045DE)),
         "adjacent untyped literal boundary")
    lit(0x002045BC, "ldr", 0x03D328, (-2560) & 0xFFFFFFFF)
    lit(0x00204524, "ldr", 0x03D32C, LOAD+0x05A768-d0)

    for a, op, args in (
        (0x0020922E, "ldr", "r3, [r1]"), (0x00209230, "str", "r3, [r2]"),
        (0x00209232, "ldr", "r4, [r1, #4]"), (0x00209236, "ldrd", "r4, r5, [r1, #8]"),
        (0x0020923E, "adds", "r4, r3, #2"), (0x00209240, "asrs", "r4, r4, #2"),
        (0x00209242, "str", "r4, [r2, #4]"), (0x00209248, "ble", 0x002092A0),
        (0x0020924E, "subs", "r5, r1, #4"), (0x00209252, "ldr", "r4, [r5, #0x14]"),
        (0x00209254, "ldr", "lr, [r5, #4]!"), (0x0020925A, "sub", "r4, r4, lr"),
        (0x0020925E, "add", "r3, r4"), (0x00209260, "adds", "r4, r3, #2"),
        (0x00209262, "asrs", "r4, r4, #2"), (0x00209264, "str", "r4, [r6, #4]!"),
        (0x0020926E, "sub", "lr, r4, #2"), (0x00209274, "bgt", 0x00209252),
        (0x0020927E, "add", "r4, r0, #8"), (0x00209286, "adds", 12),
        (0x00209288, "ldr", "r5, [r7]"), (0x0020928A, "subs", "r3, r3, r5"),
        (0x0020928C, "ldr", "r5, [r1, r4]"), (0x00209290, "smull", "r3, r1, r3, r1"),
        (0x00209294, "lsrs", "r3, r3, #0x1f"), (0x00209296, "orr", "r3, r3, r1, lsl #1"),
        (0x0020929A, "str", "r3, [r2, r4]"), (0x0020929C, "str", "r5, [r2, r0]"),
        (0x002092A0, "mov", "r7, r1"), (0x002092A2, "movs", 12), (0x002092A4, "movs", 8),
    ):
        ins(a, op, args)
    # Reuse the previously typed third-scale coefficient; do not annotate it again.
    lit(0x0020928E, "ldr", 0x041FB0, 0x2AAAAAAA)

    words = (0,0xC2FC0000,0x008000A7,0x007FFFF0,0x42F28C51,0x409AF5F8,0x41DDD2FE,0x3FBEBC8D,0x4B000000)
    readers = (0x00209098,0x0020909C,0x002090A4,0x002090AC,0x002090CE,0x002090DE,0x002090E6,0x002090F2,0x002090FA)
    for i, (a, w) in enumerate(zip(readers, words)):
        lit(a, "vldr", 0x041E18+4*i, w)
    need(pack("<f", -126) == image[0x041E1C:0x041E20] and
         pack("<f", 2**23) == image[0x041E38:0x041E3C], "threshold and bit scale")
    lit(0x002051EC, "vldr", 0x03E0A4, 0x45000000)
    for a, op, args in (
        (0x00205BE2, "vldr", "s0, [r3]"), (0x00205BE6, "bl", 0x00208D5C),
        (0x00205BEA, "bl", 0x00209098), (0x00205BEE, "vmov", "s16, s0"),
        (0x00205BF2, "b", 0x002051E8), (0x002051E8, "vstr", "s16, [r6]"),
        (0x002051F0, "vmul", "s15, s16, s15"),
        (0x002090A0, "vcmpe", "s0, s12"), (0x002090A8, "vmrs", "apsr_nzcv, fpscr"),
        (0x002090B0, "vmov", "s14, #1.000000e+00"), (0x002090B4, "vcmpe", "s0, s13"),
        (0x002090B8, "it", "pl"), (0x002090BA, "vmov", "s15, s11"), (0x002090BE, "it", "pl"), (0x002090C0, "vmov", "s14, s12"),
        (0x002090C4, "vmrs", "apsr_nzcv, fpscr"), (0x002090C8, "bmi", 0x0020910A),
        (0x002090CA, "vcvt", "s11, s0"), (0x002090D2, "vcvt", "s11, s11"),
        (0x002090D6, "vadd", "s13, s0, s15"), (0x002090DA, "vsub", "s0, s0, s11"),
        (0x002090E2, "vadd", "s0, s0, s14"), (0x002090EA, "vsub", "s14, s12, s0"),
        (0x002090EE, "vdiv", "s15, s8, s14"), (0x002090F6, "vadd", "s15, s15, s13"),
        (0x002090FE, "vfms", "s15, s0, s9"), (0x00209102, "vmul", "s15, s15, s10"),
        (0x00209106, "vcvt", "s15, s15"), (0x0020910A, "vmov", "s0, s15"),
        (0x0020910E, "bx", "lr"),
    ):
        ins(a, op, args)
    need(ins(0x002090CA, "vcvt", None).mnemonic == "vcvt.s32.f32" and
         ins(0x00209106, "vcvt", None).mnemonic == "vcvt.u32.f32", "signed exponent / unsigned output types")
    need(all(t0<=a<b<=t1 for a,b,_,_ in DATA) and all(x[1]<=y[0] for x,y in zip(DATA,DATA[1:])) and
         sum(b-a for a,b,_,_ in DATA)==48, "three disjoint CP text annotations")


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
        print("OK: CP8 fixed-point groups and rational exponential, 3 disjoint text spans / 48 bytes")


if __name__ == "__main__":
    main()
