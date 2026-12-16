#!/usr/bin/env python3
"""Verify CP6 synthesis scratch initialization and float-to-integer output staging."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC = 0x2C018000, 0x00200B80
DOC = "cp6-synthesis-state.md"
DATA = (
    (0x02D3B4, 0x02D3BC, "llac-synthesis-float-clip-limits", DOC),
    (0x02D3BC, 0x02D3C8, "llac-synthesis-integer-saturation-values", DOC),
    (0x034AC0, 0x034AC4, "llac-synthesis-length-div100-multiplier", DOC),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    t0, t1, d0, d1 = (directory[k] - FLASH for k in (32, 45, 6, 19))
    need((t0, t1, d0, d1) == (0x02D13C, 0x039884, 0x050F24, 0x05A4C8), "slot 6 placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        need(EXEC <= addr < EXEC + t1 - t0, f"CP6 instruction view at {addr:#x}")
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

    def lit(a, op, dest, p, w):
        i = ins(a, op, None)
        need(i.op_str.split(", ")[0] == dest, f"literal load destination at {a:#x}")
        o = i.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"literal load at {a:#x}")
        need(off(((a+4)&~3)+o.mem.disp) == p, f"literal offset at {a:#x}")
        need(unpack_from("<I", image, p)[0] == w, f"literal word at {p:#x}")

    # Length setup and initialized nested workspace object, no target execution.
    for a, op, args in (
        (0x0020837E, "ldr", "r3, [r0, #0x14]"), (0x00208382, "smull", "r1, r2, r2, r3"),
        (0x00208386, "asrs", "r3, r3, #0x1f"), (0x00208388, "rsb", "r3, r3, r2, asr #5"),
        (0x00208390, "movw", 44100), (0x0020839A, "ldr", "r0, [r0, #0x18]"),
        (0x002083A0, "cmp", "r0, r5"), (0x002083A2, "it", "eq"),
        (0x002083A4, "mov", 440), (0x002083A8, "vstr", "s15, [r4, #0x20]"),
        (0x002083AC, "itt", "eq"), (0x002083B0, "str", "r2, [r4, #0x20]"),
        (0x00208462, "asrs", "r3, r3, #1"), (0x00208466, "str", "r3, [r4, #0x20]"),
        (0x00208442, "add", "r0, r5, #0xf70"), (0x0020844C, "ldr", "r1, [r4, #0x20]"),
        (0x0020844E, "bl", 0x00208258), (0x00208288, "asr", "r7, r7, #1"),
        (0x00208316, "mov", "r1, r7"), (0x00208318, "add", "r0, r6, #0xc"),
        (0x00208320, "b", 0x002081E4), (0x002081E8, "ands", "r8, r1, #1"),
        (0x002081EC, "bne", 0x0020823A), (0x002081F0, "mov", "r5, r1"),
        (0x002081F2, "mov", "r7, r0"), (0x002081F4, "str", "r1, [r0]"),
        (0x002081F8, "movs", 17), (0x002081FE, "bl", 0x00208728),
        (0x00208202, "mov", "r4, r0"), (0x00208206, "movs", 255),
        (0x00208208, "mov", "r1, r8"), (0x0020820A, "movs", 100),
        (0x0020820C, "str", "r5, [r0, #4]"), (0x0020820E, "strb", "r3, [r0], #0x10"),
        (0x00208212, "bl", 0x002B028C), (0x00208216, "mov", -1),
        (0x0020821C, "movs", 20), (0x0020821E, "str", "r5, [r4, #0x18]"),
        (0x00208220, "str", "r3, [r4, #0x1c]"), (0x00208222, "bl", 0x00208728),
        (0x00208226, "str", "r0, [r4, #0x10]"), (0x00208228, "str", "r4, [r7, #4]"),
        (0x00208728, "ldr", "r0, [r0, r1, lsl #2]"),
        (0x00201048, "bl", 0x00200B84), (0x00200B88, "movs", 0),
        (0x00200B9C, "ldr", "r3, [r4, #0xf80]"), (0x00200BA2, "ldr", "sl, [r3, #0x10]"),
        (0x00200BA6, "ldr", "r2, [r0, #0x20]"), (0x00200BAA, "lsls", "r2, r2, #2"),
        (0x00200BAC, "mov", "r1, r7"), (0x00200BAE, "mov", "r0, sl"),
        (0x00200BD0, "bl", 0x002B028C), (0x00200BF0, "add", "r3, r4, #0x7f0"),
        (0x00200BF4, "str", "r3, [sp]"), (0x00200BF8, "add", "r3, r4, #0xbb0"),
        (0x00200C00, "bl", 0x002064D0), (0x002064DA, "ldrd", "sl, r0, [sp, #0x30]"),
        (0x002064E4, "mov", "sb, r3"),
        (0x00206500, "mov", "r7, sl"), (0x00206502, "mov", "r5, sb"),
        (0x0020651E, "vldr", "s15, [r5]"), (0x0020652A, "vstr", "s15, [r7]"),
        (0x00206766, "mov", "r7, sl"), (0x00206768, "mov", "r5, sb"),
        (0x00206784, "vldr", "s15, [r5]"), (0x00206790, "vstr", "s15, [r7]"),
    ):
        ins(a, op, args)
    lit(0x0020837C, "ldr", "r2", 0x034AC0, 0x51EB851F)
    for full, n in ((440, 220),(480, 240)):
        need((full>>1) == n and tuple(4*i+j for i in range(0,n,4) for j in (0,4,8,12)) ==
             tuple(range(0,4*n,4)), "four-lane output and 4N scratch extent")
    need(((48000*0x51EB851F)>>37) == 480, "48000 length without override")

    for a,b,dest,p,w in (
        (0x00200C16,"vldr","s14",0x02D3B4,0x46FFFE00), (0x00200D1A,"vldr","s14",0x02D3B4,0x46FFFE00),
        (0x00200C1A,"vldr","s13",0x02D3B8,0xC7000000), (0x00200D1E,"vldr","s13",0x02D3B8,0xC7000000),
        (0x00200C1E,"ldr","r0",0x02D3BC,32767*256), (0x00200C20,"ldr","r6",0x02D3C0,(-32768*256)&0xFFFFFFFF),
        (0x00200D22,"ldr","r5",0x02D3C4,(-32768)&0xFFFFFFFF),
    ):
        lit(a,b,dest,p,w)
    need(image[0x02D3B4:0x02D3BC] == pack("<2f", 32767, -32768), "floating clip thresholds")
    for a, op, args in (
        (0x00200C04, "ldr", "r3, [sp, #0xd0]"), (0x00200C06, "cmp", 16),
        (0x00200C08, "beq", 0x00200D10), (0x00200C0C, "ldr", "r5, [r5, #0x20]"),
        (0x00200C12, "ldr", "r3, [sp, #0x50]"), (0x00200C22, "add", "r4, r4, #0x800"),
        (0x00200C26, "adds", 16), (0x00200CCA, "vldr", "s15, [r4, #-0x10]"),
        (0x00200CCE, "vcmpe", "s15, s14"), (0x00200CD6, "ble", 0x00200C2A),
        (0x00200CD8, "mov", "r2, r0"), (0x00200C2A, "vcmpe", "s15, s13"),
        (0x00200C32, "bmi", 0x00200CE8), (0x00200CE8, "mov", "r2, r6"),
        (0x00200CB8, "adds", 4), (0x00200CC8, "ble", 0x00200CF8),
        (0x00200CC0, "add", "r4, r4, #0x10"), (0x00200CC4, "add", "r3, r3, #0x10"),
        (0x00200D10, "ldr", "r0, [r5, #0x20]"), (0x00200D16, "ldr", "r3, [sp, #0x50]"),
        (0x00200D24, "adds", 16), (0x00200D26, "add", "r4, r4, #0x800"),
        (0x00200DBC, "vldr", "s15, [r4, #-0x10]"), (0x00200DC0, "vcmpe", "s15, s14"),
        (0x00200DC8, "ble", 0x00200D2C), (0x00200DCA, "movw", 32767),
        (0x00200D2C, "vcmpe", "s15, s13"), (0x00200D34, "bmi", 0x00200DE6),
        (0x00200DE6, "mov", "r2, r5"), (0x00200DAA, "adds", 4),
        (0x00200DBA, "ble", 0x00200CF8), (0x00200DB2, "add", "r4, r4, #0x10"),
        (0x00200DB6, "add", "r3, r3, #0x10"),
    ):
        ins(a, op, args)
    for i, (q8, s16, a, b) in enumerate(zip(
        (0x00200C38,0x00200C60,0x00200C88,0x00200CB0), (0x00200D36,0x00200D5A,0x00200D7E,0x00200DA2),
        (0x00200C40,0x00200C68,0x00200C90,0x00200CBC), (0x00200D3E,0x00200D62,0x00200D86,0x00200DAE),
    )):
        need(ins(q8,"vcvt","s12, s12, #8").mnemonic == "vcvt.s32.f32", "8 fractional-bit conversion")
        need(ins(s16,"vcvt","s15, s15").mnemonic == "vcvt.s32.f32", "integer conversion")
        for p in (a,b):
            ins(p,"str",f"r2, [r3, #-0x{16-4*i:x}]")
    need(all(t0<=a<b<=t1 for a,b,_,_ in DATA) and all(DATA[i - 1][1] <= DATA[i][0] for i in range(1, len(DATA))) and
         sum(b-a for a,b,_,_ in DATA)==24, "three disjoint CP text annotations")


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
        print("OK: CP6 synthesis workspace and integer staging, 3 disjoint text spans / 24 bytes")


if __name__ == "__main__":
    main()
