#!/usr/bin/env python3
"""Verify CP8 output rounding, saturation and context fill without firmware execution."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC, LOAD = 0x2C018000, 0x00200B80, 0x20010300
DOC = "cp8-local-audio-math.md"
DATA = (
    (0x03D760, 0x03D768, "cp8-initial-context-zero-pair", DOC),
    (0x03D768, 0x03D76C, "cp8-synthesis-count-div10000-multiplier", DOC),
    (0x03D76C, 0x03D770, "cp8-synthesis-count-log2-pointer", DOC),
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

    def lit(a, op, dest, p, fmt, value):
        i = ins(a, op, None)
        need(i.op_str.split(", ")[0] == dest, f"literal load destination at {a:#x}")
        o = i.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"literal load at {a:#x}")
        need(off(((a+4)&~3)+o.mem.disp) == p, f"literal offset at {a:#x}")
        need(unpack_from(fmt, image, p)[0] == value, f"literal value at {p:#x}")

    # Word-aligned context fill: d7 holds eight zeros. Independently count
    # the prefix, two-word loop and tail in both alignment layouts.
    for a, op, args in (
        (0x00205E8C, "bl", 0x002047A8), (0x002047B8, "mov", "r7, r3"),
        (0x002047FA, "bic", "r3, r7, #8"), (0x002047FE, "cmp", 16),
        (0x00204800, "beq", 0x0020480E), (0x0020480E, "movs", 5), (0x00204812, "bl", 0x00208C70),
        (0x00204816, "lsls", "r3, r0, #0x1d"), (0x00204818, "it", "mi"),
        (0x0020481A, "movs", "r3, #0"), (0x0020481C, "mov", "r4, r0"),
        (0x0020481E, "it", "mi"), (0x00204820, "movs", "r2, #1"),
        (0x00204826, "ubfx", "r1, r0, #2, #1"), (0x0020482A, "it", "mi"),
        (0x0020482C, "str", "r3, [r0]"), (0x0020482E, "rsb", "r0, r1, #0x314"),
        (0x00204832, "it", "pl"), (0x00204834, "mov", "r2, r1"), (0x00204836, "lsrs", "r3, r0, #1"),
        (0x00204838, "add", "r1, r4, r1, lsl #2"), (0x0020483C, "add", "r3, r1, r3, lsl #3"),
        (0x00204840, "vstmia", "r1!, {d7}"), (0x00204844, "cmp", "r3, r1"),
        (0x00204846, "bne", 0x00204840), (0x00204848, "bic", "r3, r0, #1"),
        (0x0020484C, "cmp", "r0, r3"), (0x0020484E, "add", "r2, r3"),
        (0x00204850, "it", "ne"), (0x00204852, "movs", "r3, #0"), (0x00204858, "it", "ne"),
        (0x0020485A, "str", "r3, [r4, r2, lsl #2]"),
    ):
        ins(a, op, args)
    lit(0x00204822, "vldr", "d7", 0x03D760, "<Q", 0)
    for prefix in (0,1):
        words = 0x314-prefix
        tail = words & 1
        bulk = tuple(prefix+2*i+j for i in range(words//2) for j in (0,1))
        covered = tuple(range(prefix)) + bulk + tuple(range(prefix + words-tail, 0x314))
        need(covered == tuple(range(0x314)) and len(covered)*4==3152,"bulk fill footprint")

    # Format-dependent bias, signed limits, length arithmetic, synthesis count.
    for a, op, args in (
        (0x00204908, "movs", "r0, #1"), (0x0020490A, "movw", 44100),
        (0x0020490E, "rsb", "lr, r7, #0x1e"), (0x00204914, "subs", "r3, r7, #1"),
        (0x00204916, "lsl", "r3, r0, r3"), (0x0020491A, "lsl", "r0, r0, lr"),
        (0x0020491E, "strd", "r7, sl, [r4, #0x14]"), (0x00204922, "str", "r0, [r4, #0x9b0]"),
        (0x00204926, "rsb", "r7, r7, #0x1f"), (0x0020492A, "subs", "r0, r3, #1"),
        (0x0020492C, "cmp", "r6, ip"), (0x0020492E, "rsb", "r3, r3, #0"),
        (0x00204938, "str", "r7, [r4, #0x9ac]"), (0x0020493C, "str", "r0, [r4, #0x1c]"),
        (0x0020493E, "str", "r3, [r4, #0x20]"), (0x00204940, "beq", 0x00204A2C),
        (0x00204952, "mul", "r6, r8, r6"), (0x0020495A, "smull", "r2, r3, r3, r6"),
        (0x0020495E, "asrs", "r6, r6, #0x1f"), (0x00204960, "rsb", "r3, r6, r3, asr #12"),
        (0x00204964, "str", "r3, [r4, #0x24]"), (0x00204A2C, "movw", 48000),
        (0x00204A30, "b", 0x00204952), (0x00204A34, "ldrb", "r3, [r2, r3]"),
        (0x002049AA, "ldr", "r3, [r4, #0x24]"), (0x002049AE, "lsl", "r8, r3, #1"),
        (0x002049F6, "mov", "r1, r8"), (0x002049FE, "bl", 0x00207040),
    ):
        ins(a, op, args)
    divisor = 0x68DB8BAD
    for a,r in ((0x00204946,"r2"),(0x00204956,"r3")):
        lit(a,"ldr",r,0x03D768,"<I",divisor)
    for a in (0x00204972,0x00204A32,0x00204A44):
        lit(a,"ldr","r2",0x03D76C,"<I",LOAD+0x05A868-d0)
    for f,k in ((48000,50),(96000,50),(192000,50)):
        need((divisor*f*k)>>44 == f*k//10000, "sample-count multiply/shift arithmetic")
    need(tuple((31-b,1<<(30-b),-(1<<(b-1)),(1<<(b-1))-1) for b in (16,24)) ==
         ((15,16384,-32768,32767),(7,64,-8388608,8388607)), "format conversion constants")

    # Normal synthesis link, four-word body, and one-to-three-word tail.
    for a, op, args in (
        (0x002058C6, "movs", "r2, #1"), (0x002058C8, "ldr", "r1, [sp, #0x34]"),
        (0x002058CA, "ldr", "r0, [fp, #0x180]"), (0x002058CE, "ldr", "r5, [fp, #0x9ac]"),
        (0x002058D2, "ldr", "r4, [fp, #0x9b0]"), (0x002058D6, "bl", 0x002073A0),
        (0x002058DA, "ldr", "r3, [fp, #0x24]"), (0x002058DE, "ldr", "r2, [fp, #0x1c]"),
        (0x002058E2, "bic", "r7, r3, #3"), (0x002058E8, "ldr", "r6, [fp, #0x20]"),
        (0x002058EC, "and", "ip, r3, #3"),
        (0x00205948, "ldr", "r3, [r0, #-0x10]"), (0x0020594C, "add", "r3, r4"),
        (0x0020594E, "asrs", "r3, r5"), (0x00205950, "cmp", "r2, r3"),
        (0x00205952, "blt", 0x00205904), (0x00205954, "cmp", "r6, r3"),
        (0x00205956, "ite", "le"), (0x00205958, "str", "r3, [r1, #-0x10]"),
        (0x0020595C, "str", "r6, [r1, #-0x10]"), (0x00205904, "str", "r2, [r1, #-0x10]"),
        (0x002059B6, "bgt", 0x00205948), (0x002059C8, "cmp", "ip, #0"),
        (0x002059CC, "beq", 0x00204C30), (0x002059D4, "add", "r3, r4"),
        (0x002059D6, "asrs", "r3, r5"), (0x002059DA, "bgt", 0x00205C32),
        (0x002059DE, "cmp", "r3, r6"), (0x002059E0, "it", "lt"), (0x002059E2, "mov", "r3, r6"),
        (0x002059E6, "str", "r3, [r1]"), (0x002059E8, "cmp", "ip, #1"),
        (0x002059F6, "asrs", "r3, r5"), (0x002059F8, "cmp", "r3, r2"),
        (0x002059FA, "bgt", 0x00205C72), (0x002059FE, "cmp", "r3, r6"),
        (0x00205A00, "it", "lt"), (0x00205A02, "mov", "r3, r6"),
        (0x00205A06, "str", "r3, [r1, #4]"), (0x00205C34, "str", "r2, [r3]"),
        (0x00205C74, "str", "r2, [r3, #4]"),
        (0x00205A08, "cmp", "ip, #3"), (0x00205A16, "asr", "r5, r4, r5"),
        (0x00205A1A, "cmp", "r2, r5"), (0x00205A1C, "bge", 0x00205CDE),
        (0x00205A22, "str", "r2, [r3, #8]"), (0x00205CDE, "cmp", "r5, r6"),
        (0x00205CE0, "it", "lt"), (0x00205CE2, "mov", "r5, r6"), (0x00205CE6, "str", "r5, [r3, #8]"),
    ):
        ins(a, op, args)
    for a,d in ((0x0020590E,-12),(0x0020591E,-8),(0x0020592E,-4)):
        ins(a,"asrs","r3, r5")
        ins(a-6,"ldr",f"r3, [r0, #-0x{-d:x}]")
    need(all(t0<=a<b<=t1 for a,b,_,_ in DATA) and all(DATA[i - 1][1] <= DATA[i][0] for i in range(1, len(DATA))) and
         sum(b-a for a,b,_,_ in DATA)==16, "three disjoint CP text annotations")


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
        print("OK: CP8 context fill and PCM rounding/saturation, 3 disjoint text spans / 16 bytes")


if __name__ == "__main__":
    main()
