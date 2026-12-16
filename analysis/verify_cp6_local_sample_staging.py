#!/usr/bin/env python3
"""Verify the ordinary LLAC planar-to-interleaved PCM packing reconstruction."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC = 0x2C018000, 0x00200B80


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    t0,t1 = (directory[k] - FLASH for k in (32,45))
    need((t0,t1) == (0x02D13C,0x039884), "slot 6 text placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        p = t0+addr-EXEC
        need(t0 <= p < t1,f"CP6 instruction view at {addr:#x}")
        return p

    def ins(a,op,args=None):
        p = off(a)
        i = next(md.disasm(image[p:min(p+4,t1)],a,count=1),None)
        need(i and i.mnemonic.split(".")[0] == op,f"{a:#x} {op}")
        if isinstance(args,int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args,f"immediate at {a:#x}: {args:#x}")
        elif args is not None:
            need(i.op_str == args,f"{a:#x} operand {i.op_str} != {args}")
        return i

    def literal(a,reg,v):
        i = ins(a,"ldr")
        o = i.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC literal load at {a:#x}")
        need(i.op_str.split(", ")[0] == reg,f"literal destination at {a:#x}")
        p = off(((a+4)&~3)+o.mem.disp)
        need(unpack_from("<I", image, p)[0] == v,f"literal value at {p:#x}")

    # Input pointers, layout and the selected local format field. The path
    # between the nominal stage call and packer remains outside the proof.
    literal(0x00209A74,"r6",0x2014B464)
    for a,op,args in (
        (0x00208CE6,"bl",0x00209A70),(0x00209A78,"ldr","r4, [r6]"),
        (0x00209A8A,"mov","r8, r0"),(0x00209AAC,"ldrb","r5, [r4]"),
        (0x00209AB0,"cmp",1),(0x00209AB2,"beq",0x00209D90),
        (0x00209D90,"add","sl, r4, #0x1440"),(0x00209D94,"add","sl, sl, #0xc"),
        (0x00209D98,"add","r7, r4, #0x1000"),(0x00209D9C,"mov",1920),
        (0x00209DA0,"movs","r1, #0"),(0x00209DA2,"mov","r0, sl"),
        (0x00209DA4,"bl",0x002B028C),(0x00209DAE,"mov","r1, sl"),
        (0x00209DB0,"bl",0x00208AA4),(0x00209E14,"ldr","r5, [r6]"),
        (0x00209E16,"ldr","r2, [r5, #8]"),(0x00209E18,"ldr","r1, [r7, #0x444]"),
        (0x00209E1C,"cmp",16),(0x00209E1E,"add","r3, sl, r1, lsl #2"),
        (0x00209E22,"lsl","r5, r1, #2"),(0x00209E26,"beq",0x00209EB0),
    ):
        ins(a,op,args)

    # Eight-byte output pairs copy words unchanged; four-byte pairs store low
    # halfwords, with no arithmetic conversion between the load and store.
    for a,op,args in (
        (0x00209E28,"cmp",0),(0x00209E2A,"ble",0x00209E50),
        (0x00209E2C,"subs","r2, r3, #4"),(0x00209E2E,"movs","r3, #0"),
        (0x00209E30,"add","r4, r4, #0x1440"),(0x00209E34,"adds",8),
        (0x00209E36,"add","r5, r8, #4"),(0x00209E3A,"ldr","r0, [r4, #4]!"),
        (0x00209E3E,"str","r0, [r8, r3, lsl #3]"),(0x00209E42,"ldr","r0, [r2, #4]!"),
        (0x00209E46,"str","r0, [r5, r3, lsl #3]"),(0x00209E4A,"adds","r3, #1"),
        (0x00209E4C,"cmp","r1, r3"),(0x00209E4E,"bne",0x00209E3A),(0x00209E50,"lsls","r5, r1, #3"),
        (0x00209EB0,"cmp",0),(0x00209EB2,"ble",0x00209E52),(0x00209EB4,"movs","r2, #0"),
        (0x00209EB6,"add","r4, r4, #0x1440"),(0x00209EBA,"adds",8),
        (0x00209EBC,"subs","r3, #4"),(0x00209EBE,"add","r6, r8, #2"),
        (0x00209EC2,"ldr","r0, [r4, #4]!"),(0x00209EC6,"strh","r0, [r8, r2, lsl #2]"),
        (0x00209ECA,"ldr","r0, [r3, #4]!"),(0x00209ECE,"strh","r0, [r6, r2, lsl #2]"),
        (0x00209ED2,"adds","r2, #1"),(0x00209ED4,"cmp","r1, r2"),
        (0x00209ED6,"bne",0x00209EC2),(0x00209ED8,"b",0x00209E52),
        (0x00209E58,"beq",0x00209AB8),(0x00209E62,"b",0x00209C2E),
        (0x00209C3C,"b",0x00209AB8),(0x00209AC8,"mov","r0, r5"),
    ):
        ins(a,op,args)

    # Independent size and bit-pattern arithmetic, not firmware execution.
    need(0x1440+8+4 == 0x144C and 0x1000+0x444 == 0x1444,"state offset algebra")
    for n in (1,3,7):
        for width in (2,4):
            offsets = [i*2*width+j*width for i in range(n) for j in (0,1)]
            need(offsets == list(range(0,n*2*width,width)),"interleaved output footprint")
    a,b = 0xFFFF8000,0x00007FFF
    need(pack("<HH",a&0xFFFF,b&0xFFFF).hex() == "0080ff7f" and
         pack("<II",a,b).hex() == "0080ffffff7f0000","little-endian truncation versus full words")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("--ranges", action="store_true", help="print the empty annotation manifest")
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError,ValueError) as e:
        ap.exit(2,f"{e}\n")
    if not args.ranges:
        print("OK: exact LLAC planar staging pointers, interleaved writes and byte counts")


if __name__ == "__main__":
    main()
