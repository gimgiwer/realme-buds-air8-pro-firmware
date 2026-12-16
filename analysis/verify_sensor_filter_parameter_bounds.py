#!/usr/bin/env python3
"""Verify the initialized sensor FIR selector and its paired fixed-point scales in unpacked 1.1.0.90."""
import argparse
import sys
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    views = []
    for a, b, name, addr in inventory(data):
        if name.startswith("Sensor segment "):
            views.append((a, b, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((a, b, addr - 0x1FE00000))

    def off(addr):
        for a, b, base in views:
            if base <= addr < base + b - a:
                return a + addr - base
        raise ValueError(f"Unmapped sensor address {addr:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"operand at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", data, off(((addr + 4) & ~3) + m.disp))[0]

    def mem(site, op, displacement):
        i = ins(site, op)
        check(i.operands[-1].mem.disp == displacement, f"displacement at {site:#x}")
        return i

    def calls(target, *sites):
        for site in sites:
            ins(site, "bl", target)

    def verify_ops(operations):
        for a, op, *arg in operations:
            ins(a, op, *arg)

    def verify_fields(fields):
        for a, op, disp in fields:
            mem(a, op, disp)

    check(next(row for row in inventory(data) if row[2]=="Sensor segment 2")
          ==(0x1e0ca0,0x1e780c,"Sensor segment 2",0x20300140),"segment 2 load mapping")
    check(off(0x20306a74)==0x1e75d4 and unpack_from("<I",data,0x1e75d4)[0]==1,
          "initialized 32-bit selector")

    def exact(site,name,args):
        check(ins(site,name).op_str==args,f"register operands at {site:#x}")

    # The same initialized word controls both branches.
    for low,high,read,cmp_,branch,op,target in (
        (0x4c4ebe,0x4c4ec2,0x4c4ec6,0x4c4ecc,0x4c4ece,"bne",0x4c5030),
        (0x4c4ff0,0x4c4ff4,0x4c4ff8,0x4c4ffe,0x4c5000,"beq",0x4c5628),
    ):
        exact(low,"movw","r0, #0x6a74")
        exact(high,"movt","r0, #0x2030")
        exact(read,"ldr","r0, [r0]")
        exact(cmp_,"cmp","r0, #0")
        ins(branch,op,target)

    # Distinct coefficient/state pointers, with a common initializer and filter.
    for site,name,args in (
        (0x4c34f4,"ldr","r2, [r4, #0x94]"), (0x4c34f8,"mov","r3, r0"),
        (0x4c34fa,"str","r0, [r4, #0xac]"), (0x4c34fe,"add","r0, r4, #0xb0"),
        (0x4c3502,"movs","r1, #0xf0"), (0x4c3504,"str","r7, [sp]"),
        (0x4c3aa8,"ldr","r2, [r4, #0xe0]"), (0x4c3aac,"mov","r3, r0"),
        (0x4c3aae,"str","r0, [r4, #0xe8]"), (0x4c3ab2,"add","r0, r4, #0xec"),
        (0x4c3ab6,"movs","r1, #0xf0"), (0x4c3ab8,"str","r7, [sp]"),
        (0x4c1082,"ldr","r6, [sp, #0x10]"), (0x4c108e,"str","r2, [r0, #8]"),
        (0x4c1090,"adds","r2, r1, r6"), (0x4c1094,"strh","r1, [r0]"),
        (0x4c1096,"lsls","r2, r2, #1"), (0x4c10a2,"str","r3, [r4, #4]"),
        (0x4c5034,"add","r0, r4, #0xec"), (0x4c565a,"add","r0, r4, #0xb0"),
        (0x4c12b0,"ldrd","r1, r6, [r4, #4]"), (0x4c12b6,"ldrh","r4, [r4]"),
    ):
        exact(site,name,args)
    calls(0x4c1080,0x4c3506,0x4c3aba)
    calls(0x554cd6,0x4c109c)
    calls(0x4c12a8,0x4c503e,0x4c5664)

    # Both staging loops divide toward zero, then clamp to the signed halfword range.
    for site in (0x4c5012,0x4c5638):
        check(ins(site,"vcvt").mnemonic=="vcvt.s32.f32",f"signed conversion at {site:#x}")
    for site,name,args in (
        (0x4c501a,"asrs","r2, r1, #0x1f"), (0x4c501c,"add","r1, r1, r2, lsr #29"),
        (0x4c5020,"asrs","r1, r1, #3"), (0x4c5022,"ssat","r1, #0x10, r1"),
        (0x4c5026,"strh","r1, [fp, r0, lsl #1]"),
        (0x4c5640,"asrs","r3, r2, #0x1f"), (0x4c5642,"add","r2, r2, r3, lsr #24"),
        (0x4c5646,"asrs","r2, r2, #8"), (0x4c5648,"ssat","r2, #0x10, r2"),
        (0x4c564c,"strh","r2, [fp, r0, lsl #1]"),
        (0x4c5106,"ldrsh","r1, [fp, r0, lsl #1]"), (0x4c510a,"vldr","s4, [r4, #0xe4]"),
        (0x4c5120,"vmul","s2, s2, s0"), (0x4c5128,"vmul","s2, s2, s4"),
        (0x4c5742,"ldrsh","r1, [fp, r0, lsl #1]"), (0x4c5746,"vldr","s4, [r4, #0x98]"),
        (0x4c575e,"vmul","s2, s2, s0"), (0x4c5762,"vmul","s2, s2, s4"),
    ):
        exact(site,name,args)

    nonzero=literal(0x4c5118,"vldr")
    zero=literal(0x4c5756,"vldr")
    check((nonzero,zero)==(0x48800000,0x4b000000),"exact binary32 recovery scales")
    def f32(bits):
        return unpack_from("<f",pack("<I",bits))[0]
    check(f32(nonzero)/8==f32(zero)/256==2**15,"equal nominal scale ratios")
    # Spot-check the sign compensation immediately before the arithmetic shift.
    for n in (-1025,-257,-9,-8,-1,0,1,7,8,255,256,1025):
        for shift in (3,8):
            got=(n+((1<<shift)-1 if n<0 else 0))>>shift
            check(got==int(n/(1<<shift)),f"divide toward zero for {n} by 2^{shift}")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args=parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified one four-byte sensor FIR profile selector, both descriptors, and both scale pairs.")


if __name__=="__main__":
    main()
