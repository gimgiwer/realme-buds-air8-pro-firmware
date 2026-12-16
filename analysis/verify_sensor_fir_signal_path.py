#!/usr/bin/env python3
"""Verify the sensor FIR history, subtraction sign and spectral staging in unpacked 1.1.0.90."""
import argparse
import sys
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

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

    def exact(site,name,args):
        check(ins(site,name).op_str == args,f"register operands at {site:#x}")

    # Descriptor wrapper, halfword counts and opaque processor operand.
    calls(0x4c12a8,0x4c503e,0x4c5664)
    for site,name,args in (
        (0x4c5038,"mov","r1, fp"), (0x4c503a,"mov","r2, fp"),
        (0x4c565e,"mov","r1, fp"), (0x4c5660,"mov","r2, fp"),
        (0x4c12ac,"lsls","r5, r3, #0x1e"), (0x4c12b0,"ldrd","r1, r6, [r4, #4]"),
        (0x4c12b6,"ldrh","r4, [r4]"), (0x4c12ba,"ands","r5, r4, #3"),
        (0x4c12c6,"uxth","r3, r3"), (0x4c12c8,"str","r3, [sp, #4]"),
        (0x4c12ca,"str","r4, [sp]"), (0x4c12cc,"mov","r3, r6"),
    ):
        exact(site,name,args)
    ins(0x4c12b8,"bne",0x4c12d8)
    ins(0x4c12be,"bne",0x4c12d8)
    check(off(0x4c12e0)==0x1e8aec and literal(0x4c12c0)==0x0001f43d,
          "local FIR worker operand")
    ins(0x4c12c2,"mcr")
    calls(0x4c10b0,0x4c12ce)

    # Snapshot all incoming signed halfword slots before writing the output.
    for site,name,args in (
        (0x4c10be,"ldrh","sl, [sp, #0x38]"), (0x4c10c2,"ldrh","r6, [sp, #0x3c]"),
        (0x4c10c6,"lsl","r2, sl, #1"), (0x4c10ca,"mov","r1, r0"),
        (0x4c10cc,"vmov","s16, r2"), (0x4c10d0,"add","r0, sb, sl, lsl #1"),
        (0x4c10d4,"lsls","r2, r6, #1"), (0x4c10d8,"str","r2, [sp, #4]"),
        (0x4c10da,"str","r4, [sp]"), (0x4c10e4,"lsrs","r6, r6, #4"),
        (0x4c10ec,"lsr","r8, sl, #2"), (0x4c10f0,"add","ip, r3, #0x20"),
        (0x4c1104,"add","r2, sb, r2, lsl #3"), (0x4c1108,"add","lr, sb, #0x28"),
        (0x4c111e,"ldrd","r0, r1, [lr, #-0x28]"),
        (0x4c117c,"ldrd","r0, r1, [r3], #8"),
        (0x4c1184,"cmp","r3, r2"), (0x4c1186,"add","fp, fp, #8"),
    ):
        exact(site,name,args)
    calls(0x554c88,0x4c10e0)
    for site,disp in ((0x4c1150,-8),(0x4c115c,-6),(0x4c1168,-4),(0x4c1174,-2)):
        mem(site,"ldrh",disp)
    ins(0x4c118a,"bne",0x4c114c)
    for site,disp in ((0x4c1190,-32),(0x4c1198,-28),(0x4c11a0,-24),(0x4c11a8,-20),
                      (0x4c11b0,-16),(0x4c11b8,-12),(0x4c11c0,-8),(0x4c11cc,-4)):
        mem(site,"str",disp)
    for site in (0x4c118c,0x4c1194,0x4c119c,0x4c11a4,0x4c11ac,0x4c11b4,0x4c11bc,0x4c11c4):
        ins(site,"mrc")
    verify_ops(((0x4c11c8,"adds",1),(0x4c11d0,"add",32),(0x4c11d4,"add",32),
                (0x4c11d8,"add",32),(0x4c11dc,"bne",0x4c110c)))
    for site,name,args in (
        (0x4c1288,"ldr","r3, [sp, #4]"), (0x4c128a,"vmov","r2, s16"),
        (0x4c128e,"add","r3, sb"), (0x4c1290,"mov","r0, sb"), (0x4c1292,"mov","r1, r3"),
        (0x554c94,"ldrb","r4, [r1], #1"), (0x554c9a,"strb","r4, [r3, #1]!"),
    ):
        exact(site,name,args)
    ins(0x4c129e,"b",0x554c88)
    mem(0x4c5106,"ldrsh",0)
    mem(0x4c5742,"ldrsh",0)

    # Portable residual: first array minus second array, into the third.
    for site,name,args in (
        (0x4c45c2,"ldr","r1, [r4, #0x50]"), (0x4c45c6,"str","r1, [sp, #0x18]"),
        (0x4c45c4,"ldr","r6, [r4, #0x58]"), (0x4c45ec,"str","r6, [sp, #0x14]"),
        (0x4c4c72,"ldr","r1, [r4, #0xcc]"), (0x4c4c78,"mov","sl, r1"),
        (0x4c57b6,"ldr","r7, [sp, #0x18]"), (0x4c57b8,"ldr","fp, [sp, #0x14]"),
        (0x4c57bc,"mov","r0, r7"), (0x4c57be,"mov","r1, sl"), (0x4c57c0,"mov","r2, fp"),
        (0x5422ac,"add","r4, r0, #0x10"), (0x5422b0,"add","lr, r1, #0x10"),
        (0x5422b4,"add","ip, r2, #0x10"), (0x5422b8,"vldr","s15, [r4, #-0x10]"),
        (0x5422bc,"vldr","s14, [lr, #-0x10]"), (0x5422c0,"vsub","s15, s15, s14"),
        (0x5422c4,"vstr","s15, [ip, #-0x10]"),
    ):
        exact(site,name,args)
    calls(0x5422a4,0x4c57c4)
    calls(0x54b0ec,0x4c57d2,0x4c57de,0x4c57ea)
    mem(0x4c45ba,"ldr",0x4c)
    mem(0x4c57cc,"ldr",0x158)
    mem(0x4c57d8,"ldr",0x15c)
    mem(0x4c57e4,"ldr",0x160)

    # Three ordinary work buffers share one count.
    verify_ops(((0x4c3e4c,"mov",0x500),(0x4c3e5a,"mov",0x500),(0x4c3e68,"mov",0x500),
                (0x4c3e6e,"movs",0),(0x4c5830,"cmp",160),(0x4c5836,"blt",0x4c58b2),
                (0x4c58a4,"sub",160),(0x4c58a8,"cmp",320),(0x4c58b0,"bge",0x4c583e)))
    verify_fields(((0x4c3e54,"str",0x96c),(0x4c3e62,"str",0x970),(0x4c3e70,"str",0x974),
                   (0x4c3e7a,"str",0x978),(0x4c57f2,"ldr",0x978),(0x4c5806,"ldr",0x978),
                   (0x4c581a,"ldr",0x978),(0x4c5832,"str",0x978),(0x4c58a0,"ldr",0x978),
                   (0x4c58ac,"str",0x978)))
    for site in (0x4c57f8,0x4c580c,0x4c5820):
        exact(site,"add","r1, r0, r1, lsl #2")
    exact(0x4c582e,"add","r0, r5")
    for site in (0x4c5844,0x4c5850,0x4c585c,0x4c587a,0x4c5888,0x4c5896):
        ins(site,"movs",160)
    for site in (0x4c587c,0x4c588a,0x4c5898):
        exact(site,"add","r0, r1, #0x280")
    calls(0x5410c4,0x4c57fe,0x4c5812,0x4c5826,0x4c5846,0x4c5852,0x4c585e,
          0x4c5880,0x4c588e,0x4c589c)
    calls(0x4c75a0,0x4c5872)
    exact(0x5410d4,"vldr","s15, [ip, #-0x10]")
    exact(0x5410d8,"vstr","s15, [r3, #-0x10]")

    # Model the checked host-side sizes and logical order, not the DSP arithmetic.
    n=b=240
    check((n*2,b*2,b//16,(((n//4-1)+6)*8-0x28)//8)==(480,480,15,60),
          "240-tap staging geometry")
    inputs=list(range(b))
    state=[-1]*(n+b)
    state[n:n+b]=inputs
    inputs[:]=[-99]*b  # stand-in in-place output; the history must stay original
    state[:n]=state[b:b+n]
    check(state[:n]==list(range(b)),"original inputs retained despite in-place output")

    queue=[None]*320
    pending=0
    delivered=[]
    calls_per_block=[]
    retained=[]
    for frame in range(4):
        queue[pending:pending+240]=range(240*frame,240*(frame+1))
        pending+=240
        called=0
        while pending>=160:
            delivered.extend(queue[:160])
            queue[:160]=queue[160:320]
            pending-=160
            called+=1
        calls_per_block.append(called)
        retained.append(pending)
    check(calls_per_block==[1,2,1,2] and retained==[80,0,80,0]
          and delivered==list(range(960)), "continuous 240-to-160 staging")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args=parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified one four-byte sensor FIR operand, 240-word input history, residual sign and 160-word staging.")


if __name__=="__main__":
    main()
