#!/usr/bin/env python3
"""Verify the ordinary LLAC group scaler and its positive-base float power call."""

import argparse
from hashlib import sha256
from math import log, log2
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC, RAM2_ALIAS, RAM2_FILE = 0x2C018000, 0x00200B80, 0x002B9B20, 0x00B5A8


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
        if EXEC <= addr < EXEC + t1 - t0:
            return t0 + addr - EXEC
        if RAM2_ALIAS <= addr < RAM2_ALIAS + 0x019B88 - RAM2_FILE:
            return RAM2_FILE + addr - RAM2_ALIAS
        raise ValueError(f"Outside checked CP6 and RAM2 views: {addr:#x}")

    def ins(addr,mnemonic,args=None):
        p = off(addr)
        i = next(md.disasm(image[p:p+4],addr,count=1),None)
        need(i and i.mnemonic.split(".")[0] == mnemonic,f"{addr:#x} {mnemonic}")
        if isinstance(args,int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args,f"immediate at {addr:#x}: {args:#x}")
        elif args is not None:
            need(i.op_str == args,f"{addr:#x} operand {i.op_str} != {args}")
        return i

    def literal(addr,op,fmt,expected_bits):
        i = ins(addr,op)
        o = i.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC,f"PC literal load at {addr:#x}")
        p = off(((addr+4)&~3)+o.mem.disp)
        need(unpack_from("<I",image,p)[0] == expected_bits,f"literal word at {p:#x}")
        return unpack_from(fmt,image,p)[0]

    # Ordinary caller, signed binary32 exponent, full-group loads then stores.
    for a,op,args in (
        (0x00200F46,"ldr","r3, [r4, #0x10]"),(0x00200F48,"ldr","r2, [sp, #0x64]"),
        (0x00200F4A,"ldr","r1, [r5, #0x4c]"),(0x00200F4C,"mov","r0, r8"),
        (0x00200F4E,"bl",0x00206C04),(0x00206C04,"add","r2, r3"),
        (0x00206C06,"vmov","s15, r2"),(0x00206C0A,"vmov","s1, #2.800000e+01"),
        (0x00206C14,"mov","r5, r1"),(0x00206C16,"vmov","s0, #1.000000e+01"),
        (0x00206C1A,"vdiv","s1, s15, s1"),(0x00206C1E,"mov","r4, r0"),
        (0x00206C20,"bl",0x002BA0EC),(0x00206C24,"asrs","r1, r5, #2"),
        (0x00206C26,"cmp","r1, #0"),(0x00206C28,"ble",0x00206C66),
        (0x00206C2A,"add","r0, r4, #0x10"),(0x00206C4E,"subs","r1, #1"),
        (0x00206C50,"add","r0, r0, #0x10"),(0x00206C64,"bne",0x00206C2E),
        (0x00206C66,"pop","{r3, r4, r5, pc}"),
        (0x002BA0F2,"vmov","s17, s0"),(0x002BA0F6,"vmov","s16, s1"),
        (0x002BA0FA,"bl",0x002BA22C),(0x002BA100,"vmov","s18, s0"),(0x002BA14C,"vmov","s0, s18"),
    ):
        ins(a,op,args)
    need(ins(0x00206C0E,"vcvt","s15, s15").mnemonic == "vcvt.f32.s32","signed-to-binary32 exponent input")
    for lane in range(4):
        s = 12+lane
        disp = 16-4*lane
        ins(0x00206C2E+4*lane,"vldr",f"s{s}, [r0, #-{hex(disp) if disp>9 else disp}]")
        ins(0x00206C3E+4*lane,"vmul",f"s{s}, s{s}, s0")
        ins(0x00206C54+4*lane,"vstr",f"s{s}, [r0, #-0x{32-4*lane:x}]")

    # Direct special results anchor the positive-base meaning. This is not a
    # replica of the libc routine's exception paths or instruction execution.
    for a,op,args in (
        (0x002BA234,"bics","r7, r4, #0x80000000"),(0x002BA23C,"beq",0x002BA45C),
        (0x002BA45C,"vmov","s0, #1.000000e+00"),
        (0x002BA278,"cmp",0x3F800000),(0x002BA27C,"beq",0x002BA4B4),
        (0x002BA4B4,"cmp","r6, #0"),(0x002BA4B6,"blt",0x002BA4CE),
        (0x002BA4B8,"vmov","s0, r5"),(0x002BA4CE,"vmov","s15, #1.000000e+00"),
        (0x002BA4D2,"vmov","s14, r5"),(0x002BA4D6,"vdiv","s0, s15, s14"),
        (0x002BA280,"cmp",0x40000000),(0x002BA284,"beq",0x002BA51E),
        (0x002BA522,"vmul","s0, s15, s15"),
        (0x002BA288,"cmp",0x3F000000),(0x002BA296,"bge",0x002BA4EA),
        (0x002BA4F2,"b",0x002C05C4),(0x002C05C4,"vsqrt","s0, s0"),(0x002C05C8,"bx","lr"),
    ):
        ins(a,op,args)

    # Finite normal base 10 splits as 2^3 * 1.25, takes the 1.5-centered
    # logarithm, combines the split terms with y, and rescales exp with a
    # signed binary exponent. Check enough of that path to identify its role.
    for a,op,args in (
        (0x002BA58E,"asr","r1, sl, #0x17"),(0x002BA594,"ubfx","sl, sl, #0, #0x17"),
        (0x002BA598,"subs","r1, #0x7f"),(0x002BA59A,"cmp","sl, r0"),
        (0x002BA59C,"add","r3, r1"),(0x002BA59E,"orr","r1, sl, #0x3f800000"),
        (0x002BA5A2,"ble",0x002BA75C),(0x002BA5A8,"cmp","sl, r0"),(0x002BA5AA,"ble",0x002BA7A0),
        (0x002BA7A0,"vmov","s2, #1.500000e+00"),(0x002BA7B0,"b",0x002BA5C2),
        (0x002BA5D8,"vadd","s14, s15, s2"),(0x002BA5E0,"vsub","s10, s15, s2"),
        (0x002BA5F0,"vdiv","s18, s12, s14"),(0x002BA624,"vmul","s4, s10, s18"),
        (0x002BA6BA,"vadd","s14, s14, s3"),(0x002BA6C6,"vadd","s12, s12, s5"),
        (0x002BA6CA,"vadd","s12, s12, s13"),(0x002BA6E8,"b",0x002BA33E),
        (0x002BA342,"vmov","s14, r4"),(0x002BA352,"vmul","s15, s15, s14"),
        (0x002BA36C,"vmul","s14, s12, s14"),(0x002BA370,"vfma","s15, s13, s12"),
        (0x002BA374,"vadd","s13, s15, s14"),(0x002BA742,"lsls","r2, r0, #0x17"),
        (0x002BA43E,"vmov","r3, s0"),(0x002BA442,"add","r3, r2"),(0x002BA44C,"vmov","s0, r3"),
    ):
        ins(a,op,args)
    lo = literal(0x002BA592,"ldr","<I",0x001CC471)
    hi = literal(0x002BA5A6,"ldr","<I",0x005DB3D6)
    need(lo < (0x41200000 & 0x7FFFFF) <= hi,"base 10 uses the 1.5 subinterval")
    a = literal(0x002BA7A4,"vldr","<f",0x3F15C000)
    b = literal(0x002BA7A8,"vldr","<f",0x35D1CFDC)
    need(abs(a+b-log2(1.5))<1e-12,"split logarithm of 1.5")
    c = literal(0x002BA608,"vldr","<f",0x3F76384F)
    d = literal(0x002BA3A6,"vldr","<f",0x3F317218)
    need(abs(c-2/(3*log(2)))<3e-8 and abs(d-log(2))<3e-8,"logarithm and exponential scales")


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
        print("OK: exact LLAC four-word spectral scale loop and positive-base floating power witnesses")


if __name__ == "__main__":
    main()
