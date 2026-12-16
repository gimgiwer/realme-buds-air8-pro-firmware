#!/usr/bin/env python3
"""Verify CP6 overlap output, envelope interpolation and a local synthesis scalar."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC = 0x2C018000, 0x00200B80
DATA = ((0x0331BC,0x0331C0,"llac-spectral-fill-one-sixteenth","cp6-post-transform-math.md"),)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    t0,t1,d0,d1 = (directory[k] - FLASH for k in (32,45,6,19))
    need((t0,t1,d0,d1) == (0x02D13C,0x039884,0x050F24,0x05A4C8), "slot 6 placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        need(EXEC <= addr < EXEC + t1 - t0, f"CP6 instruction view at {addr:#x}")
        return t0 + addr - EXEC

    def ins(addr, mnemonic, args):
        p = off(addr)
        i = next(md.disasm(image[p:p+4],addr,count=1),None)
        need(i and i.mnemonic.split(".")[0] == mnemonic,f"{addr:#x} {mnemonic}")
        if isinstance(args,int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args,f"immediate at {addr:#x}: {args:#x}")
        elif args is not None:
            need(i.op_str == args,f"{addr:#x} operand {i.op_str} != {args}")
        return i

    # Output and history windows: verify loop strides, exit bounds, sign and
    # output tails. Neither the stored coefficient values nor their encoding
    # are needed to determine which PCM/history words are read and written.
    for a,op,args in (
        (0x00200BF0,"add","r3, r4, #0x7f0"),(0x00200BF4,"str","r3, [sp]"),
        (0x00200BF8,"add","r3, r4, #0xbb0"),(0x00200C00,"bl",0x002064D0),
        (0x002064DA,"ldrd","sl, r0, [sp, #0x30]"),(0x002064E4,"mov","sb, r3"),
        (0x002064EA,"cmp",220),(0x002064EC,"beq",0x00206760),
        (0x002064F0,"cmp",240),(0x002064F2,"beq",0x002064FA),
        (0x002064FE,"mov","ip, sl"),(0x00206500,"mov","r7, sl"),(0x00206502,"mov","r5, sb"),
        (0x00206510,"add","fp, r6, #0xf0"),(0x0020651E,"vldr","s15, [r5]"),
        (0x00206526,"vfma","s15, s14, s13"),(0x0020652A,"vstr","s15, [r7]"),
        (0x00206578,"adds",16),(0x0020657A,"cmp","fp, r4"),(0x0020657C,"add","r7, r7, #0x10"),
        (0x00206580,"add","r5, r5, #0x10"),(0x00206584,"vstr","s15, [r7, #-4]"),
        (0x00206588,"bne",0x00206514),(0x00206594,"sub","sl, r6, #0x1e0"),
        (0x002065A2,"vldr","s15, [r7, #0xf0]"),(0x002065AA,"vfms","s15, s14, s13"),
        (0x002065AE,"vstr","s15, [r5, #0xf0]"),(0x002065FC,"subs",16),
        (0x002065FE,"cmp","sl, r4"),(0x00206608,"vstr","s15, [r5, #0xec]"),
        (0x0020660C,"bne",0x00206598),(0x00206614,"sub","lr, r6, #0xf0"),
        (0x00206626,"vnmul","s15, s14, s15"),(0x0020662A,"vstr","s15, [ip, #0x2d0]"),
        (0x0020666C,"subs",16),(0x0020666E,"cmp","lr, r4"),(0x00206678,"vstr","s15, [ip, #0x2cc]"),
        (0x0020667C,"bne",0x00206618),(0x00206680,"sub","r7, r8, #0xf0"),
        (0x00206696,"vstr","s15, [sb]"),(0x002066D8,"subs",16),(0x002066DA,"cmp","r7, r4"),
        (0x002066E4,"vstr","s15, [sb, #-4]"),(0x002066E8,"bne",0x00206684),
        (0x002066EA,"sub","r8, r8, #0x1e0"),(0x00206700,"vstr","s15, [r1, #0xf0]"),
        (0x00206742,"subs",16),(0x00206744,"cmp","r8, r2"),(0x0020674E,"vstr","s15, [r1, #0xec]"),
        (0x00206752,"bne",0x002066EE),
        (0x00206764,"mov","ip, sl"),(0x00206766,"mov","r7, sl"),(0x00206768,"mov","r5, sb"),
        (0x00206776,"add","fp, r6, #0xd0"),(0x00206784,"vldr","s15, [r5]"),
        (0x0020678C,"vfma","s15, s14, s13"),(0x00206790,"vstr","s15, [r7]"),
        (0x002067DE,"adds",16),(0x002067E0,"cmp","fp, r4"),(0x002067EE,"bne",0x0020677A),
        (0x00206806,"vstr","s15, [sl, #0xd0]"),(0x0020680A,"sub","r7, r6, #0x1b0"),
        (0x00206828,"vstr","s15, [sl, #0xd4]"),(0x0020684A,"vstr","s15, [sl, #0xd8]"),
        (0x0020685E,"vldr","s15, [r4, #0xdc]"),(0x00206866,"vfms","s15, s14, s13"),
        (0x0020686A,"vstr","s15, [r5, #0xdc]"),(0x002068C0,"subs",16),
        (0x002068C2,"cmp","r7, r2"),(0x002068D0,"bne",0x00206852),
        (0x002068E8,"vstr","s15, [sl, #0x28c]"),(0x00206908,"vstr","s15, [sl, #0x290]"),
        (0x0020690C,"sub","r7, r6, #0xd0"),(0x0020691E,"vnmul","s15, s14, s15"),
        (0x00206922,"vstr","s15, [ip, #0x294]"),(0x00206964,"subs",16),(0x00206966,"cmp","r7, r4"),
        (0x00206974,"bne",0x00206910),(0x00206988,"vstr","s15, [sl, #0x364]"),
        (0x0020699E,"vstr","s15, [sl, #0x368]"),(0x002069BA,"vstr","s15, [sl, #0x36c]"),
        (0x002069BE,"sub","r5, r8, #0xd0"),(0x002069D4,"vstr","s15, [r4]"),
        (0x00206A16,"sub","ip, ip, #0x10"),(0x00206A1A,"cmp","r5, ip"),
        (0x00206A28,"bne",0x002069C2),(0x00206A3C,"vstr","s15, [sb, #0xd0]"),
        (0x00206A52,"vstr","s15, [sb, #0xd4]"),(0x00206A68,"vstr","s15, [sb, #0xd8]"),
        (0x00206A6C,"sub","r5, r8, #0x1b0"),(0x00206A82,"vstr","s15, [r1, #0xdc]"),
        (0x00206AC4,"subs",16),(0x00206AC6,"cmp","r5, r2"),(0x00206AD4,"bne",0x00206A70),
        (0x00206AE8,"vstr","s15, [sb, #0x28c]"),(0x00206AFE,"vstr","s15, [sb, #0x290]"),
    ):
        ins(a,op,args)
    for n,groups in ((220,((0xD0,3),(0x1B0,2),(0xD0,3))), (240,((0xF0,0),(0x1E0,0),(0xF0,0)))):
        spans = tuple(4*(stride//16)+tail for stride,tail in groups)
        need(spans == (n//4,n//2,n//4) and sum(spans) == n,"output and overlap-state footprints")

    # A finite spectral neighborhood is recorded only when every sample read
    # compares equal to zero; apply the sign arithmetic after collecting it.
    for a,op,args in (
        (0x00200F42,"bl",0x00206B0C),(0x00200F4E,"bl",0x00206C04),
        (0x00206B24,"mov",960),(0x00206B2C,"bl",0x002B028C),
        (0x00206B30,"cmp",50),(0x00206B32,"ite","ne"),
        (0x00206B34,"mov","lr, #6"),(0x00206B38,"mov","lr, #0xc"),
        (0x00206B48,"ite","ne"),(0x00206B4A,"movs",1),(0x00206B4C,"movs",2),
        (0x00206B50,"vfms","s14, s15, s13"),(0x00206B54,"bge",0x00206BE2),
        (0x00206B58,"sub","lr, lr, r7"),(0x00206B68,"add","ip, lr, r7, lsl #1"),
        (0x00206B6C,"cmp","ip, sb"),(0x00206B70,"mov","ip, sb"),
        (0x00206B76,"add","sl, r7, lr"),(0x00206B84,"vldmia","r0!, {s15}"),
        (0x00206B88,"vcmp","s15, #0"),(0x00206B94,"beq",0x00206B80),
        (0x00206BF0,"str","sl, [r6, r1, lsl #2]"),(0x00206BAE,"movw",31821),
        (0x00206BB2,"movw",13849),(0x00206BB8,"add","r2, r4, #0x8000"),
        (0x00206BBC,"mla","r2, ip, r2, r7"),(0x00206BC0,"uxth","r2, r2"),
        (0x00206BC2,"subs","r4, r2, #0x8000"),(0x00206BC6,"ite","pl"),
        (0x00206BC8,"vmul","s15, s14, s13"),(0x00206BCC,"vmul","s15, s14, s12"),
        (0x00206BDC,"vstr","s15, [r3]"),
        (0x00206C04,"add","r2, r3"),(0x00206C0A,"vmov","s1, #2.800000e+01"),
        (0x00206C16,"vmov","s0, #1.000000e+01"),(0x00206C1A,"vdiv","s1, s15, s1"),
        (0x00206C20,"bl",0x002BA0EC),(0x00206C24,"asrs","r1, r5, #2"),
        (0x00206C3E,"vmul","s12, s12, s0"),(0x00206C4A,"vmul","s15, s15, s0"),
        (0x00206C64,"bne",0x00206C2E),
    ):
        ins(a,op,args)
    i = ins(0x00206B3C,"vldr","s13, [pc, #0xc0]")
    o = i.operands[-1]
    need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC,"spectral fill scalar load")
    start,end,_,_ = DATA[0]
    need(off(((i.address+4)&~3)+o.mem.disp) == start and end-start == 4 and
         unpack_from("<f",image,start)[0] == 1/16,"exact half-open spectral fill literal")

    for a,op,args in (
        (0x00200F9C,"bl",0x00207EF0),(0x00200FAA,"bl",0x00208198),
        (0x00207F18,"vmov","s13, #1.250000e-01"),(0x00207F1C,"vmov","s12, #3.000000e+00"),
        (0x00207F20,"vmov","s10, #5.000000e+00"),(0x00207F24,"vmov","s11, #7.000000e+00"),
        (0x00207F30,"add","r6, r7, #0xf0"),(0x00207F34,"str","r2, [r7]"),
        (0x00207F36,"str","r2, [r7, #4]"),(0x00207F38,"vldr","s15, [ip]"),
        (0x00207F3C,"vldr","s14, [ip, #4]"),(0x00207F44,"vfma","s15, s14, s13"),
        (0x00207F48,"vstr","s15, [lr, #8]"),(0x00207F58,"vmul","s15, s15, s12"),
        (0x00207F60,"vstr","s14, [lr, #0xc]"),(0x00207F70,"vmul","s15, s15, s10"),
        (0x00207F78,"vstr","s14, [lr, #0x10]"),(0x00207F7C,"add","ip, ip, #4"),
        (0x00207F8C,"vmul","s15, s15, s11"),(0x00207F94,"add","lr, lr, #0x10"),
        (0x00207F98,"cmp","r6, lr"),(0x00207F9A,"vstr","s14, [lr, #4]"),
        (0x00207F9E,"bne",0x00207F38),(0x00207FA0,"vldr","s15, [r8, #0x3c]"),
        (0x00207FA4,"vldr","s14, [r8, #0x38]"),(0x00207FA8,"vsub","s14, s15, s14"),
        (0x00207FAC,"vfma","s15, s14, s13"),(0x00207FB0,"vstr","s15, [r7, #0xf8]"),
        (0x00207FBC,"vsub","s15, s14, s15"),(0x00207FC0,"vmul","s12, s15, s12"),
        (0x00207FC4,"vfma","s14, s12, s13"),(0x00207FCA,"vstr","s14, [r7, #0xfc]"),
        (0x00207FCE,"bgt",0x0020807C),(0x00207FD0,"rsb","r1, r5, #0x40"),
        (0x00207FD6,"bgt",0x0020816E),(0x00207FE2,"lsl","ip, r1, #1"),
        (0x00207FF2,"vadd","s15, s15, s14"),(0x00207FF6,"vmul","s15, s15, s13"),
        (0x00208002,"bne",0x00207FEA),(0x00208022,"sub","r1, ip, r1"),
        (0x0020802A,"add","r0, r7, ip, lsl #2"),(0x00208036,"cmp",64),
        (0x00208048,"bl",0x002B0298),
    ):
        ins(a,op,args)
    need(2+4*(0xF0//16)+2 == 64,"envelope sample count")
    need(all(m+len(range(2*m,64)) == 64-m for m in range(1,32)),"bounded envelope fold sizes")
    need(len(DATA)==1 and 0x032000<=start<end<=0x036000 and t0<=start<end<=t1,
         "single disjoint CP6 text annotation in the assigned window")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("--ranges", action="store_true", help="print verified half-open annotated intervals")
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError,ValueError) as e:
        ap.exit(2,f"{e}\n")
    if args.ranges:
        for a,b,tag,doc in DATA:
            print(f"0x{a:06x}\t0x{b:06x}\t{tag}\t{doc}")
    else:
        print("OK: CP6 post-transform overlap and envelope math; 1 exact text span / 4 bytes")


if __name__ == "__main__":
    main()
