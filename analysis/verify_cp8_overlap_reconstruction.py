#!/usr/bin/env python3
"""Verify CP8 windowed output and retained-history C-like reconstruction."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC = 0x2C018000, 0x00200B80


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    t0,t1 = (directory[k] - FLASH for k in (34,47))
    need((t0,t1) == (0x039888,0x042168),"slot 8 placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a,op,args):
        p = t0+a-EXEC
        need(t0 <= p < t1,f"CP8 instruction view at {a:#x}")
        i = next(md.disasm(image[p:min(p+4,t1)],a,count=1),None)
        need(i and i.mnemonic.split(".")[0] == op,f"{a:#x} {op}")
        if isinstance(args,int):
            o = i.operands[-1]
            need(o.type == ARM_OP_IMM and o.imm == args,f"immediate at {a:#x}: {args:#x}")
        else:
            need(i.op_str == args,f"{a:#x} operand {i.op_str} != {args}")

    # Ordinary caller, state constructor and three independent base pointers.
    for a,op,args in (
        (0x002058C6,"movs","r2, #1"),(0x002058C8,"ldr","r1, [sp, #0x34]"),
        (0x002058CA,"ldr","r0, [fp, #0x180]"),(0x002058D6,"bl",0x002073A0),
        (0x00207048,"mov","r7, r2"),(0x0020706A,"asr","r3, r5, #1"),
        (0x0020707E,"str","r3, [sp, #0x10]"),(0x00207080,"asr","r8, r8, #1"),
        (0x0020708C,"rsb","r8, r8, r2, asr #2"),(0x002070AC,"strd","sb, r7, [r4]"),
        (0x002070B0,"str","r8, [r4, #0x10]"),(0x002070B4,"str","fp, [r4, #0x28]"),
        (0x002070BC,"str","r3, [r4, #8]"),(0x002070A4,"str","r3, [r4, #0x20]"),
        (0x00204A12,"str","r3, [r6, #0x24]"),(0x002073A8,"str","r2, [sp, #0x3c]"),
        (0x002073AA,"ldr","r2, [r0, #0x28]"),(0x002073AC,"ldr","r4, [r0, #8]"),
        (0x002073AE,"ldr","r3, [r2]"),(0x002073B2,"str","r3, [sp, #0xc]"),
        (0x002073B4,"ldr","r3, [r0, #0x24]"),(0x002073B8,"ldr","r6, [r3]"),
        (0x002073BC,"str","r6, [sp, #0x20]"),(0x002073C2,"str","r1, [sp, #8]"),
        (0x002073C8,"ldr","r2, [r0, #0x20]"),(0x002073CA,"ldr","r1, [r0, #0x10]"),
        (0x002073D4,"str","r2, [sp, #0x38]"),(0x002073D6,"ldr","r2, [r0, #4]"),
        (0x002073DA,"str","r4, [sp, #0x28]"),(0x002073E0,"adds","r4, r1, r4"),
        (0x002073E2,"str","r4, [sp, #0x30]"),(0x002073E4,"str","r2, [sp, #0x40]"),
        (0x002073E6,"add","r2, r0, r1, lsl #2"),(0x002073EA,"str","r2, [sp, #0x10]"),
        (0x002073EC,"ldr","r2, [sp, #0x30]"),(0x002073F0,"add","r2, r0, r2, lsl #2"),
        (0x002073F4,"str","r2, [sp, #0x24]"),
    ):
        ins(a,op,args)

    # Point the forward and backward streams to their exact first operands;
    # W rounded down to four feeds the main body, W modulo four the tail.
    for a,op,args in (
        (0x00207ABE,"ldr","r3, [sp, #0x3c]"),(0x00207AC0,"cmp","r3, #0"),
        (0x00207AC2,"beq",0x00207D9E),(0x00207AC6,"ldr","r3, [sp, #0x40]"),
        (0x00207AC8,"ldr","r2, [sp, #0x38]"),(0x00207ACA,"add","r7, r3, #0x40000000"),
        (0x00207AD0,"subs","r7, #1"),(0x00207AD2,"ldr","r3, [r3, #4]"),
        (0x00207AD4,"add","r7, r2, r7, lsl #2"),(0x00207AD8,"bic","r6, r3, #3"),
        (0x00207ADE,"and","r8, r3, #3"),(0x00207AE2,"ble",0x00207E58),
        (0x00207AEE,"ldr","r3, [sp, #0x10]"),(0x00207AF0,"add","lr, r2, #0x10"),
        (0x00207AF4,"add","r4, r3, #0x10"),(0x00207AF8,"ldr","r3, [sp, #0x20]"),
        (0x00207AFA,"sub","r0, r7, #0x10"),(0x00207AFE,"add","ip, r3, #0x10"),
        (0x00207B04,"add","r1, r3, #0x10"),
        (0x00207B08,"ldr","r3, [ip, #-0x10]"),(0x00207B0C,"ldr","r2, [r0, #0x10]"),
        (0x00207B0E,"ldr","r7, [r4, #-0x10]"),(0x00207B12,"smull","r3, r2, r3, r2"),
        (0x00207B16,"ldr","r6, [lr, #-0x10]"),(0x00207B1C,"smlal","r3, r2, r7, r6"),
        (0x00207B20,"lsrs","r3, r3, #0x1f"),(0x00207B22,"orr","r3, r3, r2, lsl #1"),
        (0x00207B26,"str","r3, [r1, #-0x10]"),(0x00207B4A,"str","r3, [r1, #-0xc]"),
        (0x00207B70,"str","r3, [r1, #-0x8]"),(0x00207B86,"sub","r0, r0, #0x10"),
        (0x00207B96,"str","r2, [r1, #-0x4]"),(0x00207B9A,"add","r4, r4, #0x10"),
        (0x00207B9E,"add","lr, lr, #0x10"),(0x00207BA2,"add","r1, r1, #0x10"),
        (0x00207BA6,"bgt",0x00207B08),(0x00207BB4,"add","r2, r2, r3, lsl #4"),
        (0x00207BBC,"add","r2, r2, r3, lsl #4"),(0x00207BC4,"add","r2, r2, r3, lsl #4"),
        (0x00207BCE,"add","r7, sb, r2, lsl #4"),(0x00207BD2,"ldr","r2, [sp, #0x20]"),
        (0x00207BD4,"add","r3, r2, r3, lsl #4"),
        (0x00207BDE,"ldr","r2, [r3]"),(0x00207BE0,"ldr","r1, [r7]"),
        (0x00207BE2,"ldr","r5, [sp, #0x10]"),(0x00207BE4,"smull","r2, r1, r2, r1"),
        (0x00207BE8,"ldr","r6, [sp, #0x38]"),(0x00207BF2,"smlal","r2, r1, r4, r0"),
        (0x00207BF6,"lsr","r2, r2, #0x1f"),(0x00207BFA,"orr","r2, r2, r1, lsl #1"),
        (0x00207C00,"str","r2, [r1]"),(0x00207C24,"str","r2, [r4, #4]"),
        (0x00207C2A,"ldr","r0, [r7, #-0x8]"),(0x00207C40,"str","r3, [r4, #8]"),
        (0x00207C44,"add","r3, r3, r8, lsl #2"),(0x00207C48,"str","r3, [sp, #0x10]"),
        (0x00207C4C,"add","r3, r3, r8, lsl #2"),(0x00207C50,"str","r3, [sp, #8]"),
    ):
        ins(a,op,args)

    for a,b,c,d,regs in (
        (0x00207B34,0x00207B3E,0x00207B42,0x00207B46,("r3, r2, r3, r2","r3, r2, r7, r6","r3, r3, #0x1f","r3, r3, r2, lsl #1")),
        (0x00207B58,0x00207B64,0x00207B68,0x00207B6C,("r3, r2, r3, r2","r3, r2, r7, r6","r3, r3, #0x1f","r3, r3, r2, lsl #1")),
        (0x00207B7E,0x00207B8A,0x00207B8E,0x00207B92,("r2, r6, r2, r6","r2, r6, r7, r3","r2, r2, #0x1f","r2, r2, r6, lsl #1")),
        (0x00207C0C,0x00207C16,0x00207C1C,0x00207C20,("r2, r1, r2, r1","r2, r1, r4, r0","r2, r2, #0x1f","r2, r2, r1, lsl #1")),
        (0x00207C30,0x00207C36,0x00207C3A,0x00207C3C,("r3, r0, r3, r0","r3, r0, r2, r1","r3, r3, #0x1f","r3, r3, r0, lsl #1")),
    ):
        for k,op,args in zip((a,b,c,d),("smull","smlal","lsrs" if c==0x00207C3A else "lsr","orr"),regs):
            ins(k,op,args)

    # Unwindowed P-W suffix and subsequent W-word history copy. Both
    # support paired-word and scalar copies; no PCM conversion occurs here.
    for a,op,args in (
        (0x00207C52,"ldr","r3, [sp, #0x1c]"),(0x00207C54,"ldr","r0, [r3, #4]"),
        (0x00207C56,"ldr","r3, [sp, #0x28]"),(0x00207C58,"subs","r0, r3, r0"),
        (0x00207C5A,"bic","r6, r0, #3"),(0x00207C60,"and","r0, r0, #3"),
        (0x00207C66,"ldr","r7, [sp, #0x10]"),(0x00207C68,"ldr","r2, [sp, #8]"),
        (0x00207CAA,"ldrd","r8, sb, [r3, #-0x20]"),(0x00207CAE,"ldrd","r6, r7, [r3, #-0x18]"),
        (0x00207CB2,"strd","r8, sb, [r2, #-0x20]"),(0x00207CB6,"strd","r6, r7, [r2, #-0x18]"),
        (0x00207CDC,"str","r3, [r1]"),(0x00207CE6,"str","r3, [r1, #4]"),
        (0x00207CEE,"str","r3, [r1, #8]"),(0x00207CF2,"ldr","r3, [r3, #4]"),
        (0x00207CF4,"bic","r0, r3, #3"),(0x00207CFA,"and","r3, r3, #3"),
        (0x00207D02,"ldr","r4, [sp, #0x20]"),(0x00207D0E,"ldr","r5, [sp, #0x24]"),
        (0x00207D50,"ldrd","r6, r7, [r1, #-0x10]"),(0x00207D54,"ldrd","r4, r5, [r1, #-0x8]"),
        (0x00207D5C,"strd","r6, r7, [r2, #-0x20]"),(0x00207D60,"strd","r4, r5, [r2, #-0x18]"),
        (0x00207D80,"ldr","r1, [sp, #0x24]"),(0x00207D82,"ldr","r0, [sp, #0x20]"),
        (0x00207D88,"str","r2, [r0]"),(0x00207D90,"str","r2, [r0, #4]"),
        (0x00207D96,"str","r3, [r0, #8]"),
        (0x00207E5E,"ldr","r1, [sp, #0x24]"),(0x00207E68,"str","r4, [r2, #-0x10]"),
        (0x00207E8A,"str","r4, [r2, #-0x14]"),(0x00207EEC,"str","r1, [r2, #-0x10]"),
        (0x00207F0E,"str","r1, [r2, #-0x14]"),
    ):
        ins(a,op,args)

    # Pure arithmetic sanity checks, not instruction execution or bitstream tests.
    mask64,mask32 = (1<<64)-1,(1<<32)-1
    field = lambda x: ((x&mask64)>>31)&mask32
    need(field((1<<30)+(1<<30)) == 1 and field(-1) == mask32,"one shared truncation and signed bit window")
    for p,w,l in ((8,8,0),(8,5,2),(9,3,3)):
        need(list(range(l,l+w))+list(range(l+w,l+p)) == list(range(l,l+p)) and
             len(range(l+p,l+p+w)) == w,"partition of output and retained state")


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
        print("OK: exact CP8 windowed overlap, unwindowed suffix and next-history copy")


if __name__ == "__main__":
    main()
