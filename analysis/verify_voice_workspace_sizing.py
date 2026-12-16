#!/usr/bin/env python3
"""Verify the stored XIP/CP workspace requests and nominal setup arithmetic."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

XIP, XIP_DATA = 0x0C018000, 0x2C018000
DATA = (
    (0x024A40, 0x024A44, "xip-record-pointer"),
    (0x024A4C, 0x024A50, "cp-record-pointer"),
    (0x02B214, 0x02B218, "cp-context-veneer"),
    (0x02B394, 0x02B398, "cp-arena-veneer"),
    (0x1A1C4C, 0x1A1C66, "cp-workspace-name"),
    (0x1A1C68, 0x1A1C7F, "xip-workspace-name"),
    (0x206CE4, 0x206CF8, "cp-workspace-record"),
    (0x206CF8, 0x206D0C, "xip-workspace-record"),
)
# Scope: ordinary workspace count, handoff, first context and arena placement.
OPS = """
002077e4 strd r1, r2, [sp, #8]
002077ee str r3, [sp, #0x18]
00207800 bl #0x207958
0020796c ldrd r0, r1, [r4, #8]
0020797c strd r0, r1, [sp, #0x30]
00207980 add r0, sp, #0x28
00207986 bl #0x20e150
002079a6 ldr.w sb, [r4, #0x18]
002079c4 ldr.w r8, [r5, #0x7c]
002079d0 ldr.w r3, [sb, #0x10]
002079d4 str r3, [sp, #0x14]
002079d6 movs r0, #0
002079d8 str r0, [sp, #0x18]
002079da movs r3, #8
002079dc add r2, sp, #0x14
002079de movs r1, #0x24
002079e0 blx r8
002079e2 mov r7, r0
002079e4 cmp r0, #0
002079f4 ldrd r2, r3, [sp, #0x14]
002079f8 add.w r4, r3, #0xf
002079fc bic r4, r4, #0xf
00207a00 sub.w sl, r4, r3
00207a0e mov.w r2, #0x174
00207a12 mov r1, r7
00207a14 mov r0, r4
00207a16 bl #0x2b3010
00207a1a ldr r3, [sp, #0x14]
00207a1c ldr.w r1, [sb]
00207a20 sub.w r3, r3, sl
00207a24 add.w r2, r4, #8
00207a28 mov r0, r2
00207a2a sub.w r3, r3, #0x174
00207a2e add.w r2, r4, #0x174
00207a38 bl #0x20e260
00207a40 bl #0x20e0e0
0c107b90 ldr.w r8, [r5, #8]
0c107b9c ldr r7, [r5]
0c107bce ldr r4, [r7, #8]
0c107bd0 ldr.w r3, [r8, #0x10]
0c107bd4 str r3, [sp, #0x10]
0c107bd6 movs r0, #0
0c107bd8 str r0, [sp, #0x14]
0c107be0 movs r3, #8
0c107be2 add r2, sp, #0x10
0c107be4 movs r1, #0x23
0c107be6 blx r4
0c107bf8 ldrd r3, r2, [sp, #0x10]
0c107bfc add.w r4, r2, #0xf
0c107c00 bic r4, r4, #0xf
0c107c04 subs r2, r4, r2
0c107c10 subs r3, r3, r2
0c107c12 sub.w r3, r3, #0x174
0c107c1a add.w r6, r4, #0x174
0c107c1e str r3, [sp, #4]
0c107c24 ldr.w r3, [r8]
0c107c28 str r3, [sp, #0xc]
0c107c2a mov.w r2, #0x174
0c107c2e movs r1, #0
0c107c30 mov r0, r4
0c107c32 bl #0xc1b6530
0c107c36 add.w r0, r4, #8
0c107c3a ldr r3, [sp, #4]
0c107c3c ldr r1, [sp, #0xc]
0c107c40 mov r2, r6
0c107c46 bl #0xc106b38
0c107c4e bl #0xc106b58
0c107c64 ldr r3, [r7, #8]
0c107c6a str r3, [r4, #0x7c]
002b2cfe str r3, [r5, #8]
002b2af4 sub.w r2, r1, #0x23
002b2afc tbb [pc, r2]
002b2b62 ldr r6, [r4]
002b2b6e mov r0, r6
002b2b70 bl #0x2b301c
002b2b74 mov r2, r0
002b2b7c str r2, [r4, #4]
0c106b3a sub.w r4, r3, #0x100
0c106b3e add r4, r2
0c106b40 str r4, [r0, #0x10]
0c106b42 str r1, [r0]
0c106b44 str r3, [r0, #8]
0c106b46 str r2, [r0, #4]
0c106b48 str r2, [r0, #0xc]
0c106b5c ldrd r2, r3, [r4, #0xc]
0c106b62 str r2, [r0, #0x10]
0c106b64 strd r1, r4, [r0]
0c106b6a strd r4, r4, [r0, #0x14]
0c106b6e strd r3, r3, [r0, #8]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def nominal(request, returned):
    base = (returned+15) & ~15
    padding = base-returned
    arena = base+0x174
    extent = request-padding-0x174
    return arena, arena+extent-0x100


def verify(image):
    need(sha256(image).hexdigest()==DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def phys(v):
        if v>=XIP:
            return v-XIP
        if 0x00200B80<=v<0x0020E500:
            return 0x01DCA8+v-0x00200B80
        if 0x002B0200<=v<0x002B96F8:
            return 0x0020B0+v-0x002B0200
        raise ValueError(f"unmapped witness {v:#x}")

    def decode(v):
        p=phys(v)
        return next(md.disasm(image[p:p+4], v, count=1),None)

    def check(v,m,o):
        i=decode(v)
        need(i is not None and (i.mnemonic,i.op_str)==(m,o),f"Thumb {v:#x}: {m} {o}")

    def word(p,fmt="I"):
        return unpack_from("<"+fmt,image,p)

    def literal(v,p,x):
        i=decode(v)
        need(i is not None and i.mnemonic.split(".")[0]=="ldr",f"LDR {v:#x}")
        o=i.operands[-1]
        need(o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC,f"PC literal {v:#x}")
        need(phys(((v+4)&~3)+o.mem.disp)==p and word(p)[0]==x,f"literal {v:#x}")

    def veneer(v,target):
        literal(v+2,phys(v+12),target+1)
        check(v+4,"mov","ip, r0")
        check(v+8,"bx","ip")

    for line in OPS.strip().splitlines():
        p,m,o=line.split(maxsplit=2)
        check(int(p,16),m,o)
    literal(0x002077D8,0x024A40,XIP_DATA+0x206CF8)
    literal(0x002077E8,0x024A4C,XIP_DATA+0x206CE4)
    literal(0x002B2CFA,0x004CC4,0x002B2AE9)
    veneer(0x0020E150,0x0C107B78)
    veneer(0x0020E0E0,0x0C106B58)
    veneer(0x0020E260,0x0C106B38)
    veneer(0x0C1B6530,0x002B3010)
    for selector in (0x23,0x24):
        p=phys(0x002B2B00+selector-0x23)
        need(0x002B2B00+2*image[p]==0x002B2B5E, f"workspace callback selector {selector:#x}")
    for p,s,e,label,w in (
        (0x206CE4,0x1A1C4C,0x1A1C66,b"eve_plugin_xtm_ecns_dc_cp\0",
         (0x01000000,0x00015F90,0x0000F000,0x0001E000)),
        (0x206CF8,0x1A1C68,0x1A1C7F,b"eve_plugin_xtm_ecns_dc\0",
         (0x01000000,0x00003A98,0x0000A000,0x00010400)),
    ):
        need(word(p,"5I")== (XIP_DATA+s,*w),f"workspace record at {p:#x}")
        need(image[s:e]==label,f"exact NUL workspace name at {s:#x}")
    for request,extent in ((0x10400,65932),(0x1E000,122252)):
        for pad,returned in ((0,0x1000),(13,0x1003)):
            low,high=nominal(request,returned)
            need(low==returned+pad+0x174 and high-low==extent-pad,"synthetic alignment and arena extent")
    need(sum(e-s for s,e,_ in DATA)==105,"documented span total")
    print("Verified: two nominal workspace requests, alignment, context, arena arithmetic, and 105 typed bytes.")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")
