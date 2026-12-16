#!/usr/bin/env python3
"""Check the nominal voice constructor's local geometry and fixed near-channel tags."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
RAM1 = 0x002B0200 - 0x0020B0
XIP = 0x0C018000
FLASH = 0x2C018000
WORDS = (
    (0x002B2CD4, 0x004CBC, 0x10624DD3),
    (0x002077BE, 0x024A34, 0x10624DD3),
    (0x002077D6, 0x024A3C, 0x200CCE04),
    (0x0020E152, 0x02B284, 0x0C107B79),
)
CASES = ((8000,15,120,240,256),(8000,16,128,256,256),
         (16000,15,240,480,512),(16000,16,256,512,512))

BLOCKS = (
    (0x002B2CCA,0x002B2CE6),(0x0020773A,0x00207810),(0x00207810,0x0020784E),
    (0x00207856,0x0020788E),(0x00207896,0x002078B2),(0x00207964,0x0020798A),
    (0x0020E150,0x0020E15A),(0x0C107CB0,0x0C107CE6),(0x0C107E8A,0x0C107E90),
    (0x0C107E9C,0x0C107EA2),(0x002076AE,0x002076B8),
)
OPS = """
002b2cca strb r7, [r5, #0x17]
002b2ccc strb r3, [r5, #0x14]
002b2cce uxtb r3, r7
002b2cd0 mul r1, r3, fp
002b2cd4 ldr r7, [pc, #0x134]
002b2cd6 ldr r2, [sp, #0x38]
002b2cd8 umull r7, r1, r7, r1
002b2cdc ldrb r7, [r5, #0x16]
002b2cde lsrs r1, r1, #6
002b2ce0 strh r1, [r5, #0x10]
002b2ce2 str.w fp, [r5, #0xc]
0020773a ldr r5, [r4, #0xc]
0020773c cmp.w r5, #0x3e80
00207740 beq #0x20774a
00207742 cmp.w r5, #0x1f40
00207746 bne.w #0x2078ee
0020774a ldrh r1, [r4, #0x12]
0020774c cmp.w r1, #0x200
00207750 bne.w #0x2078c2
00207754 ldrb r1, [r4, #0x14]
00207756 cmp r1, #4
00207758 bne.w #0x2078ca
0020775c ldr r2, [r4, #0x18]
0020775e ldrh r3, [r2]
00207760 cmp r3, #1
00207762 beq #0x20785a
00207764 cmp r3, #2
00207766 bne #0x207810
00207768 movs r6, #0
0020776a movs r3, #1
0020776c mov r7, r6
0020776e mov r0, r6
00207770 ldrh r1, [r2, #2]
00207772 cmp r1, #1
00207774 beq #0x207822
00207776 cmp r1, #2
00207778 beq #0x207856
0020777a cmp r1, #0
0020777c bne #0x207824
0020777e movs r6, #1
00207780 ldrh r1, [r2, #4]
00207782 cmp r1, #1
00207784 beq #0x207836
00207786 cmp r1, #2
00207788 bne #0x20787a
0020778a ldrh r2, [r2, #6]
0020778c cmp r2, #1
0020778e beq #0x20779a
00207790 movs r3, #1
00207792 cmp r2, #2
00207794 bne #0x20786e
00207796 cmp r7, #0
00207798 beq #0x20784e
0020779a cmp r6, #0
0020779c beq #0x20784e
0020779e cmp r0, #0
002077a0 beq #0x20784e
002077a2 ldrb r1, [r4, #0x15]
002077a4 cmp r1, #1
002077a6 bne.w #0x2078dc
002077aa ldrb r6, [r4, #0x16]
002077ac cmp r6, #1
002077ae bne.w #0x2078d2
002077b2 ldrb r3, [r4, #0x17]
002077b4 sub.w r2, r3, #0xf
002077b8 cmp r2, #1
002077ba bhi.w #0x2078e4
002077be ldr r2, [pc, #0x14c]
002077c0 ldrh r1, [r4, #0x10]
002077c2 mul r3, r5, r3
002077c6 umull r2, r3, r2, r3
002077ca cmp.w r1, r3, lsr #6
002077ce bne #0x2078ba
002077d0 ldr r0, [pc, #0x13c]
002077d2 bl #0x2b2a70
002077d6 ldr r3, [pc, #0x13c]
002077d8 ldr r1, [pc, #0x13c]
002077da ldr r2, [pc, #0x140]
002077dc ldr r0, [pc, #0x140]
002077de str r0, [sp, #0x10]
002077e0 strd r4, r3, [sp]
002077e4 strd r1, r2, [sp, #8]
002077e8 ldr r3, [pc, #0x138]
002077ea ldr r1, [pc, #0x13c]
002077ec ldr r2, [pc, #0x13c]
002077ee str r3, [sp, #0x18]
002077f0 movs r4, #8
002077f2 movs r3, #2
002077f4 mov r0, sp
002077f6 str r4, [sp, #0x14]
002077f8 strd r1, r2, [sp, #0x1c]
002077fc strd r3, r6, [sp, #0x24]
00207800 bl #0x207958
00207804 mov r4, r0
00207806 cmp r0, #0
00207808 beq #0x2078b2
0020780a mov r0, r4
0020780c add sp, #0x34
0020780e pop {r4, r5, r6, r7, pc}
00207810 cmp r3, #0
00207812 bne #0x2078ae
00207814 ldrh r1, [r2, #2]
00207816 cmp r1, #1
00207818 mov.w r6, #1
0020781c mov r7, r3
0020781e mov r0, r3
00207820 bne #0x207776
00207822 mov r7, r1
00207824 movw ip, #0x101
00207828 cmp r1, ip
0020782a it eq
0020782c orreq r0, r0, #1
00207830 ldrh r1, [r2, #4]
00207832 cmp r1, #1
00207834 bne #0x207786
00207836 mov r7, r1
00207838 ldrh r2, [r2, #6]
0020783a movw ip, #0x101
0020783e cmp r1, ip
00207840 it eq
00207842 orreq r0, r0, #1
00207846 cmp r2, #1
00207848 bne #0x207792
0020784a cmp r3, #0
0020784c bne #0x20779a
00207856 movs r3, #1
00207858 b #0x207780
0020785a mov r7, r3
0020785c movw r0, #0x101
00207860 subs r0, r3, r0
00207862 clz r0, r0
00207866 movs r6, #0
00207868 lsrs r0, r0, #5
0020786a mov r3, r6
0020786c b #0x207770
0020786e cbnz r2, #0x207896
00207870 cmp r7, #0
00207872 beq #0x20784e
00207874 cmp r3, #0
00207876 bne #0x20779e
00207878 b #0x20784e
0020787a cmp r1, #0
0020787c bne #0x207838
0020787e ldrh r2, [r2, #6]
00207880 cmp r2, #1
00207882 beq #0x207874
00207884 movs r6, #1
00207886 b #0x207792
00207888 ldr r0, [pc, #0xa8]
0020788a bl #0x2b2a70
00207896 movw r1, #0x101
0020789a cmp r2, r1
0020789c it eq
0020789e orreq r0, r0, #1
002078a2 cmp r7, #0
002078a4 beq #0x20784e
002078a6 cmp r3, #0
002078a8 bne.w #0x20779a
002078ac b #0x20784e
002078ae movs r7, #0
002078b0 b #0x20785c
00207964 mov r4, r0
00207966 ldr r0, [pc, #0x23c]
00207968 bl #0x2b2a70
0020796c ldrd r0, r1, [r4, #8]
00207970 ldr r3, [r4, #4]
00207972 str r3, [sp, #0x2c]
00207974 ldr r3, [r4]
00207976 ldr r2, [r4, #0x10]
00207978 str r3, [sp, #0x28]
0020797a ldr r3, [r4, #0x14]
0020797c strd r0, r1, [sp, #0x30]
00207980 add r0, sp, #0x28
00207982 strd r2, r3, [sp, #0x38]
00207986 bl #0x20e150
0020e150 push {r0}
0020e152 ldr r0, [pc, #8]
0020e154 mov ip, r0
0020e156 pop {r0}
0020e158 bx ip
0c107cb0 ldr.w r8, [r5]
0c107cb4 ldr r3, [r5, #8]
0c107cb6 ldrh.w r2, [r8, #0x10]
0c107cba ldr r0, [r3]
0c107cbc ldr.w r7, [r4, #0x84]
0c107cc0 cmp r2, #0xf0
0c107cc2 beq.w #0xc107e8a
0c107cc6 cmp.w r2, #0x100
0c107cca beq.w #0xc107e8a
0c107cce cmp r2, #0x78
0c107cd0 beq.w #0xc107e9c
0c107cd4 cmp r2, #0x80
0c107cd6 beq.w #0xc107e9c
0c107cda lsls r1, r2, #1
0c107cdc uxth r1, r1
0c107cde strh.w r1, [r4, #0x4e]
0c107ce2 strh.w r2, [r4, #0x4c]
0c107e8a mov.w r1, #0x200
0c107e8e b #0xc107cde
0c107e9c mov.w r1, #0x100
0c107ea0 b #0xc107cde
002076ae ldrh.w r1, [r0, #0x48]
002076b2 cmp r1, r8
002076b4 bne #0x2076fe
002076b6 cbz r4, #0x2076f4
"""

def need(test, what):
    if not test:
        raise ValueError(f"Mismatch: {what}")


def base(a):
    if a < RAM1:
        return CP0
    return RAM1 if a < XIP else XIP


def setup_geometry(rate, millis, multiplier):
    hop = (multiplier*(rate*millis)) >> 38
    n = 256 if hop in (120,128) else 512
    return hop,2*hop,n


def verify(image):
    need(sha256(image).hexdigest()==DIGEST,"unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(a):
        p = a-base(a)
        return next(md.disasm(image[p:p+4],a,count=1),None)

    actual = []
    for lo,hi in BLOCKS:
        b = base(lo)
        actual.extend(f"{i.address:08x} {i.mnemonic} {i.op_str}".rstrip()
                      for i in md.disasm(image[lo-b:hi-b],lo))
    need(actual == OPS.strip().splitlines(), "stock local branches and geometry witnesses")
    for a,p,w in WORDS:
        i = insn(a)
        need(i, f"literal load opcode {a:#x}")
        op = i.operands[-1]
        need(op.type==ARM_OP_MEM and op.mem.base==ARM_REG_PC and
             ((a+4)&~3)+op.mem.disp-base(a)==p and unpack_from("<I",image,p)[0]==w,
             f"literal load target {p:#x}")

    vt, config = unpack_from("<II",image,0x2065D4)
    need((vt,config)==(0x200CCE04,0x200CC5B8),"existing RAM1 handoff record")
    vtable_file = 0x242D88
    need(unpack_from("<I",image,vtable_file)[0]==0x0020771D and
         unpack_from("<I",image,vtable_file+8)[0]==0x00207699,"distinct setup and work methods")
    fields = 0x24253C
    rate,hop,fmt,n_near,n_ref,n_out,ms,tag_address = unpack_from("<IHHBBBBI",image,fields+0x0C)
    need((rate,hop,fmt,n_near,n_ref,n_out,ms,tag_address)==
         (16000,256,0x0200,4,1,1,16,FLASH+0x2065E0),"saved working-record prefix")
    tags = unpack_from("<4H",image,tag_address-FLASH)
    need(tags==(1,2,0,0x0101),"four original tags in stored order")
    rowptr, ins, outs = unpack_from("<I2xHH",image,0x2070B8)
    need(rowptr==FLASH+0x2070C4 and (ins,outs)==(5,1),"matching XIP graph header")
    count = ins+outs
    rows = [unpack_from("<BBHHHH",image,rowptr-FLASH+10*k) for k in range(count)]
    need(tuple(row[2] for row in rows[:4])==tags and rows[4][2]==0x0200 and
         all(row[:2]==(0,0) and row[3:5]==(0,0x0200) for row in rows[:5]),
         "logical ingress tags and separate reference row")
    need(rows[-1][:5]==(1,0,0x1400,0,0x0403),"one final graph row, distinct internal format")
    multiplier = unpack_from("<I",image,0x024A34)[0]
    for r,ms,H,L,N in CASES:
        need(setup_geometry(r,ms,multiplier)==(H,L,N) and H==r*ms//1000,
             "matching geometry at RAM1 write, CP0 check and XIP projection")
    need(setup_geometry(16000,15,multiplier)==(240,480,512), "nominal capture geometry")
    print("Verified: four local voice geometries, stock near-tag order and 16 kHz/15 ms nominal join")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")


if __name__ == "__main__":
    main()
