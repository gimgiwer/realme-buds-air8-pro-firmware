#!/usr/bin/env python3
"""Verify nominal sensor event and AEC workspace methods and dimensions."""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = (
    (0x1D264C, 0x1D2650, "event release handle"),
    (0x1D2684, 0x1D2688, "event request handle"),
    (0x1D27C0, 0x1D27C4, "AEC release handle"),
    (0x1D27F8, 0x1D27FC, "AEC request handle"),
    (0x1D28F4, 0x1D28F8, "AEC table operand"),
    (0x1D2FA4, 0x1D2FA8, "event table operand"),
    (0x1D4F94, 0x1D4F98, "AEC partition seed scale"),
    (0x1E7548, 0x1E7554, "event methods"),
    (0x1E7560, 0x1E756C, "AEC methods"),
)
OPS = """
54a02e bl #0x549a50
54a032 movs r1, #0xf0
54a034 mov r2, r0
54a036 mov.w r0, #0x7d00
54a03a bl #0x54a8c0
54a04e movs r1, #0xf0
54a054 mov.w r0, #0x7d00
54a05a bl #0x4c87cc
549a52 bx lr
5497a2 mov r1, r0
5497a4 ldr r0, [r3]
5497a6 b.w #0x546ae8
5497f2 mul r2, r1, r0
5497fc bl #0x5497b0
549802 movs r1, #0
549804 ldr r2, [sp, #4]
549806 bl #0x554cd6
549816 bl #0x5497b0
54981c movs r1, #0
54981e ldr r2, [sp, #4]
549820 bl #0x554cd6
549916 mov r1, r0
549918 ldr r0, [r3]
54991a b.w #0x546ae8
549966 mul r2, r1, r0
549970 bl #0x549924
549976 movs r1, #0
549978 ldr r2, [sp, #4]
54997a bl #0x554cd6
54998a bl #0x549924
549990 movs r1, #0
549992 ldr r2, [sp, #4]
549994 bl #0x554cd6
4c87d2 mov r6, r3
4c87f4 ldr r2, [r6, #4]
4c87f6 movs r0, #1
4c87f8 movs r1, #0xfc
4c87fe blx r2
4c8800 str r6, [r0]
4c8808 movs r1, #0x78
4c880c mov.w r0, #0x3e80
4c8810 strd r0, r1, [r4, #0x14]
4c881a strd r5, r7, [r4, #0xc]
4c881e bl #0x54f070
4c8822 lsls r1, r0, #1
4c8828 adds r2, r0, #1
4c882c stm r3!, {r1, r2, r5}
4c882e lsls r0, r0, #3
4c8838 str.w r0, [r4, #0xf8]
4c883c ldr r2, [r1, #4]
4c883e movs r1, #1
4c8840 blx r2
4c8846 str.w r0, [r4, #0xf4]
4c884a cmp r1, r2
4c884c bne #0x4c8854
4c885a ldr r0, [r4, #0x18]
4c885e movs r1, #4
4c8860 blx r2
4c8868 str r0, [r4, #0x30]
4c8882 ldr r0, [r4, #0x18]
4c8888 blx r2
4c8890 str r0, [r4, #0x34]
4c88aa ldr r0, [r4, #0x18]
4c88b0 blx r2
4c88b8 str r0, [r4, #0x38]
4c88d2 ldr r0, [r4, #0x18]
4c88d8 blx r2
4c88e0 str r0, [r4, #0x3c]
4c88fa ldr r0, [r4, #0x40]
4c88fc ldr r2, [r1, #4]
4c8902 movs r1, #4
4c8904 blx r2
4c8906 str r0, [r4, #0x50]
4c8a50 ldr r0, [r4, #0x40]
4c8a52 ldr r1, [r1]
4c8a54 bl #0x557818
4c8a58 str r0, [r4, #0x58]
4c8a62 subs r0, r2, r1
4c8a64 movs r1, #4
4c8a68 blx r3
4c8a6c str r0, [r4, #0x60]
4c8a6e ldr r0, [r4, #0x40]
4c8a74 blx r2
4c8a76 str r0, [r4, #0x64]
4c8a82 add.w r0, r6, r0, asr #1
4c8a88 blx r2
4c8a8a str r0, [r4, #0x68]
4c8a94 subs r0, r2, r1
4c8a98 blx r3
4c8a9c str r0, [r4, #0x6c]
4c8a9e ldr r0, [r4, #0x40]
4c8aa4 blx r2
4c8aa6 str r0, [r4, #0x70]
4c8ab2 add.w r0, r6, r0, asr #1
4c8ab8 blx r2
4c8aba str r0, [r4, #0x74]
4c8ac4 subs r0, r2, r1
4c8ac8 blx r3
4c8acc str r0, [r4, #0x78]
4c8ace ldr r0, [r4, #0x40]
4c8ad4 blx r2
4c8ad6 str r0, [r4, #0x7c]
4c8ae2 add.w r0, r6, r0, asr #1
4c8ae8 blx r2
4c8aee str.w r0, [r4, #0x80]
54f070 movs r2, #1
54f074 cmp.w r0, r2, lsl #1
54f07e cmp.w r0, r2, lsl #2
54f088 cmp.w r0, r2, lsl #3
54f092 cmp.w r0, r2, lsl #4
54f09a mov r2, r1
54f0a2 b #0x54f074
55781c movs r0, #0xc
557820 blx r1
557822 mov r1, r5
557824 mov r2, r4
557828 bl #0x4cdc84
4cdc92 add.w r0, r1, r1, lsl #1
4cdc98 lsls r0, r0, #2
4cdc9e blx r2
4cdca0 str r0, [r6, #4]
4cdca2 movs r0, #0x80
4cdca4 blx r5
4cdcaa str r0, [r6, #8]
54a154 bl #0x4c8bb8
4c8c0a ldr r1, [r1, #8]
4c8c0c blx r1
4c8c4c ldr r1, [r1, #8]
4c8c4e blx r1
4c8c62 ldrb r0, [r4, #0x1c]
4c8c64 cbz r0, #0x4c8c9e
4c8c6c blx r1
4c8c96 blx r1
4c8ca0 ldr r1, [r0, #8]
4c8ca8 bx r1
54a8d0 mov r4, r2
54a8e6 ldr r1, [r4]
54a8e8 movs r0, #0x18
54a8ea blx r1
54a8ee str r4, [r0]
54a8f0 str r6, [r0, #8]
54a8f2 movs r0, #0
54a8f4 strd r0, r0, [sp, #0x10]
54a8f8 strd r0, r0, [sp, #8]
54a8fc add r3, sp, #8
54a902 movs r2, #1
54a904 str r4, [sp]
54a906 bl #0x54ba68
54a90e lsls r6, r6, #2
54a912 blx r1
54a914 str r0, [r5, #0xc]
54a91a blx r1
54a91c str r0, [r5, #0x10]
54a922 blx r1
54a92c str r0, [r5, #0x14]
54ba6e ldr r7, [sp, #0x20]
54ba72 ldr r1, [r7]
54ba76 movs r0, #0xa4
54ba7c blx r1
54ba7e str r7, [r0]
54ba82 ldrb r0, [r6]
54ba84 strb r0, [r4, #4]
54ba86 ldrb r0, [r6, #1]
54ba88 strb r0, [r4, #5]
54ba8c strd sb, r5, [r4, #0x10]
54ba92 mov r0, sb
54ba94 bl #0x54f070
54ba9a lsls r1, r0, #1
54ba9c rsb r2, r2, r0, lsl #1
54baa2 strd r1, r0, [r4, #0x18]
54baa6 str r2, [r4, #0x20]
54baaa lsls r0, r2, #2
54baac blx r1
54baae str r0, [r4, #0x24]
54bab6 lsls r0, r1, #2
54bab8 blx r2
54babc str r0, [r4, #0x28]
54bac0 lsl.w r0, sb, #2
54bac4 blx r1
54bac6 str r0, [r4, #0x2c]
54bace lsls r0, r1, #2
54bad0 blx r2
54bad2 str r0, [r4, #0x30]
54bada lsls r0, r1, #2
54badc blx r2
54bade str r0, [r4, #0x34]
54bae6 lsls r0, r1, #2
54bae8 blx r2
54baea str r0, [r4, #0x38]
54baf0 lsls r6, r5, #2
54baf4 mul r0, r1, r6
54baf8 blx r2
54bafa str r0, [r4, #0x3c]
54bb02 mul r0, r1, r6
54bb06 blx r2
54bb08 str r0, [r4, #0x40]
54bb0e movs r7, #4
54bb12 add.w r0, r7, r1, lsl #2
54bb16 blx r2
54bb18 str r0, [r4, #0x44]
54bb20 add.w r0, r7, r1, lsl #2
54bb24 blx r2
54bb26 ldrb r1, [r4, #5]
54bb28 str r0, [r4, #0x48]
54bb2a cbz r1, #0x54bb96
54bb9a mov r0, r6
54bb9c blx r1
54bc28 str.w r0, [r4, #0x88]
54bc38 str r1, [r4, #0x5c]
54bc60 ldr r3, [r4, #0x48]
54bc62 str r1, [r3, r0]
54bc66 cmp r2, r3
54bc68 bge #0x54bc9a
54bc98 blt #0x54bc60
54bc9a ldr.w r0, [r4, #0x88]
54bc9e movw r1, #0x3333
54bca2 movt r1, #0x3f33
54bca6 str r1, [r0]
54bcb0 str r0, [r4, #0x70]
54be40 subs r1, r5, #1
54be4a vldr s2, [r2]
54be4e vldr s4, [r4, #0x70]
54be52 vmul.f32 s2, s2, s0
54be58 vdiv.f32 s2, s2, s4
54be5c vstr s2, [r2]
54bf26 ldrb r0, [r4, #5]
54bf28 cbz r0, #0x54bf62
54bf64 ldr r0, [r4, #0x18]
54bf66 movs r1, #1
54bf68 bl #0x54f394
54bf6c str.w r0, [r4, #0x98]
54bf76 lsls r0, r1, #2
54bf78 blx r2
54bf7a str.w r0, [r4, #0x9c]
54bf84 lsls r0, r1, #2
54bf86 blx r2
54bf8a str.w r0, [r4, #0xa0]
54bf9e str r0, [r3, #-0x8]
54bfa6 str r0, [r3, #-0x8]
54bfec blt #0x54bf98
54c0a8 movt r1, #0x4120
54c0b0 ldr r3, [r4, #0x44]
54c0b2 str r1, [r3, r0]
54c0b6 cmp r2, r3
54c0b8 bge #0x54c0ea
54c0e8 blt #0x54c0b0
54f39a ldr r1, [r2]
54f39e movs r0, #0x2c
54f3a2 blx r1
54f3a6 str r7, [r0, #0x28]
54f3aa lsls r6, r4, #2
54f3b0 blx r1
54f3b2 ldr r1, [r5, #0x28]
54f3b4 str r0, [r5, #4]
54f3b6 cbz r1, #0x54f3c4
54f3be blx r1
54f3c8 str r0, [r5, #8]
54f3ce bl #0x541094
54a13a bl #0x54a97c
54a98e bl #0x54c0f8
54a996 ldr r1, [r1, #8]
54a998 blx r1
54a9a0 blx r1
54a9a8 blx r1
54a9b4 bx r1
54c100 ldr r1, [r1, #8]
54c102 blx r1
54c14c ldrb r0, [r4, #5]
54c14e cbz r0, #0x54c192
54c1b4 bl #0x54f3ec
54c1c2 bx r1
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def off(v):
        if 0x00540000 <= v < 0x00557DE0:
            return 0x1C8EA0 + v - 0x00540000
        if 0x004C0000 <= v < 0x004D2B60:
            return 0x1E780C + v - 0x004C0000
        if 0x20300140 <= v < 0x20306CAC:
            return 0x1E0CA0 + v - 0x20300140
        raise ValueError(f"unmapped witness {v:#x}")

    def decode(v):
        p = off(v)
        return next(md.disasm(image[p:p+4], v, count=1), None)

    def literal(v, p, x, mnemonic="ldr"):
        it = decode(v)
        need(it is not None and it.mnemonic.split(".")[0] == mnemonic, f"literal {v:#x}")
        o = it.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC literal {v:#x}")
        need(((v+4) & ~3)+o.mem.disp == p, f"literal address {v:#x}")
        need(unpack_from("<I", image, off(p))[0] == x, f"literal value {v:#x}")

    for line in OPS.strip().splitlines():
        p,m,o = line.split(maxsplit=2)
        it = decode(int(p,16))
        need(it is not None and (it.mnemonic,it.op_str) == (m,o), line)
    for v,p,x in (
        (0x5497A0,0x5497AC,0x20313360),(0x5497B4,0x5497E4,0x20313360),
        (0x549914,0x549920,0x20313364),(0x549928,0x549958,0x20313364),
        (0x549A50,0x549A54,0x20306A00),(0x54A058,0x54A104,0x203069E8),
    ):
        literal(v,p,x)
    literal(0x54BE46,0x54C0F4,0x3F4CCCCD,"vldr")
    need(off(0x203069E8)==0x1E7548 and off(0x20306A00)==0x1E7560, "table file locations")
    for p,w in (
        (0x1E7548,(0x549811,0x5497F1,0x5497A1)),
        (0x1E7560,(0x549985,0x549965,0x549915)),
    ):
        need(unpack_from("<3I",image,p)==w,f"exact methods at {p:#x}")

    def dimensions(h):
        n = 2 * (1 << (h-1).bit_length())
        return n,n-h,n//2+1

    event_h = 120
    n,history,bins = dimensions(event_h)
    need((n,history,bins)==(256,136,129),"ordinary event dimensions")
    event_direct = 252 + 4*n + 4*4*event_h + 4*n + 3*4*(history+n+bins)
    event_fft = 12 + 12*n + 128
    need((event_direct,event_fft,event_direct+event_fft)==(10472,3212,13684),
         "scoped event requests")

    aec_h,p = 240,1
    n,history,bins = dimensions(aec_h)
    need((n,history,bins)==(512,272,257),"ordinary AEC dimensions")
    core = 164 + 4*(2*history+aec_h+5*n+2*p*n+2*bins+p)
    fft = 44 + 2*4*n
    wrapper = 24 + 3*4*aec_h
    need((core+fft,wrapper,core+fft+wrapper)==(23836,2904,26740),"nominal AEC requests")
    aec_seed = unpack("<f",pack("<I",0x3F333333))[0]
    weight = unpack_from("<f",image,0x1D4F94)[0]
    need(pack("<f",f32(f32(aec_seed*weight)/aec_seed))==pack("<I",0x3F4CCCCD),
         "exact P=1 binary32 seed")
    need(all(b<=c for (_,b,_),(c,_,_) in pairwise(DATA)),"disjoint spans")
    need(len(DATA)==9 and sum(z-a for a,z,_ in DATA)==52,"52 new data bytes")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError,ValueError) as exc:
        parser.exit(1,f"{exc}\n")
    print("OK: sensor event and AEC method tables, local workspace arithmetic; 9 spans / 52 bytes")


if __name__ == "__main__":
    main()
