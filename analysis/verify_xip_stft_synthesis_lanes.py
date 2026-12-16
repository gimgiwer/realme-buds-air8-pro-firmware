#!/usr/bin/env python3
"""Verify the stored synthesis methods, normal inverse FFT and per-lane overlap."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

XIP, XIP_DATA = 0x0C018000, 0x2C018000
DATA = (
    (0x19D6BC, 0x19D6C0, "history-shift-veneer"),
    (0x1A99BD, 0x1A99C5, "setup-name"),
    (0x207100, 0x207108, "method-pair"),
)
OPS = """
0c108700 ldrh r3, [r6, #0x12]
0c108702 ldrh r7, [r6, #0x14]
0c108704 cmp r7, r3
0c108706 beq #0xc108712
0c10871c ldr r3, [r6, #0xc]
0c108722 lsls r1, r7, #2
0c108726 ldrh.w sb, [r3, #6]
0c108734 cmp r8, r7
0c108736 blt #0xc108748
0c10873a str r3, [r4]
0c10873c ldr r3, [r5, #0x34]
0c10873e str r7, [r4, #0x10]
0c108740 strd r5, r6, [r4, #4]
0c108744 str r3, [r4, #0xc]
0c108748 ldrh.w r2, [r5, #0x48]
0c10874c ldrh.w r1, [r5, #0x4a]
0c108750 mov r3, sb
0c108754 bl #0xc108468
0c108758 str.w r0, [r6, r8, lsl #2]
0c108760 add.w r8, r8, #1
0c108764 b #0xc108734
0c107cda lsls r1, r2, #1
0c107cde strh.w r1, [r4, #0x4e]
0c107ce2 strh.w r2, [r4, #0x4c]
0c107d18 str r0, [r4, #0x38]
0c107a90 add.w r0, sb, #4
0c108498 lsrs r1, r5, #8
0c10849c mul r1, r7, r1
0c1084a2 bl #0xc106bf8
0c1084a6 str r0, [r4]
0c1084aa strh.w r8, [r4, #6]
0c1084ae strh r7, [r4, #8]
0c1084b0 strh r5, [r4, #4]
0c108774 ldr r7, [r0, #0x10]
0c10877a add.w r8, r1, r7, lsl #2
0c108780 cmp r4, r7
0c108784 movs r0, #0
0c10878a ldr.w r2, [r6, r4, lsl #2]
0c10878e ldr r3, [r8], #4
0c108792 ldr r1, [r5, #8]
0c108794 ldr r0, [r5, #0xc]
0c108796 ldr.w r1, [r1, r4, lsl #2]
0c10879a adds r3, #8
0c10879c adds r2, #8
0c10879e bl #0xc1085ac
0c1087a2 adds r4, #1
0c1087a4 b #0xc108780
0c1085b0 mov r4, r1
0c1085b2 ldrh r1, [r1, #4]
0c1085b4 movw ip, #0x804
0c1085b8 cmp r1, ip
0c1085bc bne #0xc1085d0
0c1085c0 ldrh r0, [r2, #8]
0c1085c2 cmp r0, r1
0c1085c4 bne #0xc1085d0
0c1085c6 ldrh r0, [r3, #8]
0c1085c8 movw r1, #0x403
0c1085cc cmp r0, r1
0c1085ce beq #0xc1085d6
0c1085d6 add.w r7, r5, #0x10
0c1085da ldrsh.w r8, [r4, #6]
0c1085de ldr r0, [r5, #4]
0c1085e2 mov r1, r2
0c1085e4 mov r2, r7
0c1085e6 bl #0xc108448
0c1085ea ldr r4, [r4]
0c1085ec lsl.w r6, r8, #2
0c1085f0 add.w r1, r4, r8, lsl #2
0c1085f4 mov r2, r6
0c1085f6 mov r0, r4
0c1085f8 bl #0xc1b56b0
002b3018 b.w #0x2bcdec
002bcdec cmp r0, r1
002bcdf4 bls #0x2bcdfc
002bcdfa bhi #0x2bce0c
002bce14 pop {r4, pc}
0c1085fc ldr r0, [r5]
0c1085fe mov r2, r4
0c108600 mov r1, r7
0c108602 bl #0xc108974
0c108608 ldr r0, [r3]
0c10860a mov r2, r6
0c10860c mov r1, r4
0c108614 b.w #0xc1b6510
0c108414 strd r1, r2, [r4, #4]
0c10844a ldr r3, [r0, #8]
0c10844e ldr r0, [r0]
0c108450 bx r3
002042d0 ldr.w r8, [r0]
002042d4 ldr r3, [r1]
002042d6 ldr r4, [r0, #0xc]
002042d8 ldr r5, [r2]
002042da add.w lr, r8, r8, lsr #31
002042e0 asr.w lr, lr, #1
002042e4 ldr r2, [r3]
002042e8 str r2, [r4]
002042ea add.w r2, r3, lr, lsl #3
002042f2 ldr r2, [r2]
002042f4 str r2, [r4, #4]
002042fc movs r2, #1
002042fe ldr r1, [r3, #8]
00204300 str.w r1, [ip, #8]
00204304 vldr s15, [r3, #0xc]
0020430e vneg.f32 s15, s15
00204312 cmp lr, r2
00204314 vstr s15, [ip, #4]
00204318 add.w r3, r3, #8
0020431c bgt #0x2042fe
00204326 mov.w r1, #-1
0020432a mov r0, r8
0020432c bl #0x203c2c
00204330 vmov s15, r8
00204334 vcvt.f32.s32 s15, s15
00204338 vmov.f32 s13, #2.000000e+00
0020433c vdiv.f32 s14, s13, s15
00204342 add.w r8, r4, r8, lsl #2
00204346 vldmia r3!, {s15}
0020434a vmul.f32 s15, s14, s15
0020434e cmp r8, r3
00204350 vstmia r5!, {s15}
00204354 bne #0x204346
0c108810 str r3, [r0, #0x10]
0c108976 ldr r4, [r0, #0x10]
0c108978 ldr r3, [r0, #8]
0c108982 bx ip
0c1089d0 asrs r3, r3, #1
0c1089d2 ldr r1, [r1]
0c1089d8 add.w ip, r0, r3, lsl #2
0c1089dc add.w r4, r1, r3, lsl #2
0c1089e0 add.w lr, r2, r3, lsl #2
0c1089e8 vldmia r1!, {s11}
0c1089ec vldr s14, [r2]
0c1089f0 vldmia r0!, {s12}
0c1089f4 vldmia r3!, {s15}
0c1089f8 vldmia ip!, {s13}
0c1089fc vfma.f32 s14, s11, s12
0c108a02 vmul.f32 s15, s15, s13
0c108a06 vstmia r2!, {s14}
0c108a0a vstmia lr!, {s15}
0c107cb6 ldrh.w r2, [r8, #0x10]
0c107cc0 cmp r2, #0xf0
0c107cc2 beq.w #0xc107e8a
0c107e8a mov.w r1, #0x200
0c107e8e b #0xc107cde
0c107d14 bl #0xc1084c0
0c1084c4 mov r5, r2
0c1084c6 mov r6, r1
0c1084f4 mov r2, r6
0c1084fc bl #0xc1083e0
0c108500 lsls r3, r5, #1
0c108502 uxth r1, r3
0c10850c bl #0xc1087e8
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def pack_even(bins):
    return [bins[0][0], bins[-1][0], *(v for r,i in bins[1:-1] for v in (r,-i))]


def overlap(weights, fresh, tail):
    hop = len(tail)
    head = [weights[j]*fresh[j]+tail[j] for j in range(hop)]
    new_tail = [weights[j]*fresh[j] for j in range(hop,len(weights))]
    return head, new_tail


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def phys(v):
        if v>=XIP:
            return v-XIP
        if 0x00200B80<=v<0x0020E500:
            return 0x01DCA8+v-0x00200B80
        if 0x002B0200<=v<0x002B96F8:
            return 0x0020B0+v-0x002B0200
        if 0x002B9B20<=v<0x002C80F0:
            return 0x00B5A8+v-0x002B9B20
        raise ValueError(f"unmapped witness {v:#x}")

    def decode(v):
        p = phys(v)
        return next(md.disasm(image[p:p+4], v, count=1),None)

    def word(p, fmt="I"):
        return unpack_from("<"+fmt, image, p)

    def literal(v,p,x):
        i=decode(v)
        need(i is not None, f"literal instruction {v:#x}")
        o=i.operands[-1]
        need(i.mnemonic.split(".")[0]=="ldr" and o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC,
             f"PC-relative load {v:#x}")
        need(phys(((v+4)&~3)+o.mem.disp)==p and word(p)[0]==x, f"literal at {v:#x}")

    for line in OPS.strip().splitlines():
        p,m,o = line.split(maxsplit=2)
        i=decode(int(p,16))
        need(i is not None and (i.mnemonic,i.op_str)==(m,o),line)
    need(word(0x206EC0,"2I")==(0x2C21F100,0x010010), "synthesis module descriptor")
    need(word(0x207100,"2I")==(0x0C1086ED,0x0C108771), "synthesis methods")
    literal(0x0C1086F4,0x0F0768,0x2C1C19BD)
    literal(0x0C108738,0x0F076C,0x2C21F100)
    literal(0x0C10840E,0x0F042C,0x002042CD)
    literal(0x0C10880E,0x0F0958,0x0C1089D1)
    literal(0x0C1B56B2,0x19D6BC,0x002B3019)
    i = decode(0x0C1B56B8)
    need(i is not None and (i.mnemonic,i.op_str)==("bx","ip"), "shift veneer branch")
    p=0x2C1C19BD-XIP_DATA
    need(image[p:p+8]==b"t2f_ctl\0", "exact setup label and NUL")
    need(sum(b-a for a,b,_ in DATA)==20, "documented span total")
    need(pack_even([(8,9),(3,2),(4,7)])==[8,4,3,-2], "synthetic packed FFT bins")
    need(overlap([0,0.5,1,0.5],[2,4,6,8],[10,20])==([10,22],[6,4]), "synthetic overlap")
    print("Verified: synthesis lane pairing, inverse packing and scale, overlap, and 20 typed bytes.")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")
