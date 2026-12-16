#!/usr/bin/env python3
"""Verify the nominal HC record handoff, EQ append and type-1 filter design."""
from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from math import cos, isclose, pi, sin, sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

XIP, XIP_DATA = 0x0C018000, 0x2C018000
DATA = (
    (0x0671F0, 0x0671F4, "live-record-consumer"),
    (0x067794, 0x067798, "side-selector"),
    (0x0695A4, 0x0695A8, "refresh-callback"),
    (0x072EB8, 0x072EC0, "template-and-live-pointers"),
    (0x07AFC8, 0x07AFCC, "enable-read-pointer"),
    (0x07AFD4, 0x07AFD8, "enable-write-pointer"),
    (0x095720, 0x095724, "type1-angle"),
    (0x19DEDC, 0x19DEE0, "power-veneer"),
    (0x1C0520, 0x1C0570, "flash-template"),
)
ROWS = (
    (0,0x00000000,0x44160000,0x3F34FDF4),
    (1,0x00000000,0x44960000,0x3F99999A),
    (1,0x00000000,0x45160000,0x3F99999A),
    (1,0x00000000,0x45960000,0x3F99999A),
    (2,0x00000000,0x45FA0000,0x3F34FDF4),
)
OPS = """
0c08ace2 bl #0xc092fcc
0c08acfc movs r2, #6
0c08acfe add r1, sp, #0xe8
0c08ad00 add r7, sp, #0xfc
0c08ad02 bl #0xc0937f0
0c08ad06 movs r2, #6
0c08ad08 mov r1, r7
0c08ad0c bl #0xc0937f0
0c08ad10 movs r2, #0x50
0c08ad16 bl #0xc1b5710
0c08ad1c add r5, sp, #0xe8
0c08ad1e bl #0xc07f78c
0c08ad22 cmp r0, #0
0c08ad24 beq.w #0xc08ae62
0c08ad28 ldr r3, [r5, #0x14]
0c08ad2a str r3, [r6, #4]
0c08ad2c adds r5, #4
0c08ad2e cmp r5, r7
0c08ad30 add.w r6, r6, #0x10
0c08ad34 bne #0xc08ad1e
0c08ad36 b #0xc08ae54
0c08ad38 bl #0xc092fcc
0c08ad3c movs r2, #0x50
0c08ad42 bl #0xc1b5710
0c08ad46 bl #0xc0847f8
0c08ae54 bl #0xc0847f8
0c08ae62 ldr r3, [r5]
0c08ae64 str r3, [r6, #4]
0c08ae66 b #0xc08ad2c
0c07f78e ldrb r0, [r3]
0c092fcc movs r2, #1
0c092fd0 strb r2, [r3]
0c092fc2 ldrb r0, [r3]
0c0847f8 b.w #0xc081370
0c08137e movs r3, #0x26
0c081382 str r3, [sp, #0xc]
0c081384 bl #0xc07f7f8
0c0814ec movs r0, #0x26
0c0814ee bl #0xc07f8d4
0c07f8d8 ittte ls
0c07f8de str.w r1, [r2, r3, lsl #2]
0c07ffe6 bl #0xc08477c
0c07ffec pop {r3, pc}
0c084780 bl #0xc077e04
0c084784 cbnz r0, #0xc08478c
0c08479a bl #0xc1a8450
0c1a8452 movs r0, #2
0c1a8454 b.w #0xc1a83e4
0c1a83f2 ldrb r3, [r3]
0c1a83f4 cbz r3, #0xc1a841c
0c1a8422 bl #0xc1a82c0
0c1a835a bl #0xc07f060
0c1a835e cbz r0, #0xc1a836a
0c1a8360 ldr r0, [r4, #8]
0c1a8362 ldr r5, [r5, #8]
0c1a8364 adds r3, r0, r5
0c1a8366 cmp r3, #0x27
0c1a8368 ble #0xc1a83ac
0c1a83ac add.w r0, r4, r0, lsl #4
0c1a83b0 lsls r2, r5, #4
0c1a83b2 add r1, sp, #0x10
0c1a83b4 adds r0, #0xc
0c1a83b6 bl #0xc1b5710
0c1a83be str r3, [r4, #8]
0c07f090 bl #0xc092fc0
0c07f094 cmp r0, #0
0c07f096 beq.w #0xc07f1d6
0c07f0ba cmp r1, #6
0c07f0dc ldr.w ip, [r2, #8]
0c07f0e0 ldr r6, [r2, #4]
0c07f0e2 ldr r4, [r2, #0xc]
0c07f0e4 ldrb.w lr, [r2]
0c07f0f2 cmp r1, #5
0c07f0f4 strb lr, [r0], #0xd
0c07f0f8 add.w r2, r2, #0x10
0c07f0fc str ip, [r3, #-0x8f]
0c07f100 str r6, [r3, #-0x93]
0c07f104 str r4, [r3, #-0x8b]
0c07f108 bne #0xc07f0d8
0c07f17c ldrb r2, [r3]
0c07f182 ldr.w r4, [r3, #1]
0c07f198 ldr.w r2, [r3, #5]
0c07f1b6 str r4, [r7, #0x10]
0c07f1b8 ldr.w r4, [r3, #9]
0c07f1be str r4, [r7, #0x18]
0c07f1c4 str r4, [r7, #0x14]
0c07f1c8 strb r4, [r7, #0xc]
0c07f1ca str r2, [r5, #8]
0c07f1cc adds r3, #0xd
0c1a8414 bl #0xc1a39b0
0c1a39c0 bl #0xc1a38c0
0c1a390c bl #0xc0ad938
0c1a3936 bl #0xc0b2ac0
0c0ada58 vldr s1, [r7, #0x14]
0c0ada5c vcmpe.f32 s1, s23
0c0ada64 bmi.w #0xc0adbae
0c0adbae vldr s2, [r7, #0x18]
0c0adbb2 vdiv.f32 s1, s1, s24
0c0adbb6 vldr s0, [r7, #0x10]
0c0adbba ldrb r0, [r7, #0xc]
0c0adbbe bl #0xc0ad830
0c0ad848 cmp r0, #1
0c0ad84a beq #0xc0ad8e8
0c0ad8f2 b.w #0xc0ad668
0c0ad66c vmov.f32 s15, #2.000000e+01
0c0ad672 vmov.f32 s0, #1.000000e+01
0c0ad67e vdiv.f32 s1, s14, s15
0c0ad688 bl #0xc1b5ed0
0c0ad696 vsqrt.f32 s19, s0
0c0ad69e vmul.f32 s18, s18, s15
0c0ad6a6 bl #0xc1b2fb0
0c0ad6aa vadd.f32 s17, s17, s17
0c0ad6ba vdiv.f32 s18, s15, s17
0c0ad6be bl #0xc1b2f28
0c0ad6c2 vdiv.f32 s14, s18, s19
0c0ad6d2 vfma.f32 s13, s18, s19
0c0ad6d6 vstr s16, [r4]
0c0ad6da vfms.f32 s10, s18, s19
0c0ad6de vmul.f32 s0, s0, s15
0c0ad6e2 vadd.f32 s15, s14, s16
0c0ad6e6 vsub.f32 s16, s16, s14
0c0ad6ea vdiv.f32 s12, s13, s15
0c0ad6ee vdiv.f32 s14, s0, s15
0c0ad6f2 vdiv.f32 s11, s16, s15
0c0ad6f6 vdiv.f32 s13, s10, s15
0c0ad6fa vstr s14, [r4, #4]
0c0ad6fe vstr s11, [r4, #8]
0c0ad702 vstr s12, [r4, #0xc]
0c0ad706 vstr s14, [r4, #0x10]
0c0ad70a vstr s13, [r4, #0x14]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def peak(g, f, q, rate):
    """Ideal peaking coefficients and same-frequency single-section gain."""
    w=2*pi*f/rate
    a=sqrt(10**(g/20))
    alpha=sin(w)/(2*q)
    d=1+alpha/a
    c=-2*cos(w)/d
    num=((1+alpha*a)/d,c,(1-alpha*a)/d)
    den=(1,c,(1-alpha/a)/d)
    delay=exp(-1j*w)
    ratio=abs(sum(k*delay**n for n,k in enumerate(num))/sum(k*delay**n for n,k in enumerate(den)))
    return num,den,ratio


def verify(image):
    need(sha256(image).hexdigest()==DIGEST,"unpacked image SHA-256")
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    md.detail=True

    def decode(v):
        p=v-XIP
        return next(md.disasm(image[p:p+4],v,count=1),None)

    def word(p,fmt="I"):
        return unpack_from("<"+fmt,image,p)

    def literal(v,p,x,m="ldr"):
        i=decode(v)
        need(i is not None and i.mnemonic.split(".")[0]==m,f"literal load {v:#x}")
        o=i.operands[-1]
        need(o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC,f"PC literal {v:#x}")
        need(((v+4)&~3)+o.mem.disp-XIP==p and word(p)[0]==x,f"literal {v:#x}")

    for line in OPS.strip().splitlines():
        p,m,o=line.split(maxsplit=2)
        i=decode(int(p,16))
        need(i is not None and (i.mnemonic,i.op_str)==(m,o),line)
    for v,p,x,m in (
        (0x0C08AD12,0x072EB8,XIP_DATA+0x1C0520,"ldr"),
        (0x0C08AD14,0x072EBC,0x200C83A4,"ldr"),
        (0x0C08AD1A,0x072EBC,0x200C83A4,"ldr"),
        (0x0C08AD3E,0x072EB8,XIP_DATA+0x1C0520,"ldr"),
        (0x0C08AD40,0x072EBC,0x200C83A4,"ldr"),
        (0x0C07F0D4,0x0671F0,0x200C83A4,"ldr"),
        (0x0C07F78C,0x067794,0x200D21D6,"ldr"),
        (0x0C0814EA,0x0695A4,0x0C07FFE5,"ldr"),
        (0x0C092FC0,0x07AFC8,0x200D5F31,"ldr"),
        (0x0C092FCE,0x07AFD4,0x200D5F31,"ldr"),
        (0x0C0AD69A,0x095720,0x40C90FDB,"vldr"),
        (0x0C1B5ED2,0x19DEDC,0x002BA0ED,"ldr"),
    ):
        literal(v,p,x,m)
    for v,m,o in ((0x0C1B5ED4,"mov","ip, r0"),(0x0C1B5ED8,"bx","ip")):
        i=decode(v)
        need(i is not None and (i.mnemonic,i.op_str)==(m,o),f"power veneer {v:#x}")
    for n,row in enumerate(ROWS):
        need(word(0x1C0520+16*n,"4I")==row,f"exact template row {n}")
    need(image[0x1C0520:0x1C0570]==image[0x23E328:0x23E378],"copy of initial HC rows")
    need(max(word(0x23EC60,"48f"))==3.0,"nominal lookup values are well inside the ordinary gain range")
    b,a,r=peak(0,2400,1.2,46875)
    need(a==b and r==1,"synthetic unity condition")
    _,_,r=peak(6,2400,1.2,46875)
    need(isclose(r,10**(6/20),abs_tol=1e-12),"synthetic center gain")
    need(sum(z-a for a,z,_ in DATA)==116,"documented span total")
    print("Verified: HC record handoff, playback EQ append, type-1 peak, and 116 typed bytes.")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")
