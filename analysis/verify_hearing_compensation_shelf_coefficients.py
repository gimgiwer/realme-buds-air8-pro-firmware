#!/usr/bin/env python3
"""Verify nominal shelf design, coefficient scaling and stored word order."""
from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from math import cos, isclose, pi, sin, sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

XIP, RAM2_CODE, RAM2_FILE = 0x0C018000, 0x002B9B20, 0x00B5A8
DATA = (
    (0x0954E0, 0x0954E4, "low-angle"),
    (0x095664, 0x095668, "high-angle"),
    (0x095C40, 0x095C4C, "compiler-scale-pool"),
    (0x19D69C, 0x19D6A0, "widen-veneer"),
    (0x19D7CC, 0x19D7D0, "multiply-veneer"),
    (0x19E0AC, 0x19E0B0, "truncate-veneer"),
)
OPS = """
0c0adbbe bl #0xc0ad830
0c0ad846 cbz r0, #0xc0ad8c2
0c0ad84c cmp r0, #2
0c0ad84e beq #0xc0ad8f6
0c0ad8cc b.w #0xc0ad36c
0c0ad900 b.w #0xc0ad4e4
0c0ad370 vmov.f32 s15, #2.000000e+01
0c0ad376 vmov.f32 s0, #1.000000e+01
0c0ad37e vmov.f32 s19, s1
0c0ad382 vdiv.f32 s1, s14, s15
0c0ad386 vmov.f32 s16, s2
0c0ad38c bl #0xc1b5ed0
0c0ad39a vsqrt.f32 s17, s0
0c0ad3a2 vmul.f32 s19, s19, s15
0c0ad3aa bl #0xc1b2fb0
0c0ad3b6 vadd.f32 s16, s16, s16
0c0ad3be vadd.f32 s23, s17, s18
0c0ad3c2 vdiv.f32 s22, s15, s16
0c0ad3c6 vsub.f32 s18, s17, s18
0c0ad3ca bl #0xc1b2f28
0c0ad3d2 vmul.f32 s16, s18, s0
0c0ad3de vadd.f32 s21, s23, s16
0c0ad3e4 vsqrt.f32 s15, s17
0c0ad3e8 vsub.f32 s16, s23, s16
0c0ad3ec vadd.f32 s15, s15, s15
0c0ad3fc vfma.f32 s24, s23, s0
0c0ad400 vmov.f32 s13, #-2.000000e+00
0c0ad404 vfms.f32 s18, s23, s0
0c0ad408 vadd.f32 s14, s17, s17
0c0ad40c vfma.f32 s20, s22, s15
0c0ad410 vmul.f32 s24, s24, s13
0c0ad414 vmul.f32 s18, s14, s18
0c0ad418 vfma.f32 s19, s22, s15
0c0ad41c vfms.f32 s21, s22, s15
0c0ad420 vmul.f32 s20, s17, s20
0c0ad424 vfms.f32 s16, s15, s22
0c0ad428 vdiv.f32 s15, s18, s19
0c0ad42c vmul.f32 s16, s16, s17
0c0ad430 vdiv.f32 s12, s24, s19
0c0ad434 vdiv.f32 s13, s21, s19
0c0ad438 vdiv.f32 s14, s20, s19
0c0ad43c vstr s15, [r4, #0x10]
0c0ad440 vdiv.f32 s15, s16, s19
0c0ad444 mov.w r3, #0x3f800000
0c0ad448 vstr s12, [r4, #4]
0c0ad44c vstr s13, [r4, #8]
0c0ad450 vstr s14, [r4, #0xc]
0c0ad454 vstr s15, [r4, #0x14]
0c0ad458 str r3, [r4]
0c0ad4ee vmov.f32 s15, #2.000000e+01
0c0ad4f2 vmov.f32 s19, s1
0c0ad4f6 vmov.f32 s0, #1.000000e+01
0c0ad4fa vdiv.f32 s1, s14, s15
0c0ad500 vmov.f32 s16, s2
0c0ad506 bl #0xc1b5ed0
0c0ad514 vsqrt.f32 s18, s0
0c0ad51c vmul.f32 s19, s19, s15
0c0ad524 bl #0xc1b2fb0
0c0ad530 vadd.f32 s16, s16, s16
0c0ad538 vadd.f32 s23, s18, s17
0c0ad53c vdiv.f32 s22, s15, s16
0c0ad540 vsub.f32 s17, s18, s17
0c0ad544 bl #0xc1b2f28
0c0ad54c vmul.f32 s16, s17, s0
0c0ad558 vsub.f32 s21, s23, s16
0c0ad55e vsqrt.f32 s15, s18
0c0ad562 vadd.f32 s16, s23, s16
0c0ad566 vadd.f32 s15, s15, s15
0c0ad56e vmov.f32 s14, #-2.000000e+00
0c0ad57a vfms.f32 s13, s23, s0
0c0ad57e vfma.f32 s17, s23, s0
0c0ad582 vmul.f32 s14, s18, s14
0c0ad586 vfma.f32 s20, s22, s15
0c0ad58a vadd.f32 s13, s13, s13
0c0ad58e vfma.f32 s19, s22, s15
0c0ad592 vfms.f32 s21, s22, s15
0c0ad596 vmul.f32 s17, s14, s17
0c0ad59a vmul.f32 s20, s18, s20
0c0ad59e vfms.f32 s16, s15, s22
0c0ad5a2 vdiv.f32 s15, s17, s19
0c0ad5a6 vmul.f32 s16, s16, s18
0c0ad5aa vdiv.f32 s12, s13, s19
0c0ad5ae mov.w r3, #0x3f800000
0c0ad5b2 vdiv.f32 s13, s21, s19
0c0ad5b6 vdiv.f32 s14, s20, s19
0c0ad5ba vstr s15, [r4, #0x10]
0c0ad5be vdiv.f32 s15, s16, s19
0c0ad5c2 vstr s12, [r4, #4]
0c0ad5c6 vstr s13, [r4, #8]
0c0ad5ca vstr s14, [r4, #0xc]
0c0ad5ce vstr s15, [r4, #0x14]
0c0ad5d2 str r3, [r4]
0c0ada4c mov.w sl, #0
0c0adbc2 ldr r0, [sp, #0x10]
0c0adbc4 bl #0xc1b5690
0c0adbc8 mov r2, sl
0c0adbca mov r3, fp
0c0adbcc bl #0xc1b57c0
0c0adbd0 bl #0xc1b60a0
0c0adbd4 mov sb, r0
0c0adbd6 ldr r0, [sp, #0x14]
0c0adbe8 mov r8, r0
0c0adbea ldr r0, [sp, #0x18]
0c0adbfc vldr s18, [sp, #0x1c]
0c0adc00 vldr s17, [sp, #0x20]
0c0adc04 vldr s16, [sp, #0x24]
0c0adc08 mov r5, r0
0c0adc0a b #0xc0ada94
0c0ada94 cmp r6, #0
0c0ada96 bne.w #0xc0adba0
0c0ada9a vmul.f32 s15, s21, s18
0c0adaa2 vmul.f32 s15, s21, s17
0c0adaaa vmul.f32 s15, s21, s16
0c0adba0 vstr s16, [sp, #8]
0c0adba4 vstr s17, [sp, #4]
0c0adba8 vmov r0, s18
0c0adbac b #0xc0adad0
0c0adad0 strd sb, r8, [r4, #0x10]
0c0adad4 str r5, [r4, #0x18]
0c0adad6 bl #0xc1b5690
0c0adada mov r2, sl
0c0adadc mov r3, fp
0c0adade bl #0xc1b57c0
0c0adae2 bl #0xc1b60a0
0c0adaea str r3, [r4, #4]
0c0adae8 ldr r0, [sp, #4]
0c0adb00 str r3, [r4, #8]
0c0adafe ldr r0, [sp, #8]
0c0adb18 str r3, [r4, #0xc]
0c0adb72 add.w r4, r4, #0x18
0c1a831c ldr.w r2, [r8, #8]
0c1a8326 str r2, [r4, #8]
0c1a8360 ldr r0, [r4, #8]
0c1a83ac add.w r0, r4, r0, lsl #4
0c1a83b4 adds r0, #0xc
0c1a83b6 bl #0xc1b5710
0c0b25d8 ldr.w r4, [ip, #0x14]
0c0b25e0 rsbs r4, r4, #0
0c0b25e2 str.w r4, [r0, r2, lsl #2]
0c0b25e6 ldr.w r4, [ip, #0x18]
0c0b25ee rsbs r4, r4, #0
0c0b25f0 str r4, [r2, #4]
0c0b25f2 ldr.w r4, [ip, #4]
0c0b25f8 str r4, [r2, #0x10]
0c0b25fa ldr.w r5, [ip, #8]
0c0b2600 str r5, [r2, #8]
0c0b2602 ldr.w r5, [ip, #0xc]
0c0b2608 str r5, [r2, #0xc]
002bba1c lsls r2, r0, #1
002bbb0e umull ip, lr, r0, r2
002bc016 lsl.w r3, r1, #0xb
002bc01e orr.w r3, r3, r0, lsr #21
002bc022 tst.w r1, #-0x80000000
002bc026 lsr.w r0, r3, r2
002bc02a it ne
002bc02c rsbs r0, r0, #0
0c0adc3a bl #0xc1b60c0
0c0adc3e nop
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def shelf(g, f, q, fs, high):
    angle=2*pi*f/fs
    a=sqrt(10**(g/20))
    p,m=a+1,a-1
    c=cos(angle)
    t=2*sqrt(a)*sin(angle)/(2*q)
    low=(p+m*c+t,-2*(m+p*c),p+m*c-t)
    up=(p-m*c+t,2*(m-p*c),p-m*c-t)
    den,num=(up,low) if high else (low,up)
    return tuple(a*v/den[0] for v in num), tuple(v/den[0] for v in den)


def response(num, den, angle):
    z=exp(-1j*angle)
    return abs(sum(v*z**i for i,v in enumerate(num))/sum(v*z**i for i,v in enumerate(den)))


def t27(coef):
    return int(coef*2**27)


def verify(image):
    need(sha256(image).hexdigest()==DIGEST,"unpacked image SHA-256")
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    md.detail=True

    def phys(v):
        return v-XIP if v>=XIP else RAM2_FILE+v-RAM2_CODE

    def decode(v):
        p=phys(v)
        return next(md.disasm(image[p:p+4],v,count=1),None)

    def word(p,fmt="I"):
        return unpack_from("<"+fmt,image,p)

    def check(v,m,o):
        i=decode(v)
        need(i is not None and (i.mnemonic,i.op_str)==(m,o),f"Thumb {v:#x}: {m} {o}")

    def literal(v,p,x,m="ldr"):
        i=decode(v)
        need(i is not None and i.mnemonic.split(".")[0]==m,f"literal load {v:#x}")
        o=i.operands[-1]
        need(o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC,f"PC literal {v:#x}")
        need(phys(((v+4)&~3)+o.mem.disp)==p and word(p)[0]==x,f"literal {v:#x}")

    def veneer(v,target):
        literal(v+2,phys(v+12),target+1)
        check(v+4,"mov","ip, r0")
        check(v+8,"bx","ip")

    for line in OPS.strip().splitlines():
        p,m,*operands=line.split(maxsplit=2)
        check(int(p,16),m,operands[0] if operands else "")
    literal(0x0C0AD39E,0x0954E0,0x40C90FDB,"vldr")
    literal(0x0C0AD518,0x095664,0x40C90FDB,"vldr")
    literal(0x0C0ADA52,0x095C40,0x200D9064)
    literal(0x0C0AD964,0x095C44,0,"vldr")
    literal(0x0C0ADA54,0x095C48,0x41A00000)
    need(word(0x095C44,"d")[0]==2**27,"Q27 scale representation; low operand independently zero")
    for v,t in (
        (0x0C1B5690,0x002BBA1C),(0x0C1B57C0,0x002BBACC),
        (0x0C1B60A0,0x002BC000),(0x0C1B60C0,0x002B4A48),
    ):
        veneer(v,t)
    for p,t,f in ((0x1C0520,0,600.0),(0x1C0560,2,8000.0)):
        i,g,freq,q=word(p,"I3f")
        need((i,g,freq)==(t,0.0,f) and isclose(q,0.707,rel_tol=1e-6),"existing neutral shelf rows")
    for p,count in ((0x23B32C,11),(0x23B5B8,10),(0x23B844,10),(0x23BAD0,11)):
        need(word(p+8)[0]==count,"nonempty stock primary preset")
    for high,f in ((False,600.0),(True,8000.0)):
        for gain in (0,6):
            num,den=shelf(gain,f,0.707,46875,high)
            a=10**(gain/40)
            expected=(1,a,a*a) if high else (a*a,a,1)
            actual=tuple(response(num,den,v) for v in (0,2*pi*f/46875,pi))
            need(all(isclose(x,y,abs_tol=1e-11) for x,y in zip(actual,expected,strict=True)),
                 "ideal DC, center and Nyquist gains")
            if gain==0:
                need(num==den,"zero-dB shelf numerator equals denominator")
            slot=tuple(t27(v) for v in (*num,*den))
            order=(-slot[4],-slot[5],slot[1],slot[2],slot[0])
            need(order==tuple(t27(v) for v in (-den[1],-den[2],num[1],num[2],num[0])),
                 "synthetic coefficient slot and writer order")
    need(t27(3*2**-28)==1 and t27(-3*2**-28)==-1,"synthetic sign and truncation")
    need(sum(z-a for a,z,_ in DATA)==32,"documented span total")
    print("Verified: low/high shelf design, nominal Q27 conversion, coefficient order, and 32 typed bytes.")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")
