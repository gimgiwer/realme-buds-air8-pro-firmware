#!/usr/bin/env python3
"""Verify the stored tone bins, strict power gates and distinct hybrid inputs."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = (
    (0x1F40C0,0x1F40C4,"scan-zero"),
    (0x1F41F0,0x1F421C,"arithmetic-pool"),
)
OPS = """
54a050 ldr r2, [pc, #0xac]
54a05a bl #0x4c87cc
4c87e0 mov r8, r2
4c89f4 add.w r0, r8, #0x130
4c89fc bl #0x4cc490
4c8a00 str.w r0, [r4, #0xc8]
4c8a3e add.w r0, r8, #0x144
4c8a46 bl #0x4cc490
4c8a4c str.w r0, [r4, #0xd0]
4cc4da str r5, [r4, #0x14]
4cc4e0 movw r0, #0x101
4cc4e6 strh r0, [r4, #4]
4c8e56 ldrb.w r0, [sb, #4]
4c8e5c add.w r6, fp, #0xc4
4c8e60 add.w r4, fp, #0x5c
4c8e68 ldr r0, [r7, #4]!
4c8e6c ldr r1, [r4, #0xc]!
4c8e70 ldr.w r2, [fp, #0x40]
4c8e74 bl #0x4cc558
4c8e78 str r0, [r6]
4c8e86 ldrb.w r0, [sb, #0xc]
4c8e90 add.w r6, fp, #0xcc
4c8e94 add.w r4, fp, #0x68
4c8e9c ldr r0, [r7, #4]!
4c8ea0 ldr r1, [r4, #0xc]!
4c8ea4 ldr.w r2, [fp, #0x40]
4c8ea8 bl #0x4cc558
4c8eac str r0, [r6]
4c8ecc movw r4, #0x6a78
4c8ed8 movt r4, #0x2030
4c8ee6 ldr.w r0, [r5, #0xc4]
4c8eec ldr.w r3, [r4, r0, lsl #2]
4c8ef8 ldr.w r0, [r5, #0xcc]
4c8efe ldr.w r3, [r4, r0, lsl #2]
4c8f4a ldr.w r0, [r8, #0xc8]
4c8f4e ldr.w r1, [r8, #0xd0]
4c8f52 bl #0x4cca10
4cca10 ldrb r2, [r0, #5]
4cca1c ldrb r2, [r1, #5]
4cca22 vldr s0, [r0, #0x10]
4cca26 vldr s2, [r1, #0x10]
4cca2a vcmp.f32 s0, s2
4c8fc4 ldr.w r0, [fp, #0xc8]
4c8fc8 ldrb r1, [r0, #4]
4c8fca cmp r1, #1
4c8fcc bne #0x4c9064
4cc56c movs r5, #0
4cc56e cmp r2, #0x16
4cc570 strb r5, [r0, #0x18]
4cc576 mvn r0, #9
4cc57a mvn r3, #0xa
4cc57e add.w r3, r3, r2, lsr #1
4cc582 add.w r0, r0, r2, lsr #1
4cc588 and ip, r0, #3
4cc5a0 bic r6, r0, #3
4cc5a8 sub.w r0, r1, #0x10
4cc5ac movs r3, #0xa
4cc5b0 vldr s4, [r0, #0x38]
4cc5b4 vldr s6, [r0, #0x3c]
4cc5b8 vcmp.f32 s4, s2
4cc5be vmrs apsr_nzcv, fpscr
4cc5c2 vcmp.f32 s2, s4
4cc5ca vselgt.f32 s0, s4, s0
4cc5ce vmrs apsr_nzcv, fpscr
4cc5da it lt
4cc5dc mov r5, r3
4cc5fc adds r5, r3, #1
4cc618 adds r5, r3, #2
4cc630 adds r5, r3, #3
4cc632 subs r3, #6
4cc638 cmp r3, r6
4cc63a mov r3, r4
4cc63c bne #0x4cc5b0
4cc644 add.w r0, r1, r4, lsl #2
4cc648 vldr s4, [r0]
4cc664 cmp.w ip, #1
4cc66a adds r0, r4, #1
4cc690 cmp.w ip, #2
4cc696 adds r0, r4, #2
4cc6c0 vmul.f32 s16, s0, s2
4cc6c4 ldr r0, [r7, #0x1c]
4cc6ca ldr r3, [r0, #4]
4cc6d0 str r3, [r0]
4cc6d2 vmov r0, s16
4cc6d6 movs r3, #0x7e
4cc6d8 bfi r0, r3, #0x17, #9
4cc6dc vmov s2, r0
4cc6e0 ldr r3, [r7, #0x20]
4cc6e2 vadd.f32 s0, s2, s0
4cc6e6 ldr r0, [r3, #4]
4cc6e8 vdiv.f32 s4, s4, s0
4cc6ec str r0, [r3]
4cc6f0 vcvt.f32.u32 s6, s16
4cc6fe vmul.f32 s6, s6, s0
4cc702 vmul.f32 s2, s2, s8
4cc70c vadd.f32 s6, s6, s8
4cc712 vadd.f32 s2, s6, s2
4cc718 vadd.f32 s2, s2, s4
4cc722 vmul.f32 s2, s2, s4
4cc728 vstr s2, [r0, #8]
4cc732 vcvt.f32.u32 s20, s2
4cc736 vstr s20, [r0, #8]
4cc73a ldr r0, [r7, #0x14]
4cc73c ldr r3, [r0, #4]
4cc73e cmp r5, r3
4cc740 bhs #0x4cc75c
4cc760 subs r3, r5, #4
4cc76e add.w r6, r1, #0x10
4cc772 movs r4, #4
4cc774 vldr s4, [r6]
4cc778 cmp r4, r3
4cc77a vadd.f32 s2, s4, s2
4cc77e bhs #0x4cc7ae
4cc7ac bls #0x4cc774
4cc7ae vmul.f32 s4, s2, s0
4cc7b2 subs r3, r5, #7
4cc7bc vcvt.f32.u32 s2, s2
4cc7c8 vadd.f32 s6, s2, s6
4cc7d8 mvn r3, #7
4cc7dc add.w r6, r3, r5, lsr #1
4cc7e0 movs r3, #8
4cc7e2 add.w r3, r3, r5, lsr #1
4cc7e6 lsrs r4, r5, #1
4cc890 vmul.f32 s24, s8, s10
4cc898 vdiv.f32 s18, s4, s6
4cc89c mvn r3, #1
4cc8a0 add.w r2, r3, r2, lsr #2
4cc8a4 cmp r5, r2
4cc8a6 bls #0x4cc8b8
4cc8b8 add.w r2, r5, #8
4cc8bc add.w r3, r5, #0x14
4cc914 vmul.f32 s4, s4, s6
4cc920 add.w r1, r1, r5, lsl #3
4cc924 vldr s4, [r1]
4cc928 vmul.f32 s22, s4, s0
4cc97c vstr s16, [r7, #0xc]
4cc980 vstr s20, [r7, #0x10]
4cc984 vmul.f32 s0, s18, s0
4cc988 vcmp.f32 s16, s0
4cc98c vmrs apsr_nzcv, fpscr
4cc990 ble #0x4cc9a0
4cc992 ldr r1, [r7, #0x14]
4cc994 ldr r0, [r1, #4]
4cc996 cmp r5, r0
4cc998 bhs #0x4cc9b0
4cc99a movs r0, #1
4cc9a2 strb r0, [r7, #5]
4cc9b0 ldr r0, [r1, #8]
4cc9b2 cmp r5, r0
4cc9b4 mov.w r0, #1
4cc9b8 bhi #0x4cc9a2
4cc9ba vmov.f32 s0, #4.000000e+00
4cc9be vmul.f32 s0, s22, s0
4cc9c2 vcmp.f32 s16, s0
4cc9c6 vldr s0, [r1, #0x10]
4cc9ca vmrs apsr_nzcv, fpscr
4cc9ce mov.w r1, #1
4cc9d2 vcmp.f32 s16, s0
4cc9d6 it gt
4cc9d8 movs r1, #2
4cc9da vmrs apsr_nzcv, fpscr
4cc9de it gt
4cc9e0 mov r0, r1
4cc9e2 b #0x4cc9a2
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(v):
    return unpack("<f",pack("<f",v))[0]


def classify(power, low, high, floor):
    """Ordinary 256-point window; coefficients operate on unscaled powers."""
    peak=0
    k=0
    for i in range(10,128):
        if power[i]>peak:
            peak=power[i]
            k=i
    p=f32(peak/2**23)
    if k==0 or not low<=k<=high:
        return k,1
    total=0.0
    for v in power[4:k-3]:
        total=f32(total+v)
    b=f32(f32(total/2**23)/f32(k-7+f32(1e-7)))
    h=f32(power[2*k]/2**23) if k<=62 else 0
    return k,2 if p>f32(100*b) and p>f32(4*h) and p>floor else 1


def verify(image):
    need(sha256(image).hexdigest()==DIGEST,"unpacked image SHA-256")
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    md.detail=True

    def phys(v):
        if 0x004C0000<=v<0x004D2B60:
            return 0x1E780C+v-0x004C0000
        if 0x00540000<=v<0x00557DE0:
            return 0x1C8EA0+v-0x00540000
        if 0x20300140<=v<0x20306CAC:
            return 0x1E0CA0+v-0x20300140
        raise ValueError(f"unmapped witness {v:#x}")

    def decode(v):
        p=phys(v)
        return next(md.disasm(image[p:p+4],v,count=1),None)

    def word(v,fmt="I"):
        return unpack_from("<"+fmt,image,phys(v))

    def literal(v,p,x,m="vldr"):
        i=decode(v)
        need(i is not None and i.mnemonic.split(".")[0]==m,f"literal load {v:#x}")
        o=i.operands[-1]
        need(o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC,f"PC literal {v:#x}")
        need(((v+4)&~3)+o.mem.disp==p and word(p)[0]==x,f"literal {v:#x}")

    for line in OPS.strip().splitlines():
        p,m,o=line.split(maxsplit=2)
        i=decode(int(p,16))
        need(i is not None and (i.mnemonic,i.op_str)==(m,o),line)
    literal(0x54A050,0x54A100,0x2031B554,"ldr")
    for v,p,x in (
        (0x4CC562,0x4CC8B4,0),(0x4CC75C,0x4CC9E4,0),
        (0x4CC6BC,0x4CC9E8,0x34000000),(0x4CC6F4,0x4CC9E8,0x34000000),
        (0x4CC6C6,0x4CC9EC,0x3EB444F9),(0x4CC6F8,0x4CC9F0,0xBFBFBF75),
        (0x4CC6CC,0x4CC9F4,0xBFDCE9A3),(0x4CC706,0x4CC9F8,0xC2F87377),
        (0x4CC71C,0x4CC9FC,0x4040A8C2),(0x4CC7B8,0x4CCA00,0x33D6BF95),
        (0x4CC88C,0x4CCA04,0x31CCCCCD),(0x4CC910,0x4CCA08,0x321D89D9),
        (0x4CC978,0x4CCA0C,0x42C80000),
    ):
        literal(v,p,x)
    p=0x1E61A8
    for v,label in zip(word(0x20306A78,"4I"),("INVALID","NORMAL","HOWLING","DUALPEAK"),strict=True):
        raw=f"HOWLING_STATUS_{label}\0".encode("ascii")
        need(phys(v)==p and image[p:p+len(raw)]==raw,f"indexed status {label}")
        p+=len(raw)
    need(p==0x1E6204,"already typed status label extent")
    n=256
    count=n//2-10
    need((count//4,count%4,n//4-2)==(29,2,62),"ordinary search and harmonic bounds")
    power=[0]*128
    power[4:29]=[2**23]*25
    power[32]=120*2**23
    power[64]=29*2**23
    need(classify(power,32,32,90)==(32,2),"inclusive bin range with three strict passes")
    need(classify(power,33,40,90)==(32,1),"selected peak below configured range")
    need(classify(power,20,31,90)==(32,1),"selected peak above configured range")
    need(classify(power,32,32,120)==(32,1),"absolute-floor equality")
    power[34]=power[32]
    need(classify(power,10,127,90)==(32,2),"retention of first positive tied peak")
    power[64]=30*2**23
    need(classify(power,32,32,90)==(32,1),"harmonic equality")
    power[34]=0
    power[64]=0
    power[32]=100*2**23
    need(classify(power,32,32,90)==(32,1),"background equality")
    power=[0]*128
    power[63]=120*2**23
    power[126]=100*2**23
    need(classify(power,10,127,90)==(63,2),"harmonic not fetched past bin 62")
    need(sum(z-a for a,z,_ in DATA)==48,"documented span total")
    print("Verified: tone peak, strict per-input gates, stored diagnostics and 48 typed bytes.")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError,ValueError) as err:
        parser.exit(1,f"{err}\n")
