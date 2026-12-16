#!/usr/bin/env python3
"""Verify CP8 synthesis call edges and ordinary DSP literal pools in 1.1.0.90."""
import argparse
from hashlib import sha256
from math import pi, tau
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE, TEXT, END, FLASH = 0x039888, 0x00200B80, 0x042168, 0x2C018000
# Verified existing entries, not a proposal to invent new graph roots.
WALK_ROOTS = (0x00201680,0x00201940,0x00204628,0x00207040,0x002073A0,0x00208DB8,0x00209134,0x0020922C)
# Two numerical spans on either side of one unrelated word form a local pool.
# Block candidate instruction decoding across this known pool, not across calls generally.
SYNTH_POOL = (0x040090,0x0400A8)
# File start, label, values, reader for each listed word/pair. A double reader
# pins the complete two-word operand; the skipped high-word slot uses None.
LIST = (
    (0x03A628,"cp8-fft-init-literals",
     (0xAAAAAAAB,0x2AAAAAAA,0xFFC00000,0x41DFFFFF,0x60000000,0xC01921FB,0x3FE00000,0x55555556),
     (0x2017F8,0x2017FA,0x2016BA,None,0x2016E8,None,0x2016D2,0x2017FC)),
    (0x03A680,"cp8-fft240-order-start",(0x2001050B,),(0x201964,)),
    (0x03AA00,"cp8-fft240-order-end-and-fifths",(0x2001053B,0x19999999),(0x201994,0x201A06)),
    (0x03AF24,"cp8-fft240-thirds",(0x2AAAAAAA,),(0x201FB6,)),
    (0x03B2D8,"cp8-fft120-order-start",(0x200104F3,),(0x2025B6,)),
    (0x03B65C,"cp8-fft120-order-end-and-fifths",(0x2001050B,0x19999999),(0x2025F4,0x202662)),
    (0x03BBD4,"cp8-fft120-thirds",(0x2AAAAAAA,),(0x202BB4,)),
    (0x03BDA8,"cp8-fft480-order-start",(0x2001053B,),(0x203084,)),
    (0x03C134,"cp8-fft480-order-end-and-fifths",(0x2001059B,0x19999999),(0x2030CC,0x20313A)),
    (0x03C6AC,"cp8-fft480-thirds",(0x2AAAAAAA,),(0x20369A,)),
    (0x03D1E0,"cp8-dsp-layout-comparison-literals",(0x51EB851F,96000,192000,80000,119999,95999),
     (0x20429A,0x2043D2,0x2043D8,0x204408,0x204412,0x20441C)),
    (0x03D4A4,"cp8-spectral-scaling-powers",(0x30800000,0x35800000),(0x204646,0x20464A)),
    (0x040090,"cp8-synthesis-window-pi-half-double",(0x60000000,0x3FF921FB),(0x207252,None)),
    (0x04009C,"cp8-synthesis-window-rotation-floats",(0xC0490FDB,0x4F000000,0x3FC90FDB),(0x2070D2,0x2070D6,0x207268)),
    (0x041C3C,"cp8-dsp-workspace-fit-literals",
     (0xC28F5C29,0x051EB851,0x0A3D70A2,96000,192000,0x3B11E390,0x41CD999A,0x3C8C799A,
      0x41D170A4,0x3D1628AB,0x3C8A9F75,0x41D13333,0x3C8B9EC5,0x41D1999A,0x3D3DEF7C,0x3C0D0B7E),
     (0x208DD2,0x208DD4,0x208DDA,0x208E18,0x208E22,0x208E2E,0x208E36,0x208E60,
      0x208E68,0x208EAC,0x208ECE,0x208ED6,0x208EFA,0x208F02,0x208F1C,0x208F2A)),
    (0x041E6C,"cp8-root-estimate-seed",(0x5F3759DF,),(0x20913C,)),
    (0x041FB0,"cp8-adaptive-average-thirds",(0x2AAAAAAA,),(0x20928E,)),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def annotations():
    return [(p,p+4*len(words),label,"cp8-dsp-code.md") for p,label,words,_ in LIST]


def verify(d):
    need(sha256(d).hexdigest()==DIGEST,"unpacked image SHA-256")
    t=unpack_from("<52I",d,0x1C1414)
    need((t[34]-FLASH,t[47]-FLASH)==(FILE,END),"CP slot 8 text placement")
    md=Cs(CS_ARCH_ARM,CS_MODE_MCLASS|CS_MODE_THUMB)
    md.detail=True

    def off(a):
        if a >= 0x0C018000:
            return a-0x0C018000
        if TEXT<=a<TEXT+END-FILE:
            return FILE+a-TEXT
        if 0x002B9B20<=a<0x002C8180:
            return 0xB5A8+a-0x002B9B20
        raise ValueError(f"Unmapped instruction address {a:#x}")

    def at(a):
        p=off(a)
        return next(md.disasm(d[p:p+4],a,count=1),None)

    def ins(a,op,arg=None):
        i=at(a)
        need(i and i.mnemonic.split(".")[0]==op,f"{op} at {a:#x}")
        if isinstance(arg,int):
            o=i.operands[-1]
            need(o.type==ARM_OP_IMM and o.imm==arg,f"immediate {arg:#x} at {a:#x}")
        elif arg is not None:
            need(i.op_str==arg,f"{a:#x}: {i.op_str} != {arg}")
        return i

    for p,label,words,refs in LIST:
        need(d[p:p+4*len(words)]==pack(f"<{len(words)}I",*words),label)
        for j,a in enumerate(refs):
            if a is None:
                continue
            i=at(a)
            b=i.operands[-1]
            if a in (0x2016BA,0x2016E8,0x207252):
                need(i.mnemonic in ("adr","addw") and b.type==ARM_OP_IMM,f"address set at {a:#x}")
                delta=b.imm
                ins(a+i.size,"ldrd")
            else:
                need(i.mnemonic.startswith(("ldr","vldr")) and b.type==ARM_OP_MEM and b.mem.base==ARM_REG_PC,
                     f"literal load at {a:#x}")
                delta=b.mem.disp
            need(off(((a+4)&~3)+delta)==p+4*j,f"literal file offset at {a:#x}")
    # The intervening word is also a literal, but is not an audio coefficient.
    for a in (0x0020704A,0x00207332):
        o=ins(a,"ldr").operands[-1]
        need(o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC and
             off(((a+4)&~3)+o.mem.disp)==0x040098,"unannotated literal between synthesis constants")
    f32=lambda x: unpack("<f",pack("<f",x))[0]
    need(unpack_from("<2d",d,0x03A630)==(2**31-1,f32(-tau)),"twiddle conversions")
    need(unpack_from("<d",d,0x040090)[0]==f32(pi/2),"double window π/2")
    need(unpack_from("<3f",d,0x04009C)==(f32(-pi),2**31,f32(pi/2)),"rotation and window operands")
    need(unpack_from("<2f",d,0x03D4A4)==(2**-30,2**-20),"spectral scaling")
    for a,op,args in (
        (0x002049FE,"bl",0x00207040),(0x00205858,"bl",0x00204628),(0x002058D6,"bl",0x002073A0),
        (0x00207610,"bl",0x00203D50),(0x00203D52,"b",0x00201940),
        (0x00207080,"asr",1),(0x00207084,"asrs",2),(0x0020708C,"rsb","r8, r8, r2, asr #2"),
        (0x002070AC,"strd","sb, r7, [r4]"),(0x002070B0,"str","r8, [r4, #0x10]"),
        (0x002070BC,"str","r3, [r4, #8]"),(0x002070BE,"str","r2, [r4, #0xc]"),
        (0x00207118,"vadd",None),(0x0020711C,"vmul",None),(0x00207120,"vdiv",None),
        (0x00207134,"bl",0x002C05D0),(0x0020715C,"bl",0x00209370),
        (0x0020719C,"vmul",None),(0x002071B4,"bl",0x002C05D0),(0x002071DC,"bl",0x00209370),
        (0x0020728E,"vadd",None),(0x002072A6,"bl",0x00209370),(0x002072B8,"bl",0x002BBACC),
        (0x002072C0,"bl",0x002BBACC),(0x002072C8,"bl",0x00209370),(0x002072D8,"vmul",None),
        (0x00207320,"bl",0x00201680),(0x002016B4,"str","r3, [r8, #0x108]"),
        (0x002016EE,"bl",0x002BBACC),(0x002016F6,"bl",0x002BBD20),
        (0x00201718,"bl",0x002C05D0),(0x0020174E,"bl",0x00209370),
        (0x0020174A,"str","r0, [r3, r5, lsl #3]"),(0x00201786,"str","r0, [sb, #4]"),
        (0x00201796,"bl",0x00209134),(0x002017BA,"mls","r5, r2, r1, r4"),
        (0x002017C4,"str","r2, [r5], #8"),(0x002017CA,"str","r1, [r3, #4]"),
        (0x002C0624,"b",0x002C0678),(0x0C1B2EE4,"b",0x0C1B6420),
        (0x00207434,"smull","r0, sb, r3, fp"),(0x0020743E,"smlal","r0, sb, r6, sl"),
        (0x00207452,"lsrs",31),(0x00207454,"lsrs",31),(0x0020745E,"str","r0, [r2, #-0x3c]"),
        (0x0020760C,"ldr","r0, [r3, #0x14]"),(0x00207624,"mul","r2, r0, r2"),
        (0x0020769E,"lsrs",31),(0x002076B0,"str","r3, [r6, #0x40]"),
        (0x00207B12,"smull","r3, r2, r3, r2"),(0x00207B1C,"smlal","r3, r2, r7, r6"),
        (0x00207B20,"lsrs",31),(0x00207B26,"str","r3, [r1, #-0x10]"),
        (0x00201A0E,"smlal","r4, r0, r1, r6"),(0x00202BB8,"smlal","r3, ip, r1, r2"),
        (0x00203140,"smlal","lr, r0, r1, r5"),
        (0x0020466C,"asrs",4),(0x00204778,"asrs",4),(0x00204692,"vcvt",None),
        (0x002046D0,"lsrs",20),(0x002046D6,"str","r5, [r3, #-0x10]"),
        (0x002043B8,"bl",0x00208DB8),(0x00208DC6,"add",2048),
        (0x00208E12,"beq",0x00208E48),(0x00208E14,"cmp",24),(0x00208E3E,"vfms",None),
        (0x002045B0,"bl",0x0020922C),(0x00209240,"asrs",2),(0x00209262,"asrs",2),
        (0x00209142,"sub","r3, r3, r2, asr #1"),(0x0020915E,"vdiv",None),
    ):
        ins(a,op,args)
    a=0x00209372
    i=ins(a,"ldr")
    need(unpack_from("<I",d,off(((a+4)&~3)+i.operands[-1].mem.disp))[0]==0x0C1B2E81,"sine dispatcher veneer")
    spans=annotations()
    need((len(spans),sum(b-a for a,b,_,_ in spans))==(17,204),"annotation count")
    need(all(FILE<=a<b<=END for a,b,_,_ in spans) and all(x[1]<=y[0] for x,y in zip(spans,spans[1:])),"range boundaries")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image",type=Path)
    ap.add_argument("--ranges",action="store_true",help="print verified data ranges")
    args=ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError,ValueError) as e:
        ap.exit(2,f"{e}\n")
    if args.ranges:
        for a,b,label,doc in annotations():
            print(f"0x{a:06x}\t0x{b:06x}\t{label}\t{doc}")
    else:
        print("OK: CP8 synthesis, Q31 window and FFT path, 17 data spans/204 bytes")


if __name__=="__main__":
    main()
