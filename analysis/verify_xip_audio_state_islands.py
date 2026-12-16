#!/usr/bin/env python3
"""Verify normal uplink state readers and adjacent call playback EQ."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

from map_firmware import DIGEST, inventory

XIP, FLASH = 0x0C018000, 0x2C018000
ROOTS = (0x0C0EAB8C, 0x0C0EAB98, 0x0C0E1A20, 0x0C0E1CF4)
TBH = (0x0C0E13E4, 0x0C93E8, 9, 2)
TERMINAL = (0x0C0E1DBA, 0x0C1B60C0)
PRESETS = (
    (0x2060F8,16000,-21,(
        (3,250,0,.7), (8,200,1,.8), (8,850,0,.9), (8,1500,5.2,.5),
        (8,3000,11,.8), (8,350,-3.5,.8), (8,4500,3,.7), (8,7000,5,1.2), (8,5700,3.5,1.5),
    )),
    (0x2062E4,8000,-13,(
        (3,400,-5,.7), (8,400,-7,.9), (2,6500,5,.7),
        (8,3000,6,1.5), (8,2200,6,1.5),
    )),
)
DATA = tuple(sorted((
    (0x0C93E8,0x0C93FA,"call-playback-eq-type-tbh"),
    (0x0C9C04,0x0C9C08,"call-playback-eq-gain-scale-literal"),
    (0x0C9DC0,0x0C9DC4,"call-playback-eq-frame-length-literal"),
    (0x0D2B94,0x0D2B98,"call-uplink-first-state-pointer"),
    (0x0D2BA0,0x0D2BA4,"call-uplink-second-state-pointer"),
    (0x0E8430,0x0E8434,"call-playback-eq-initial-config-pointer"),
    (0x0E8454,0x0E8458,"call-playback-eq-instance-store-pointer"),
    (0x0E8538,0x0E8540,"call-playback-eq-direct-path-pointers"),
    (0x19DF5C,0x19DF60,"call-playback-eq-amplitude-math-veneer-literal"),
    (0x19E4EC,0x19E4F0,"call-playback-eq-biquad-veneer-literal"),
    *((p,p+12,f"call-playback-eq-{rate}-header") for p,rate,_,_ in PRESETS),
    *((p+12+24*i,p+28+24*i,f"call-playback-eq-{rate}-section-{i+1}")
      for p,rate,_,rows in PRESETS for i in range(len(rows))),
    (0x24072C,0x24072E,"call-uplink-initial-state-pair"),
)))


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def phys(v):
        if v >= XIP:
            return v-XIP
        if 0x0035C000 <= v < 0x0035C000+(0x01D0C8-0x019B88):
            return 0x019B88+v-0x0035C000
        raise ValueError(f"unmapped witness {v:#x}")

    def instruction(v,m,o):
        p = phys(v)
        i = next(md.disasm(image[p:p+4], v, count=1),None)
        if i is None:
            raise ValueError(f"cannot decode {v:#x}")
        equal((i.mnemonic if "." in m else i.mnemonic.split(".")[0], i.op_str),
              (m,o),f"Thumb {v:#x}")
        return i

    def const(p, fmt="I"):
        return unpack_from("<"+fmt, image, p)

    def literal(v,p,x,m):
        q = phys(v)
        i = next(md.disasm(image[q:q+4],v,count=1),None)
        if i is None:
            raise ValueError(f"cannot read {v:#x}")
        o = i.operands[-1]
        equal((i.mnemonic.split(".")[0],o.type,o.mem.base),(m,ARM_OP_MEM,ARM_REG_PC),"literal instruction")
        equal(phys(((v+4)&~3)+o.mem.disp),p,f"literal offset at {v:#x}")
        equal(const(p)[0],x,f"literal value at {v:#x}")

    def bl(v,target):
        instruction(v,"bl",f"#{target:#x}")

    def veneer(v,target):
        literal(v+2,phys(v+12),target+1,"ldr")
        instruction(v+4,"mov","ip, r0")
        instruction(v+8,"bx","ip")

    inv=inventory(image)
    equal(next(row for row in inv if row[2]=="Main initialized data"),
          (0x23E104,0x2444C8,"Main initialized data",0x200C8180),"initializer mapping")
    equal(all(a[1]<=b[0] for a,b in zip(DATA,DATA[1:])),True,"disjoint spans")
    equal(all(any(l<=a<b<=h for l,h,*_ in inv) for a,b,_ in DATA),True,"region-bounded spans")
    equal([(a,b) for a,b,_ in DATA if 0x0CF334<=a<b<=0x0D2BA4],
          [(0x0D2B94,0x0D2B98),(0x0D2BA0,0x0D2BA4)],"two annotations in scoped gap")

    # Exact initialized values and the normal read-only voice processing path.
    equal(0x23E104+0x200CA7A8-0x200C8180,0x24072C,"pair initializer offset")
    equal(const(0x24072C,"2B"),(255,255),"stock initial state flags")
    for first,p,value in ((0x0C0EAB8C,0x0D2B94,0x200CA7A9),
                          (0x0C0EAB98,0x0D2BA0,0x200CA7A8)):
        literal(first,p,value,"ldr")
        instruction(first+2,"ldrb","r0, [r3]")
        instruction(first+4,"bx","lr")
    bl(0x0C1A7B58,0x0C0FFC5C)
    bl(0x0C0FFD08,0x0C0EAB8C)
    instruction(0x0C0FFD0C,"cmp","r0, #0xff")
    instruction(0x0C0FFD0E,"beq","#0xc0ffdf8")
    bl(0x0C0FFDF8,0x0C0EAB98)
    instruction(0x0C0FFDFC,"cmp","r0, #0xff")
    instruction(0x0C0FFDFE,"bne","#0xc0ffd10")
    bl(0x0C0FFE06,0x0C1004E4)
    instruction(0x0C0FFE0A,"b","#0xc0ffd52")

    # Exact playback preset extraction, post-decode and pre-output resampling.
    bl(0x0C0FFF6A,0x0C1002B8)
    literal(0x0C0FFEC4,0x0E80CC,0x200FE304,"ldr")
    instruction(0x0C0FFECA,"str","r2, [r5]")
    instruction(0x0C0FFF64,"ldr","r1, [r5]")
    instruction(0x0C1002BE,"mov","r5, r1")
    instruction(0x0C100310,"mov","r2, #0x3fc")
    literal(0x0C100314,0x0E8430,0x2C21E0D4,"ldr")
    bl(0x0C100316,0x0C1B5710)
    instruction(0x0C100392,"cmp","r5, #0x1f40")
    instruction(0x0C10039A,"beq","#0xc1003ee")
    instruction(0x0C10039E,"adds","r2, #0x24")
    instruction(0x0C1003F0,"add","r2, r2, #0x210")
    bl(0x0C1003A2,0x0C1B49A4)
    bl(0x0C1003F8,0x0C1B49A4)
    literal(0x0C1003A6,0x0E8454,0x200FF30C,"ldr")
    instruction(0x0C1B49C0,"b","#0xc1b4938")
    bl(0x0C1B498A,0x0C0E1A20)
    for (p,rate,gain,rows),rel in zip(PRESETS,(0x24,0x210)):
        equal(p,0x2C21E0D4-FLASH+rel,"selected preset begins at copy-base plus suboffset")
        equal(const(p,"IfI"),(0,float(gain),len(rows)),"EQ configure header")
        equal(p+12+24*len(rows)<=0x2C21E0D4-FLASH+0x3FC,True,"preset fits original whole copy")
        for j,wanted in enumerate(rows):
            tag,f,g,q=const(p+12+24*j,"Ifff")
            equal((tag,round(f,3),round(g,3),round(q,3)),wanted,f"section {j} at {p:#x}")
        above=[j+1 for j,(_,freq,_,_) in enumerate(rows) if 2*freq>=rate]
        equal(above,[3] if rate==8000 else [],"sections meeting Nyquist guard")

    literal(0x0C0E1A34,0x0C9C04,0x3D4CCCCD,"vldr")
    bl(0x0C0E1A44,0x0C1B5F50)
    veneer(0x0C1B5F50,0x0035EDF8)
    literal(0x0035EDF8,0x01C9E8,0x40549A78,"vldr")
    for v,m,o in (
        (0x0C0E1A32,"ldr","r3, [r1]"),(0x0C0E1A38,"str","r3, [r0]"),
        (0x0C0E1A3A,"vldr","s0, [r1, #4]"),(0x0C0E1A3E,"vmul.f32","s0, s0, s15"),
        (0x0C0E1A4A,"vstr","s0, [r7, #0x14]"),(0x0C0E1A60,"ldr","r3, [sb, #8]"),
        (0x0C0E1B70,"add","r4, r4, #0x18"),(0x0C0E1B76,"ldrb","r3, [r4, #0xc]"),
        (0x0C0E1B7E,"vldr","s15, [r4, #0x10]"),(0x0C0E1B86,"vadd.f32","s13, s15, s15"),
        (0x0C0E1B8E,"vcmpe.f32","s13, s14"),(0x0C0E1B96,"bge","#0xc0e1ae6"),
        (0x0C0E1B12,"movs","r3, #0"),(0x0C0E13C6,"subs","r3, #2"),
        (0x0C0E13DE,"cmp","r3, #8"),(0x0C0E13E0,"bhi","#0xc0e1a10"),
        (0x0C0E13E4,"tbh","[pc, r3, lsl #1]"),(0x0C0E1A10,"mov","r3, #0x3f800000"),
        (0x0C0E1B48,"str","r2, [r3]"),(0x0C0E1B50,"str","r2, [r3, #4]"),
        (0x0C0E1B56,"vneg.f32","s14, s14"),(0x0C0E1B5A,"vneg.f32","s15, s15"),
        (0x0C0E1B60,"vstr","s14, [r3, #0xc]"),(0x0C0E1B64,"vstr","s15, [r3, #0x10]"),
        (0x0C0E1B68,"str","r2, [r3, #8]"),
        (0x0C0E1B6E,"cmp","r3, r5"),
    ):
        instruction(v,m,o)
    equal(tuple(0x0C0E13E8+2*x for x in const(TBH[1],"9H")),
          (0x0C0E1538,0x0C0E15B2,0x0C0E160C,0x0C0E1686,0x0C0E16F8,0x0C0E1762,
           0x0C0E17F0,0x0C0E18DC,0x0C0E13FA),"ordinary IIR type TBH targets")
    for v,p in zip(range(0x0C0E1A14,0x0C0E1A1E,2),(8,12,16,0,4)):
        instruction(v,"str",f"r3, [r0{f', #{hex(p) if p>9 else p}' if p else ''}]")
    bl(0x0C0E1B22,0x0C0E13C4)

    bl(0x0C0FFBDE,0x0C0E109C)
    bl(0x0C0FFBE6,0x0C100510)
    literal(0x0C100512,0x0E8538,0x200FF310,"ldr")
    literal(0x0C10051A,0x0E853C,0x200FF30C,"ldr")
    bl(0x0C100522,0x0C0E1CF4)
    for v,m,o in (
        (0x0C0E1CFA,"ldr","r2, [r0, #0xc]"),
        (0x0C0E1D00,"bne","#0xc0e1db6"),(0x0C0E1D06,"cbnz","r5, #0xc0e1d82"),
        (0x0C0E1D14,"vldr","s15, [r0, #4]"),(0x0C0E1D1C,"vcvt.f32.s32","s15, s15"),
        (0x0C0E1D20,"vmul.f32","s15, s15, s14"),(0x0C0E1D64,"vldr","s15, [r3]"),
        (0x0C0E1D68,"vrinta.f32","s15, s15"),(0x0C0E1D74,"ssat","r3, #0x18, r3"),
    ):
        instruction(v,m,o)
    literal(0x0C0E1DB8,0x0C9DC0,0x2C1BFC10,"ldr")
    bl(*TERMINAL)
    bl(0x0C0E1D9A,0x0C1B64E0)
    veneer(0x0C1B64E0,0x0035D460)
    for v,m,o in (
        (0x0035D498,"vldr","s7, [r5, #-0x14]"),(0x0035D49C,"vldr","s6, [r5, #-0x10]"),
        (0x0035D4A0,"vldr","s5, [r5, #-0xc]"),(0x0035D4A4,"vldr","s9, [r5, #-8]"),
        (0x0035D4A8,"vldr","s8, [r5, #-4]"),(0x0035D4C8,"vmul.f32","s12, s15, s8"),
        (0x0035D4CC,"vfma.f32","s12, s11, s5"),(0x0035D4D0,"vfma.f32","s12, s10, s6"),
        (0x0035D4D8,"vfma.f32","s12, s14, s9"),(0x0035D4E0,"vfma.f32","s12, s3, s7"),
        (0x0C0E1574,"vsub.f32","s15, s13, s0"),(0x0C0E15EE,"vadd.f32","s15, s0, s13"),
    ):
        instruction(v,m,o)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, StopIteration) as error:
        parser.error(str(error))
    print(f"OK: {len(ROOTS)} verified entries, {len(DATA)} spans/{sum(b-a for a,b,_ in DATA)} bytes")


if __name__ == "__main__":
    main()
