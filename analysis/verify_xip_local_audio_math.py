#!/usr/bin/env python3
"""Verify the ordinary Vocplus STFT initialization and overlap math."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST, inventory

XIP, FIRST, LAST = 0x0C018000, 0x0F0300, 0x0F2DE4
ROOTS = (
    0x0C1084C0, 0x0C108618, 0x0C108634, 0x0C10866C,
    0x0C1086EC, 0x0C108770, 0x0C1089A8, 0x0C1089D0,
)
POOLS = (
    (0x0F0428, "vocplus-stft-real-fft-method-pointers", (
        (0x0C10840C,0x00204231),(0x0C10840E,0x002042CD),(0x0C108410,0x0020438D),
    )),
    (0x0F0444, "vocplus-stft-fft-forward-diagnostic-pointer", ((0x0C10843E,0x2C1C1968),)),
    (0x0F0458, "vocplus-stft-fft-inverse-diagnostic-pointer", ((0x0C108452,0x2C1C198C),)),
    (0x0F0530, "vocplus-stft-control-name-pointer", ((0x0C1084C8,0x2C1C19B0),)),
    (0x0F06E4, "vocplus-stft-analysis-module-literals", (
        (0x0C108674,0x2C1C19B9),(0x0C1086B8,0x2C21F10C),
    )),
    (0x0F0768, "vocplus-stft-synthesis-module-literals", (
        (0x0C1086F4,0x2C1C19BD),(0x0C108738,0x2C21F100),
    )),
    (0x0F0954, "vocplus-stft-window-operations-and-constants", (
        (0x0C108806,0x0C1089A9),(0x0C10880E,0x0C1089D1),
        (0x0C108824,0x20101954),(0x0C108910,0x40C90FDB),
    )),
    (0x0F09A0, "vocplus-stft-window-clear-pointers", (
        (0x0C10898A,0x20101954),(0x0C108994,0x2010195C),
    )),
)
DATA = tuple((p,p+4*len(refs),name) for p,name,refs in POOLS)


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
        if 0x00200B80 <= v < 0x00200B80+(0x02B3B8-0x01DCA8):
            return 0x01DCA8+v-0x00200B80
        raise ValueError(f"unmapped witness {v:#x}")

    def at(v):
        p = phys(v)
        i = next(md.disasm(image[p:p+4], v, count=1),None)
        if i is None:
            raise ValueError(f"cannot decode {v:#x}")
        return i

    def instruction(v,m,o):
        i=at(v)
        equal((i.mnemonic if "." in m else i.mnemonic.split(".")[0],i.op_str),
              (m,o),f"Thumb {v:#x}")

    def const(p, fmt="I"):
        return unpack_from("<"+fmt,image,p)

    def literal(v,p,x,m="ldr"):
        i=at(v)
        o=i.operands[-1]
        equal((i.mnemonic.split(".")[0],o.type,o.mem.base),(m,ARM_OP_MEM,ARM_REG_PC),"literal instruction")
        equal(phys(((v+4)&~3)+o.mem.disp),p,f"literal offset at {v:#x}")
        equal(const(p)[0],x,f"literal value at {v:#x}")

    def veneer(v,t):
        literal(v+2,phys(v+12),t+1)
        instruction(v+4,"mov","ip, r0")
        instruction(v+8,"bx","ip")

    def bl(v,t):
        instruction(v,"bl",f"#{t:#x}")

    def text(ptr,s):
        p=ptr-0x2C018000
        equal(image[p:p+len(s)+1],s+b"\0","referenced label and NUL")

    equal(any(a<=FIRST<LAST<=b and n=="Main XIP before sensor" and v-a==XIP
              for a,b,n,v in inventory(image) if v is not None),True,"XIP mapping")
    equal(all(FIRST<=a<b<=LAST for a,b,_ in DATA),True,"scoped spans")
    equal(all(DATA[i - 1][1] <= DATA[i][0] for i in range(1, len(DATA))),True,"disjoint spans")
    for p,_,refs in POOLS:
        for i,(v,x) in enumerate(refs):
            literal(v,p+4*i,x,"vldr" if v==0x0C108910 else "ldr")
    literal(0x0C108864,0x0F0960,0x40C90FDB,"vldr")
    literal(0x0C1088CA,0x0F095C,0x20101954)
    text(0x2C1C1968,b"ele_rfft_forward: invalid handler\n")
    text(0x2C1C198C,b"ele_rfft_inverse: invalid handler\n")
    text(0x2C1C19B0,b"stft_ctl")
    text(0x2C1C19B9,b"t2f")
    text(0x2C1C19BD,b"t2f_ctl")

    # Ordinary Vocplus call-plugin init and two routes to the STFT constructor.
    bl(0x00207800,0x00207958)
    bl(0x00207986,0x0020E150)
    veneer(0x0020E150,0x0C107B78)
    bl(0x00207A8A,0x0020E100)
    veneer(0x0020E100,0x0C1084C0)
    bl(0x0C107D14,0x0C1084C0)
    for v,m,o in (
        (0x0C107CB6,"ldrh","r2, [r8, #0x10]"),(0x0C107CC0,"cmp","r2, #0xf0"),
        (0x0C107CC2,"beq","#0xc107e8a"),(0x0C107CC6,"cmp","r2, #0x100"),
        (0x0C107CCA,"beq","#0xc107e8a"),(0x0C107CCE,"cmp","r2, #0x78"),
        (0x0C107CD0,"beq","#0xc107e9c"),(0x0C107CD4,"cmp","r2, #0x80"),
        (0x0C107CD6,"beq","#0xc107e9c"),(0x0C107CDA,"lsls","r1, r2, #1"),
        (0x0C107CDE,"strh","r1, [r4, #0x4e]"),(0x0C107CE2,"strh","r2, [r4, #0x4c]"),
        (0x0C107E8A,"mov","r1, #0x200"),(0x0C107E9C,"mov","r1, #0x100"),
        (0x00207A84,"uxth","r2, r1"),(0x00207A88,"lsrs","r1, r1, #0x10"),
        (0x0C1084C4,"mov","r5, r2"),(0x0C1084C6,"mov","r6, r1"),
        (0x0C1084F4,"mov","r2, r6"),(0x0C1084F6,"movw","r1, #0x403"),
        (0x0C108500,"lsls","r3, r5, #1"),(0x0C108502,"uxth","r1, r3"),
    ):
        instruction(v,m,o)
    bl(0x0C1084FC,0x0C1083E0)
    bl(0x0C10850C,0x0C1087E8)
    bl(0x0C108408,0x0C1B62A0)
    veneer(0x0C1B62A0,0x00204118)

    sizes=(240,256,480,512)
    for (cp,xip),n in zip((
            (0x00204134,0x0C10881A),(0x00204138,0x0C10881E),
            (0x0020412A,0x0C10880A),(0x0020414E,0x0C1088C0)),sizes):
        instruction(cp,"cmp",f"r5, #{n:#x}")
        instruction(xip,"cmp",f"r5, #{n:#x}")
    for v,m,o in (
        (0x0C108842,"movs","r3, #0"),(0x0C108844,"str","r3, [r5], #4"),
        (0x0C108902,"cmp","sl, #1"),(0x0C108906,"asr","r8, r2, #1"),
        (0x0C108914,"vcvt.f32.s32","s19, s15"),(0x0C108918,"vmov.f32","s17, #1.000000e+00"),
        (0x0C10891C,"vmov.f32","s16, #5.000000e-01"),
        (0x0C108926,"vcvt.f32.s32","s0, s15"),(0x0C10892C,"vmul.f32","s0, s0, s18"),
        (0x0C108930,"vdiv.f32","s0, s0, s19"),
        (0x0C108938,"vsub.f32","s0, s17, s0"),(0x0C10893C,"vmul.f32","s0, s0, s16"),
        (0x0C108944,"cmp","r8, r6"),(0x0C108946,"vstmia","fp!, {s0}"),
        (0x0C10894A,"bge","#0xc108922"),
        (0x0C1088A4,"add","r0, sb, sl, lsl #2"),(0x0C1088AE,"ldr","r1, [r3], #4"),
        (0x0C1088B2,"str","r1, [r0, #-0x4]!"),
        (0x0C1088D4,"ldr","r2, [r7]"),(0x0C1088D6,"str","r2, [r4]"),
        (0x0C1088DC,"adds","r3, #1"),(0x0C1088E0,"str","r3, [r7, #4]"),
    ):
        instruction(v,m,o)
    bl(0x0C108934,0x0C1B5E30)
    veneer(0x0C1B5E30,0x002081F4)
    instruction(0x002081F4,"b","#0x20e160")
    veneer(0x0020E160,0x0C1B2F28)
    bl(0x0C108940,0x0C1B6630)
    veneer(0x0C1B6630,0x002081D8)
    instruction(0x002081E6,"vsqrt.f32","s0, s15")

    # Ordinary registered time/frequency module pairs and their consumers.
    equal(const(0x206E78,"2I"),(0x2C21F10C,0x10000),"analysis module descriptor")
    equal(const(0x206EC0,"2I"),(0x2C21F100,0x10010),"synthesis module descriptor")
    equal(const(0x20710C,"2I"),(0x0C10866D,0x0C108635),"analysis methods")
    equal(const(0x207100,"2I"),(0x0C1086ED,0x0C108771),"synthesis methods")
    for a,b in (
        (0x0C108662,0x0C108534),(0x0C10879E,0x0C1085AC),
        (0x0C108568,0x0C1B6510),(0x0C108574,0x0C108964),
        (0x0C108582,0x0C1B56B0),(0x0C1085A6,0x0C1B6530),
        (0x0C1085E6,0x0C108448),(0x0C1085F8,0x0C1B56B0),
        (0x0C108602,0x0C108974),(0x0C107FBC,0x0C108618),
        (0x0C10861E,0x0C108984),(0x0C108624,0x0C10845C),
    ):
        bl(a,b)
    for v,m,o in (
        (0x0C10853E,"movw","r1, #0x403"),
        (0x0C10854A,"ldrsh","sb, [r4, #6]"),(0x0C108550,"ldrsh","sl, [r4, #8]"),
        (0x0C108578,"sub","sl, sl, sb, lsl #1"),
        (0x0C108596,"b","#0xc108434"),(0x0C108964,"push","{r4}"),
        (0x0C108966,"ldrd","r3, r4, [r0, #8]"),(0x0C108972,"bx","ip"),
        (0x0C1089BC,"vmul.f32","s15, s15, s14"),(0x0C1089C2,"vstmia","r4!, {s15}"),
        (0x0C1085B4,"movw","ip, #0x804"),(0x0C1085C8,"movw","r1, #0x403"),
        (0x0C1085DA,"ldrsh","r8, [r4, #6]"),(0x0C108614,"b","#0xc1b6510"),
        (0x0C108976,"ldr","r4, [r0, #0x10]"),(0x0C108982,"bx","ip"),
        (0x0C1089D0,"asrs","r3, r3, #1"),(0x0C1089E8,"vldmia","r1!, {s11}"),
        (0x0C1089EC,"vldr","s14, [r2]"),(0x0C1089F0,"vldmia","r0!, {s12}"),
        (0x0C1089F4,"vldmia","r3!, {s15}"),(0x0C1089F8,"vldmia","ip!, {s13}"),
        (0x0C1089FC,"vfma.f32","s14, s11, s12"),(0x0C108A02,"vmul.f32","s15, s15, s13"),
        (0x0C108A06,"vstmia","r2!, {s14}"),(0x0C108A0A,"vstmia","lr!, {s15}"),
        (0x00204276,"str","r3, [r6]"),(0x0020427E,"str","r2, [r6, #4]"),
        (0x002042A4,"vneg.f32","s15, s15"),(0x002042B0,"ldr","r1, [r7, #4]"),
        (0x002042BA,"str","r1, [r8]"),(0x002042BE,"str","r2, [r8, #4]"),
        (0x0C108986,"movs","r2, #8"),(0x0C108996,"movs","r2, #8"),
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


if __name__=="__main__":
    main()
