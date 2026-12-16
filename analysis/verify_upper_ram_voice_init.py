#!/usr/bin/env python3
"""Verify normal mSBC PCM sizing and local Opus lifecycle in upper RAM."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST, inventory

XIP, FIRST, LAST, LOAD, ISA = 0x0C018000, 0x019B88, 0x01D0C8, 0x2015C000, 0x0035C000
ALIAS = LOAD-ISA

VENEERS = (
    (0x0C1008D2, 0x0C1B6600, 0x0035E7CC),
    (0x0C1008DE, 0x0C1B5E50, 0x0035E7E4),
    (0x0C1008CC, 0x0C1B58A0, 0x0035EB04),
    (0x0C100A08, 0x0C1B5F00, 0x0035EB6C),
    (0x0C138E46, 0x0C1B5930, 0x0035EC0C),
    (0x0C138C4C, 0x0C1B5FC0, 0x0035ECEC),
    (0x0C138DB8, 0x0C1B6110, 0x0035ED30),
)

ROOTS = tuple(t+ALIAS for _,_,t in VENEERS) + (
    0x2015EBB4, 0x2015EBD8, 0x2015EBE8, 0x2015EBFC,
)

POOLS = (
    (0x019B9C, "upper-voice-msbc-init-target", ((0x0035C010,0x00032649),)),
    (0x019BA4, "upper-voice-msbc-encode-target", ((0x0035C018,0x00032651),)),
    (0x01C75C, "upper-voice-opus-diagnostic-context", ((0x0035EBC0,0x2011086C),)),
    (0x01C76C, "upper-voice-opus-free-heap-pointer", ((0x0035EBD8,0x2011096C),)),
    (0x01C780, "upper-voice-opus-resize-heap-pointer", ((0x0035EBEC,0x2011096C),)),
    (0x01C790, "upper-voice-opus-alloc-heap-pointer", ((0x0035EBFC,0x2011096C),)),
    (0x01C85C, "upper-voice-opus-init-literals", (
        (0x0035EC32,0x0035EBFD),(0x0035EC34,0x200CDD34),
        (0x0035EC38,0x0035EBE9),(0x0035EC40,0x0035EBD9),
        (0x0035EC46,0x0035EBB5),(0x0035EC1C,0x20110978),
    )),
    (0x01C8AC, "upper-voice-opus-arena-setup-literals", (
        (0x0035ECEE,0x20110970),(0x0035ED00,0x200CDD34),(0x0035ED18,0x2011096C),
    )),
    (0x01C8E4, "upper-voice-opus-teardown-literals", (
        (0x0035ED32,0x20110970),(0x0035ED38,0x20110978),(0x0035ED46,0x20110974),
    )),
    (0x01CEFC, "upper-voice-opus-control-veneer-literal", ((0x0035F36A,0x0C0B479D),)),
    (0x01CF2C, "upper-voice-opus-secondary-release-veneer-literal", ((0x0035F39A,0x0C0B4959),)),
    (0x01CF9C, "upper-voice-opus-encoder-release-veneer-literal", ((0x0035F40A,0x0C0B472D),)),
    (0x01D02C, "upper-voice-opus-encoder-create-veneer-literal", ((0x0035F49A,0x0C0B4511),)),
    (0x01D03C, "upper-voice-opus-encoder-call-veneer-literal", ((0x0035F4AA,0x0C0B48FD),)),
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
        if v>=XIP:
            return v-XIP
        if ISA<=v<ISA+LAST-FIRST:
            return FIRST+v-ISA
        raise ValueError(f"unmapped witness {v:#x}")

    def at(v):
        p=phys(v)
        i=next(md.disasm(image[p:p+4],v,count=1),None)
        if i is None:
            raise ValueError(f"cannot decode {v:#x}")
        return i

    def instruction(v,m,o):
        i=at(v)
        equal((i.mnemonic if "." in m else i.mnemonic.split(".")[0],i.op_str),
              (m,o),f"Thumb {v:#x}")

    def const(p, fmt="I"):
        return unpack_from("<"+fmt,image,p)

    def literal(v,p,x):
        i=at(v)
        o=i.operands[-1]
        equal((i.mnemonic.split(".")[0],o.type,o.mem.base),("ldr",ARM_OP_MEM,ARM_REG_PC),"literal LDR")
        equal(phys(((v+4)&~3)+o.mem.disp),p,f"literal offset at {v:#x}")
        equal(const(p)[0],x,f"literal value at {v:#x}")

    def veneer(v,t):
        literal(v+2,phys(v+12),t+1)
        instruction(v+4,"mov","ip, r0")
        instruction(v+8,"bx","ip")

    def bl(v,t):
        instruction(v,"bl",f"#{t:#x}")

    equal(next(row for row in inventory(image) if row[2]=="Main upper RAM"),
          (FIRST,LAST,"Main upper RAM",LOAD),"upper RAM mapping")
    equal(all(FIRST<=a<b<=LAST for a,b,_ in DATA),True,"scoped spans")
    equal(all(DATA[i - 1][1] <= DATA[i][0] for i in range(1, len(DATA))),True,"disjoint spans")
    for p,_,refs in POOLS:
        for j,(reader,value) in enumerate(refs):
            literal(reader,p+4*j,value)
    for caller,ven,target in VENEERS:
        bl(caller,ven)
        veneer(ven,target)

    # mSBC uses the two explicitly supplied setup words. The third copied
    # word's provenance is not assigned. Only PCM counts are traced.
    equal(const(0x2060B0,"4I")[0:3:2],(0x0C100871,0x0C1009A9),"mSBC init and encode descriptor pointers")
    for v,m,o in (
        (0x0C100892,"mov","r1, #0x880"),(0x0C1008A0,"mov","r1, #0x1500"),
        (0x0C1008B6,"movs","r3, #0x1a"),(0x0C1008B8,"str","r3, [sp, #4]"),
        (0x0C1008BA,"add","r3, r3, #0x1010101"),(0x0C1008BE,"addw","r3, r3, #0x6f4"),
        (0x0C1008C2,"str","r3, [sp, #8]"),(0x0C1008C4,"ldm","r4, {r1, r2, r3}"),
        (0x0C1008D6,"add","r2, sp, #0xb"),(0x0C1008DA,"movs","r1, #1"),
        (0x0035E7D0,"mov","r2, #0x1500"),(0x0035E7D4,"movs","r1, #0"),
        (0x0035E7FC,"strb","r2, [r3, #0x4f5]"),
        (0x0035EB1A,"addw","r3, r4, #0x838"),(0x0035EB1E,"stm","r3, {r0, r1, r2}"),
        (0x0035EB26,"ldrb","r1, [r4, #0x83e]"),(0x0035EB30,"ldrb","r3, [r4, #0x83c]"),
        (0x0035EB40,"smulbb","r3, r1, r3"),(0x0035EB44,"ldrb","r2, [r4, #0x83d]"),
        (0x0035EB4A,"mul","r3, r2, r3"),(0x0035EB5C,"str","r3, [r4, #0x840]"),
        (0x0035EB98,"ldr","r2, [r5, #0x840]"),(0x0035EB9C,"ldrh","r3, [r4, #6]"),
        (0x0035EB9E,"sub","r3, r3, r2, lsl #1"),(0x0035EBA2,"strh","r3, [r4, #6]"),
        (0x0035C010,"ldr.w","pc, [pc, #0]"),(0x0035C018,"ldr.w","pc, [pc, #0]"),
    ):
        instruction(v,m,o)
    equal(tuple((0x1A+0x1010101+0x6F4).to_bytes(4,"little")),(15,8,1,1),"nominal config bytes")
    equal(15*8*1,120,"PCM samples per unit")
    bl(0x0035E7D6,0x002B028C)
    bl(0x0035EB12,0x0035C010)
    bl(0x0035EB94,0x0035C018)

    # Local Opus config setup, constructor callback slots, and teardown.
    equal(const(0x243C78,"B")[0],1,"configured channel count")
    equal(const(0x243C7C,"H")[0],2049,"application scalar")
    equal(const(0x243C80)[0],64000,"bit rate request")
    equal(const(0x243C84,"H")[0],16000,"sample rate")
    equal(const(0x243C8C)[0],200,"frame scalar")
    literal(0x0C138C4A,0x120CD8,0x200CDCF0)
    for v,m,o in (
        (0x0035ECF2,"cbz","r3, #0x35ecf8"),
        (0x0035ECFC,"ldm","ip!, {r0, r1, r2, r3}"),(0x0035ED02,"stm","r4!, {r0, r1, r2, r3}"),
        (0x0035ED04,"ldm","ip, {r0, r1, r2, r3}"),(0x0035ED08,"stm","r4, {r0, r1, r2, r3}"),
        (0x0035ED0C,"mov","r1, #0x14000"),(0x0035ED1A,"strb","r3, [r5]"),
        (0x0035ED1C,"str","r0, [r2]"),(0x0035EC18,"cmp","r3, #0"),
        (0x0035EC36,"str","r2, [sp, #0x10]"),(0x0035EC3E,"str","r2, [sp, #0x14]"),
        (0x0035EC44,"str","r2, [sp, #0x18]"),(0x0035EC4C,"str","r2, [sp, #0x1c]"),
        (0x0035EC50,"ldrh","r2, [r7, #0x10]"),(0x0035EC52,"ldrb","r3, [r7, #4]"),
        (0x0035EC56,"ldr","sl, [r7, #0xc]"),(0x0035EC5A,"ldr","fp, [r7, #0x18]"),
        (0x0035EC2C,"str","r3, [sb]"),(0x0035ECA2,"str","r0, [sb]"),
        (0x0035EC64,"cbnz","r0, #0x35ecca"),(0x0035ECCA,"mvn","r0, #1"),
        (0x0035ED44,"str","r3, [r5]"),(0x0035ED52,"str","r3, [r5]"),(0x0035ED56,"strb","r3, [r4]"),
        (0x0035EC02,"b","#0x2bb054"),(0x0035EBF2,"b","#0x2bb30c"),(0x0035EBDE,"b","#0x2bb20c"),
        (0x0C0B455A,"ldr","r3, [r4]"),(0x0C0B455C,"blx","r3"),
        (0x0C0B4572,"ldm","r4, {r0, r1, r2, r3}"),(0x0C0B4576,"stm","r6, {r0, r1, r2, r3}"),
    ):
        instruction(v,m,o)
    for ca,to in ((0x0035ED12,0x002BAFBC),(0x0035EC26,0x0035F408),(0x0035EC5E,0x0035F498),
                  (0x0035ECB4,0x0035F4A8),(0x0035ED3E,0x0035F408),(0x0035ED4C,0x0035F398)):
        bl(ca,to)
    for v,t in ((0x0035F368,0x0C0B479C),(0x0035F398,0x0C0B4958),(0x0035F408,0x0C0B472C),
                (0x0035F498,0x0C0B4510),(0x0035F4A8,0x0C0B48FC)):
        veneer(v,t)

    # Selector IDs are bounded by the wrapper's TBB; no payload interpretation.
    # Trace the arguments before call and the exact downstream request words.
    for a,b in ((0x0035EC6A,0x0035F368),(0x0035EC76,0x0035F368),(0x0035EC82,0x0035F368),
                (0x0035EC8E,0x0035F368),(0x0035EC9A,0x0035F368)):
        bl(a,b)
    for v,m,o in (
        (0x0035EC62,"mov","r1, r0"),(0x0035EC66,"mov","r2, sl"),
        (0x0035EC70,"mov","r2, fp"),(0x0035EC72,"movs","r1, #1"),
        (0x0035EC7A,"mov","r2, r0"),(0x0035EC7E,"movs","r1, #2"),
        (0x0035EC86,"mov","r2, r0"),(0x0035EC8A,"movs","r1, #3"),
        (0x0035EC94,"movs","r1, #6"),(0x0035EC96,"ldrh","r2, [r7, #8]"),
        (0x0C0B47C2,"cmp","r6, #6"),(0x0C0B47C8,"tbb","[pc, r6]"),
        (0x0C0B47E8,"movw","r1, #0xfa2"),(0x0C0B480A,"cmp","r5, #0xc8"),
        (0x0C0B4814,"movw","r1, #0xfc8"),(0x0C0B482A,"movw","r1, #0xfa6"),
        (0x0C0B487C,"movw","r1, #0xfaa"),(0x0C0B47D6,"mov","r1, #0xfa0"),
    ):
        instruction(v,m,o)
    p=phys(0x0C0B47CC)
    equal(tuple(0x0C0B47CC+2*x for x in image[p:p+7]),(
        0x0C0B47E6,0x0C0B47F8,0x0C0B4824,0x0C0B487A,0x0C0B483A,0x0C0B4868,0x0C0B47D4),
        "Opus settings table destinations; outside this annotation scope")
    # Capstone emits the conditional halfword alone as movw; the preceding IT
    # instruction binds it to the matched frame scalar.
    instruction(0x0C0B480C,"it","eq")
    instruction(0x0C0B480E,"movw","r2, #0x138c")
    for v in (0x0C0B47E0,0x0C0B47F2,0x0C0B481E,0x0C0B4834,0x0C0B4886):
        instruction(v,"movs","r0, #0")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked",type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, StopIteration) as error:
        parser.error(str(error))
    print(f"OK: {len(ROOTS)} verified entries, {len(DATA)} spans/{sum(b-a for a,b,_ in DATA)} bytes")


if __name__=="__main__":
    main()
