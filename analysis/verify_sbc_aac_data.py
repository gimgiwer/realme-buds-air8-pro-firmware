#!/usr/bin/env python3
"""Verify ordinary SBC/AAC descriptor provenance and overlay data in 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, XIP = 0x2C018000, 0x0C018000
EXEC, LOAD = 0x00200B80, 0x20010300
SLOT = {1:(0x02B3B8,0x02C090,0x0509F8,0x050C70,0x050C00),
        4:(0x02C098,0x02D138,0x050C78,0x050F20,0x050EB0)}
DOC = "sbc-aac-data.md"
RAM2_FILE, RAM2_LOAD, RAM2_END = 0x00B5A8, 0x200B9B20, 0x019B88
UNITY = (0x017564, 0x017584, "sbc-backend-unity-defaults", DOC)
# Keep initialization/PCM diagnostics separate from adjacent packet/transport text.
STRINGS = (
    (1,0x050A34,0x002010D4,"sbc-sample-discard-name",b"a2dp_audio_sbc_discards_samples"),
    (1,0x050A54,0x002010D6,"sbc-sample-count-diagnostic",b"%s samples err:%d"),
    (1,0x050A68,0x002011C6,"sbc-init-name",b"a2dp_audio_sbc_init"),
    (1,0x050A94,0x002011C8,"sbc-init-diagnostic",b"%s: a2dp_cp_init() failed: ret=%d"),
    (1,0x050B0C,0x0020139C,"sbc-cp-decode-name",b"a2dp_cp_sbc_cp_decode"),
    (1,0x050B44,0x00201470,"sbc-pcm-workspace-diagnostic",b"sbc_decode BT_STS_NO_RESOURCES pcm has no more buffer, i think can't reach here"),
    (4,0x050C7C,0x0020107C,"aac-sample-discard-name",b"a2dp_audio_aac_lc_discards_samples"),
    (4,0x050CA0,0x0020107E,"aac-sample-count-diagnostic",b"%s samples err:%d"),
    (4,0x050CB4,0x00201136,"aac-init-name",b"a2dp_audio_aac_lc_init"),
    (4,0x050CE4,0x002011DE,"aac-memory-pool-diagnostic",b"aac_mempoll = NULL"),
    (4,0x050CF8,0x002011D8,"aac-registration-diagnostic",b"%s: a2dp_cp_init() failed: ret=%d"),
    (4,0x050D1C,0x00201138,"aac-cp-init-diagnostic",b"[%s] ERROR: Can not init cp!!!"),
    (4,0x050D3C,0x0020154C,"aac-backend-open-diagnostic",b"aacDecoder_Open failed"),
    (4,0x050D54,0x0020159A,"aac-cp-decode-name",b"a2dp_cp_aac_lc_cp_decode"),
    (4,0x050E14,0x002015A2,"aac-pcm-sample-diagnostic",b"aac_lc_decode output mismatch samples:%d"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def annotations():
    return sorted((*((p,p+len(s)+1,key,DOC) for _,p,_,key,s in STRINGS), UNITY))


def verify(d):
    need(sha256(d).hexdigest()==DIGEST,"unpacked image SHA-256")
    directory=unpack_from("<52I",d,0x1C1414)
    md=Cs(CS_ARCH_ARM,CS_MODE_MCLASS|CS_MODE_THUMB)
    md.detail=True

    def off(addr,slot=None):
        if addr>=XIP:
            return addr-XIP
        if 0x0035C000<=addr<0x0035F540:
            return 0x019B88 + addr-0x0035C000
        if slot and EXEC<=addr<EXEC+SLOT[slot][1]-SLOT[slot][0]:
            return SLOT[slot][0]+addr-EXEC
        raise ValueError(f"Address outside checked view: {addr:#x} / {slot}")

    def ins(a,op,arg=None,slot=None):
        p=off(a,slot)
        i=next(md.disasm(d[p:p+4],a,count=1),None)
        need(i and i.mnemonic.split(".")[0]==op,f"{op} at {a:#x}, slot {slot}")
        if isinstance(arg,int):
            o=i.operands[-1]
            need(o.type==ARM_OP_IMM and o.imm==arg,f"immediate {arg:#x} at {a:#x}")
        elif arg is not None:
            need(i.op_str==arg,f"operands {a:#x}: {i.op_str} != {arg}")
        return i

    def lit(a,w,slot=None):
        o=ins(a,"ldr",slot=slot).operands[-1]
        need(o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC,f"literal reader {a:#x}")
        p=off(((a+4)&~3)+o.mem.disp,slot)
        need(unpack_from("<I",d,p)[0]==w,f"literal value {a:#x} / {slot}")

    for slot,(lo,hi,p,q,record) in SLOT.items():
        need(tuple(directory[slot+j]-FLASH for j in (0,13,26,39))==(p,q,lo,hi),f"overlay directory {slot}")
        need(record+112==q and unpack_from("<IBB",d,record)==(44100,2,16),f"descriptor bounds {slot}")
        # Stored shapes only: no role is assigned to these previously uncovered bytes.
        need(d[record+6:record+0x28]==bytes(14)+b"\1"+bytes(19),f"descriptor middle {slot}")
        old=((record,record+6),(record+0x28,record+0x70))
        need(all(p<=a<b<=record and all(b<=l or a>=r for l,r in old) for a,b,_,_ in annotations() if p<=a<q),
             f"no overlap with prior descriptor labels {slot}")
    for slot,p,a,label,s in STRINGS:
        need(d.startswith(s+b"\0",p),label)
        lit(a,LOAD+p-SLOT[slot][2],slot)
    for a,w in ((0x0C102B72,0x20010508),(0x0C1029CE,0x20010538),(0x0C1029D4,0x20100300),(0x0C10220A,0x20100270)):
        lit(a,w)
    for a,op,args in (
        (0x0C102B74,"b",0x0C1029D0),(0x0C1029D0,"movs",112),(0x0C1029D6,"bl",0x0C1B5710),
        (0x0C1029F8,"ldm","ip!, {r0, r1, r2, r3}"),(0x0C1029FC,"stm","r6!, {r0, r1, r2, r3}"),
        (0x0C102A06,"str","r3, [r1], #-0x38"),(0x0C102A0A,"ldr","r3, [r4, #0x50]"),
        (0x0C102A0C,"blx","r3"),(0x0C102236,"ldr","r0, [r5, #0x10]"),
        (0x0C10223C,"str","r0, [r4, #0xc]"),(0x0C10223E,"ldr","r0, [r5, #0x14]"),
        (0x0C102240,"str","r0, [r4, #0x10]"),
    ):
        ins(a,op,args)
    anchors={
        1:((0x002010F0,"movs",128),(0x0020111A,"str","r7, [r6, #0x10]"),(0x0020111C,"str","r7, [r6, #0x14]"),
           (0x0020111E,"bl",0x00201778),(0x0020112C,"mov",0x1500),(0x00201130,"bl",0x002C3DC8),
           (0x00201142,"mov",0x1500),(0x00201148,"bl",0x002C3DC8),
           (0x0020115A,"bl",0x002017E8),(0x002012A6,"bl",0x0035E83C),(0x00201372,"bl",0x0035E7CC)),
        4:((0x002010A8,"mov",1024),(0x002010C0,"str","ip, [r6, #0x10]"),(0x002010C4,"str","ip, [r6, #0x14]"),
           (0x002010C8,"bl",0x00201B40),(0x002010D6,"mov",0x8000),(0x002010DA,"bl",0x002C3DC8),
           (0x002010E6,"mov",0x8000),
           (0x002010EA,"bl",0x002BAFBC),(0x002010FA,"str","r0, [r1]"),(0x0020110A,"bl",0x00201BA0),
           (0x00201108,"strb","r2, [r3]"),(0x00201294,"strb","r1, [r3]"),
           (0x0020129A,"beq",0x0020152A),(0x00201540,"bl",0x00201964),
           (0x00201544,"str","r0, [r4]"),(0x00201990,"bl",0x002018F8),
           (0x00201916,"bl",0x0035C058),(0x00201408,"add","r1, sp, #0x40"),
           (0x0020140A,"bl",0x00201A24),(0x00201416,"ldrh","r1, [sp, #0x44]"),
           (0x0020142A,"cmp",24),(0x0020142E,"beq",0x002014EA),(0x00201430,"cmp",1024),
           (0x00201434,"bne",0x002015A2),(0x00201A3A,"ldr","r2, [r3, #4]"),
           (0x00201A3C,"strh","r2, [r4, #4]")),
    }
    for slot, checks in anchors.items():
        for a,op,args in checks:
            ins(a,op,args,slot)
    for slot,a,w in ((1,0x0020177A,0x0C1021F9),(1,0x00201156,0x002011F9),(1,0x002017EA,0x0C1038A9),
                     (4,0x00201B42,0x0C1021F9),(4,0x002010F4,0x2010046C),(4,0x00201106,0x00201285),
                     (4,0x00201104,0x20100470),(4,0x00201BA2,0x0C1038A9),(4,0x00201288,0x20100470),
                     (4,0x00201292,0x20100468)):
        lit(a,w,slot)
    for a,op,args in ((0x0035E7CC,"cbz",0x0035E7DE),(0x0035E7D0,"mov",0x1500),(0x0035E7D4,"movs",0),(0x0035E7D6,"bl",0x002B028C),
                      (0x0035E864,"add","r6, sp, #0x20"),(0x0035E868,"mov","ip, r6"),
                      (0x0035E86A,"strd","r6, sb, [sp, #8]"),
                      (0x0035E892,"ldm","r6!, {r0, r1, r2, r3}"),(0x0035E894,"stm","ip!, {r0, r1, r2, r3}"),
                      (0x0035E898,"ldm","r6, {r0, r1, r2, r3}"),(0x0035E89C,"stm","ip, {r0, r1, r2, r3}"),
                      (0x0035E8AA,"bl",0x0035C000)):
        ins(a,op,args)
    lit(0x0035E88A,0x200C5ADC)
    lit(0x0035C000,0x000324E9)
    lit(0x0035C058,0x000333D9)
    ua,ub,_,_=UNITY
    need(RAM2_FILE<=ua<ub<=RAM2_END and ub-ua==32 and RAM2_LOAD+ua-RAM2_FILE==0x200C5ADC and
         unpack_from("<8f",d,ua)==(1.0,)*8,"companion unity words outside slots")
    spans=annotations()
    need(len(spans)==16 and sum(b-a for a,b,_,_ in spans)==487 and
         all(a<b and (ua==a and ub==b or any(p<=a<b<=record for _,_,p,_,record in SLOT.values()))
             for a,b,_,_ in spans) and
         all(x[1]<=y[0] for x,y in zip(spans,spans[1:])),"manifest and disjointness")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image",type=Path)
    ap.add_argument("--ranges",action="store_true",help="print verified half-open annotated intervals")
    args=ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError,ValueError) as e:
        ap.exit(2,f"{e}\n")
    if args.ranges:
        for a,b,label,doc in annotations():
            print(f"0x{a:06x}\t0x{b:06x}\t{label}\t{doc}")
    else:
        print("OK: SBC/AAC ordinary data, 16 disjoint spans / 487 bytes, bounded backend consumers")


if __name__ == "__main__":
    main()
