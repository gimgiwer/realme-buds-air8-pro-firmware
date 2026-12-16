#!/usr/bin/env python3
"""Verify local math tables, resampler modes and exact filter preset fields in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    views = []
    for a, b, name, addr in inventory(data):
        if name.startswith("Sensor segment "):
            views.append((a, b, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((a, b, addr - 0x1FE00000))

    def off(addr):
        for a, b, base in views:
            if base <= addr < base + b - a:
                return a + addr - base
        raise ValueError(f"Unmapped sensor address {addr:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"operand at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", data, off(((addr + 4) & ~3) + m.disp))[0]

    def mem(site, op, displacement):
        i = ins(site, op)
        check(i.operands[-1].mem.disp == displacement, f"displacement at {site:#x}")
        return i

    def calls(target, *sites):
        for site in sites:
            ins(site, "bl", target)

    def verify_ops(operations):
        for a, op, *arg in operations:
            ins(a, op, *arg)

    def verify_fields(fields):
        for a, op, disp in fields:
            mem(a, op, disp)

    def exact(site,name,args):
        check(ins(site,name).op_str == args,f"register operands at {site:#x}")

    def address_pair(lo,hi,want):
        a,b = ins(lo,"movw",want&0xffff),ins(hi,"movt",want>>16)
        check(a.operands[0].reg == b.operands[0].reg,f"paired address at {lo:#x}")

    def adr_target(site,dst):
        i=ins(site,"adr")
        check(((site+4)&~3)+i.operands[1].imm == dst,f"ADR target at {site:#x}")
        return i

    counts=[]
    for base,end,hash_,sites in POOLS:
        expect=set(range(base,end))
        covered=set()
        for site,name,dst,width in sites:
            if name=="adr":
                i=adr_target(site,dst)
                read=ins(site+i.size,"ldrd")
                check(read.operands[-1].mem.base==i.operands[0].reg,f"LDRD consumer at {site:#x}")
                actual=8
            else:
                i=ins(site,name)
                m=i.operands[1]
                check(m.type==ARM_OP_MEM and m.mem.base==ARM_REG_PC
                      and ((site+4)&~3)+m.mem.disp==dst,f"literal read at {site:#x}")
                actual=8 if i.reg_name(i.operands[0].reg).startswith("d") else 4
            check(actual==width,f"literal width at {site:#x}")
            covered.update(range(dst,dst+width))
        check(covered==expect and sha256(data[off(base):off(end)]).hexdigest()==hash_,
              f"complete referenced literal pool at {base:#x}")
        counts.append(end-base)

    # Exact ratio bounds, byte selectors and the eight-mode dispatcher.
    calls(0x557780,0x4c886c,0x4c8894,0x4c88bc,0x4c88e4)
    calls(0x5575ac,0x4c887a,0x4c88a2,0x4c88ca,0x4c88f2)
    for site,select,read,base,file_off,values in (
        (0x557790,0x55779a,0x55779e,0x557810,0x1e06b0,(4,5,6,8,7)),
        (0x5577b4,0x5577be,0x5577c2,0x557808,0x1e06a8,(0,1,2,8,3)),
    ):
        ins(site,"subs",2)
        ins(site+2,"cmp",5)
        ins(site+4,"itt")
        ins(site+6,"movs",8)
        ins(site+8,"pop")
        adr_target(select,base)
        exact(read,"ldrb","r0, [r0]")
        check(off(base)==file_off and tuple(data[file_off:file_off+5])==values,
              f"ratio mode selection at {select:#x}")
        counts.append(5)
    ins(0x55778e,"cbnz",0x5577b0)
    ins(0x5577ae,"cbz",0x5577b4)
    ins(0x5577b0,"movs",8)

    ins(0x5575d6,"cmp",7)
    ins(0x5575e2,"bhi",0x557728)
    exact(0x5575e8,"tbb","[pc, r7]")
    base=0x5575ec
    offsets=tuple(data[off(base):off(base)+8])
    check(off(base)==0x1e048c and offsets==(4,78,22,40,60,98,116,134),
          "literal TBB table and eight byte offsets")
    check(tuple(base+2*v for v in offsets)==tuple(r[0] for r in MODE_ROWS),
          "TBB branch starts")
    counts.append(8)
    for row in MODE_ROWS:
        start,lo_addr,hi_addr,rate_site,rate,call,low_fn,high_fn,factor_site,factor,preset,fn=row
        check(start<=lo_addr,"mode body entry")
        ins(rate_site,"mov" if rate==16000 else "movw",rate)
        address_pair(lo_addr,hi_addr,preset)
        calls(0x55745c,call)
        ins(factor_site,"movs",factor)
        address_pair(low_fn,high_fn,fn)
    for site,name,args in (
        (0x5575f8,"lsls","r1, r6, #1"), (0x557688,"add","r1, r6, r6, lsl #1"),
        (0x55761c,"lsls","r1, r6, #2"), (0x55763c,"add","r0, r6, r6, lsl #1"),
        (0x557644,"lsls","r1, r0, #1"), (0x55766c,"mov","r1, r6"),
        (0x5576b8,"mov","r1, r6"), (0x5576dc,"mov","r1, r6"), (0x557700,"mov","r1, r6"),
        (0x55771a,"strd","r1, r0, [r4, #0x10]"), (0x557720,"str","r2, [r4, #0x18]"),
    ):
        exact(site,name,args)
    calls(0x543298,0x557730,0x5577cc)
    calls(0x54382c,0x5432e6)
    ins(0x543940,"b",0x543940)

    # Exact fields read from each segment-5 preset; don't fingerprint unused slots.
    calls(0x54aaac,0x5574f4)
    calls(0x54b200,0x54abe6)
    verify_fields(((0x54aac6,"ldr",0),(0x54aad0,"vldr",4),(0x54ab12,"ldr",8),
                   (0x54ac3c,"ldrb",-4),(0x54ac26,"vstr",0xc),(0x54ac32,"vstr",0x10)))
    exact(0x54abdc,"vldmia","r6, {s3, s4}")
    exact(0x54abe0,"vldmia","r0, {s0, s1, s2}")
    verify_ops(((0x54ac12,"adds",24),(0x54ac38,"cmp"),(0x54ac3a,"bhs",0x54ab98),
                (0x54ac40,"cmp",1),(0x54ac42,"beq",0x54abd8),(0x54ac1e,"vneg"),
                (0x54ac2e,"vneg")))
    for p,n,hash_ in PRESETS:
        check(unpack_from("<3I",data,p)==(0,0,n),f"preset header at {p:#x}")
        prefix=data[p:p+12]
        for j in range(n):
            a=p+12+24*j
            check(data[a]==1,f"raw coefficient row at {a:#x}")
            prefix+=data[a:a+1]+data[a+4:a+24]
        check(sha256(prefix).hexdigest()==hash_,f"consumed fields of preset at {p:#x}")
        counts.append(len(prefix))
    check(sum(counts)==877 and len(POOLS)+3+sum(n+1 for _,n,_ in PRESETS)==33,
          "33 exact spans, 877 data bytes")


# (first address, end address, digest, ((reader, form, accessed address, bytes), ...))
POOLS = (
    (0x552c20,0x552c6c,"39c586796fca0a1529f503f3413631b39a853fcee7a12c4a5d1b790acf611052", (
        (0x552a24, "adr", 0x552c20, 8),
        (0x552a40, "adr", 0x552c28, 8),
        (0x552b5c, "adr", 0x552c30, 8),
        (0x552b6c, "adr", 0x552c38, 8),
        (0x552bac, "adr", 0x552c40, 8),
        (0x552a00, "ldr", 0x552c48, 4),
        (0x552a14, "ldr", 0x552c4c, 4),
        (0x552a32, "ldr", 0x552c50, 4),
        (0x552a74, "ldr", 0x552c54, 4),
        (0x552a7c, "ldr", 0x552c58, 4),
        (0x552aae, "ldr", 0x552c5c, 4),
        (0x552af8, "ldr", 0x552c60, 4),
        (0x552bba, "ldr", 0x552c64, 4),
        (0x552c0a, "ldr", 0x552c68, 4),
    )),
    (0x552e18,0x552e44,"7a44c9e90c3bffb08af1ca910b2c673fa5c4e7346501b34c74ffc85b95bcc622", (
        (0x552db0, "adr", 0x552e18, 8),
        (0x552c8c, "adr", 0x552e20, 8),
        (0x552cca, "adr", 0x552e28, 8),
        (0x552da2, "ldr", 0x552e30, 4),
        (0x552d00, "adr", 0x552e34, 8),
        (0x552d3a, "adr", 0x552e3c, 8),
    )),
    (0x553164,0x5531ac,"a489e96993c590c1ae29a5339b74e5f27fe4582c38be970555d3b9048e565280", (
        (0x552fde, "ldr", 0x553164, 4),
        (0x552fe6, "ldr", 0x553168, 4),
        (0x552fec, "vldr", 0x55316c, 4),
        (0x552ff2, "ldr", 0x553170, 4),
        (0x552ff8, "ldr", 0x553174, 4),
        (0x553000, "ldr", 0x553178, 4),
        (0x553006, "ldr", 0x55317c, 4),
        (0x553022, "vldr", 0x553180, 4),
        (0x553026, "vldr", 0x553184, 4),
        (0x55302a, "vldr", 0x553188, 4),
        (0x553032, "vldr", 0x55318c, 4),
        (0x553036, "vldr", 0x553190, 4),
        (0x553090, "vldr", 0x553194, 4),
        (0x553116, "vldr", 0x553198, 4),
        (0x553128, "ldr", 0x55319c, 4),
        (0x55312e, "vldr", 0x5531a0, 4),
        (0x553136, "vldr", 0x5531a4, 4),
        (0x55313a, "vldr", 0x5531a8, 4),
    )),
    (0x553640,0x553694,"b57effa1910e16d571587bb4c29141c0c89785e43ddc52ed017c12f80f6bdeab", (
        (0x553452, "adr", 0x553640, 8),
        (0x55345c, "adr", 0x553648, 8),
        (0x55346e, "adr", 0x553650, 8),
        (0x553480, "adr", 0x553658, 8),
        (0x553492, "adr", 0x553660, 8),
        (0x5534a4, "adr", 0x553668, 8),
        (0x553618, "vldr", 0x553670, 8),
        (0x553632, "vldr", 0x553678, 8),
        (0x5534bc, "ldr", 0x553680, 4),
        (0x553504, "ldr", 0x553684, 4),
        (0x55358e, "ldr", 0x553688, 4),
        (0x553598, "ldr", 0x55368c, 4),
        (0x553620, "ldr", 0x553690, 4),
    )),
    (0x553d00,0x553d24,"c9d16035d75ea91e5f3b60e2cb0f5b521acbd6a3443c78f645f9cb617385502f", (
        (0x553a48, "vldr", 0x553d00, 8),
        (0x553b4c, "adr", 0x553d08, 8),
        (0x553a36, "ldr", 0x553d10, 4),
        (0x553a74, "ldr", 0x553d14, 4),
        (0x553aaa, "ldr", 0x553d18, 4),
        (0x553ae8, "ldr", 0x553d1c, 4),
        (0x553b40, "ldr", 0x553d20, 4),
    )),
    (0x554038,0x55406c,"2f644ca1d2935ff21db5af5c79c5f258c882c904d3be30a6acac6cc26e2e2911", (
        (0x553fc6, "adr", 0x554038, 8),
        (0x553f88, "ldr", 0x554040, 4),
        (0x553f32, "adr", 0x554044, 8),
        (0x553f3c, "adr", 0x55404c, 8),
        (0x553f4e, "adr", 0x554054, 8),
        (0x553f60, "adr", 0x55405c, 8),
        (0x553f72, "adr", 0x554064, 8),
    )),
    (0x554988,0x5549b8,"7d2b87045a4caf010b7cebc68239b1d0719ed5f8cfabb407748776ec332cee47", (
        (0x5548ec, "adr", 0x554988, 8),
        (0x55491e, "adr", 0x554990, 8),
        (0x554936, "adr", 0x554998, 8),
        (0x55497c, "adr", 0x5549a0, 8),
        (0x5548ae, "ldr", 0x5549a8, 4),
        (0x5548b4, "ldr", 0x5549ac, 4),
        (0x55494c, "ldr", 0x5549b0, 4),
        (0x554952, "ldr", 0x5549b4, 4),
    )),
)

# Entry, preset low/high, rate instruction/value, factory call, callback low/high,
# factor instruction/value, preset address and odd callback.
MODE_ROWS = (
    (0x5575f4,0x5575f4,0x5575fe,0x5575fa,16000,0x557608,0x55760c,0x557612,0x557610,2,0x202e151c,0x4d1ead),
    (0x557688,0x55768c,0x557694,0x557690,48000,0x55769e,0x5576a2,0x5576a8,0x5576a6,3,0x202e1708,0x4d1ead),
    (0x557618,0x557618,0x557622,0x55761e,48000,0x55762c,0x557630,0x557636,0x557634,4,0x202e18f4,0x4d1ead),
    (0x55763c,0x557640,0x55764a,0x557646,48000,0x557654,0x557658,0x55765e,0x55765c,6,0x202e1ae0,0x4d1ead),
    (0x557664,0x557664,0x55766e,0x557668,16000,0x557678,0x55767c,0x557682,0x557680,2,0x202e151c,0x4d27f9),
    (0x5576b0,0x5576b0,0x5576ba,0x5576b4,48000,0x5576c4,0x5576c8,0x5576ce,0x5576cc,3,0x202e1708,0x4d27f9),
    (0x5576d4,0x5576d4,0x5576de,0x5576d8,48000,0x5576e8,0x5576ec,0x5576f2,0x5576f0,4,0x202e18f4,0x4d27f9),
    (0x5576f8,0x5576f8,0x557702,0x5576fc,48000,0x55770c,0x557710,0x557716,0x557714,6,0x202e1ae0,0x4d27f9),
)

PRESETS=(
    (0x1fb748,4,"aa8d5118b456adbb324fc8010a3ea6e939103d4d24d5ca6216cc2cdac0ee87fb"),
    (0x1fb934,5,"e826cf244edbe2145e400ba185cc5ad1e13c42e0e165babba41574362f5a2401"),
    (0x1fbb20,5,"a2a1d679269a99a4060df08971f7f22d4dbecb868560e24a03910831d924166c"),
    (0x1fbd0c,5,"27a90825c0eba893f965a557e05d3dae6b28cd332371d17d0ed17b8ed5eb471c"),
)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args=parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified 33 sensor numeric data spans (877 bytes), eight resampling modes and two diagnostic stops.")


if __name__=="__main__":
    main()
