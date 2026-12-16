#!/usr/bin/env python3
"""Verify segment 4 ANC arithmetic and the nominal PCM decimator in unpacked 1.1.0.90."""
import argparse
import sys
from hashlib import sha256
from math import log10
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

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

    for p,values,refs in LOCAL_POOLS:
        check(unpack_from("<"+"I"*len(values),data,p)==values,f"words at {p:#x}")
        for i,(wanted,reader) in enumerate(zip(values,refs)):
            a=p+4*i
            va=0x4c0000+a-0x1e780c
            m=ins(reader,"vldr").operands[1].mem
            check(((reader+4)&~3)+m.disp == va and off(va)==a
                  and literal(reader,"vldr")==wanted,f"PC-relative float read at {reader:#x}")
    check(len(LOCAL_POOLS)==10 and sum(4*len(v) for _,v,_ in LOCAL_POOLS)==148,
          "ten data ranges, 148 bytes")
    check(all(0x1e780c<=p<=p+4*len(w)<=0x1fa36c and len(w)==len(r)
              for p,w,r in LOCAL_POOLS)
          and all(LOCAL_POOLS[i - 1][0] + 4 * len(LOCAL_POOLS[i - 1][1]) <= LOCAL_POOLS[i][0]
                  for i in range(1, len(LOCAL_POOLS))),
          "disjoint segment 4 ranges")

    # Raw squares, normalized frame powers and separately stored reconstruct scales.
    for site,name,args in (
        (0x4c4a4c,"vstr","s6, [r4, #0x40]"), (0x4c4a5c,"vstr","s4, [r4, #0x44]"),
        (0x4c4a6c,"vmul","s10, s10, s8"), (0x4c4a7c,"vmul","s10, s10, s10"),
        (0x4c4a8c,"vmul","s12, s12, s8"), (0x4c4a94,"vmul","s10, s12, s12"),
        (0x4c4c4a,"vmul","s0, s0, s4"), (0x4c4c56,"vdiv","s0, s0, s6"),
        (0x4c4c5a,"vdiv","s2, s2, s6"), (0x4c4c6a,"vmul","s4, s4, s6"),
        (0x4c4c6e,"vmul","s6, s8, s6"), (0x4c4c82,"vstr","s0, [r4, #0x20]"),
        (0x4c4c86,"vstr","s2, [r4, #0x24]"), (0x4c4cb0,"add","r2, r2, r3, lsr #29"),
        (0x4c4cb4,"asrs","r2, r2, #3"), (0x4c4cb6,"ssat","r2, #0x10, r2"),
        (0x4c4d2c,"ldrsh","r6, [r1, #2]"), (0x4c4d30,"vldr","s4, [r4, #0x98]"),
        (0x4c4d42,"vmul","s2, s2, s0"), (0x4c4d48,"vmul","s2, s2, s4"),
        (0x4c520e,"ldrsh","r1, [r6, #2]"), (0x4c5212,"vldr","s4, [r4, #0x98]"),
        (0x4c5224,"vmul","s2, s2, s0"), (0x4c522a,"vmul","s2, s2, s4"),
    ):
        exact(site,name,args)

    # Algebraic spot checks for the inline energy diagnostic, not target execution.
    exact(0x4c5d16,"vdiv","s0, s0, s2")
    exact(0x4c5d36,"bfi","r0, r1, #0x17, #9")
    exact(0x4c5d82,"vmul","s0, s0, s2")
    mem(0x4c5d86,"vstr",0x48)
    check(literal(0x4c5d4c,"vldr")==0x34000000,"separate log bit-scale literal")
    a,b,c,d,scale=unpack_from("<5f",data,0x1ed714)
    for x in (0.0625,0.25,0.5,1.0,2.0,4.0,10.0,100.0):
        bits=unpack_from("<I",pack("<f",x))[0]
        mantissa=unpack_from("<f",pack("<I",(bits & 0x7fffff)|0x3f000000))[0]
        f=(bits*2**-23+d+b*mantissa+c/(mantissa+a))*scale
        check(abs(f-10*log10(x))<0.0002,f"logarithm formula spot check {x:g}")

    # Secondary spectral normalization and separate power smoothing.
    for site,name,args in (
        (0x4c7918,"vmaxnm","s0, s2, s0"), (0x4c7924,"vmul","s2, s0, s2"),
        (0x4c793e,"vmov","s0, #1.000000e+00"), (0x4c79a8,"vadd","s4, s4, s2"),
        (0x4c79ac,"vadd","s0, s4, s0"), (0x4c79b0,"vstr","s4, [r0]"),
        (0x4c79fc,"vdiv","s2, s2, s0"), (0x4c7a14,"vmul","s6, s6, s4"),
        (0x4c7a20,"vmul","s6, s6, s2"), (0x4c7aac,"vmul","s6, s2, s2"),
        (0x4c7ab4,"vmul","s4, s4, s0"), (0x4c7ab8,"vmul","s6, s6, s2"),
        (0x4c7ac0,"vadd","s4, s6, s4"), (0x4c7b10,"vadd","s4, s6, s4"),
        (0x4c7ee8,"vdiv","s0, s0, s2"), (0x4c7eec,"vsqrt","s0, s0"),
        (0x4c7f3a,"vadd","s2, s2, s20"), (0x4c7f60,"vadd","s2, s2, s27"),
        (0x4c7f64,"vadd","s0, s0, s25"), (0x4c7f6c,"vdiv","s0, s0, s2"),
    ):
        exact(site,name,args)
    calls(0x54f12c,0x4c7ef0)

    # Verified ordinary mode-4 callback and per-width filters.
    ins(0x5575d6,"cmp",7)
    ins(0x5575e2,"bhi",0x557728)
    exact(0x5575e8,"tbb","[pc, r7]")
    table=0x5575ec
    check(table+2*data[off(table)+4]==0x557664,"resampler mode-4 branch")
    exact(0x55767c,"movw","r2, #0x27f9")
    exact(0x557682,"movt","r2, #0x4d")
    ins(0x557686,"b",0x55771a)
    exact(0x557720,"str","r2, [r4, #0x18]")
    calls(0x4d2b44,0x4c98a0,0x4c98d4,0x4c9908)
    exact(0x4d2b50,"ldr","r6, [r0, #0x18]")
    exact(0x4d2b5a,"blx","r6")
    ins(0x4d27f8,"push")
    verify_ops(((0x4d2806,"cmp",32),(0x4d280c,"beq",0x4d28fc),
                (0x4d280e,"cmp",24),(0x4d2810,"beq",0x4d29d4),(0x4d2814,"cmp",16)))
    calls(0x54ad34,0x4d281e)
    calls(0x54b0ec,0x4d2900)
    calls(0x54af34,0x4d29d8)
    exact(0x4d2910,"mul","r8, r5, ip")
    exact(0x4d29e8,"mul","r8, r5, ip")
    ins(0x4d2920,"lsl",2)
    ins(0x4d29f8,"lsl",2)


# Unpacked start, exact words, one VFP witness for every word (all are binary32).
LOCAL_POOLS = (
    (0x1e926c,(0x3d000000,),(0x4c1970,)),
    (0x1ec510,(0,0x34000000,0x3e99999a,0x3f333333),(0x4c4a08,0x4c4a28,0x4c4c42,0x4c4c62)),
    (0x1ec86c,(0x48800000,),(0x4c4d16,)),
    (0x1eccf0,(0x4b000000,),(0x4c51f8,)),
    (0x1ed29c,(0x3f666666,0xbf666666),(0x4c590e,0x4c5926)),
    (0x1ed710,(0x4afffe00,0x3eb444f9,0xbfbfbf75,0xbfdce9a3,0xc2f87377,0x4040a8c2,
               0x47c35000,0x4b189680),(0x4c5bb0,0x4c5d1a,0x4c5d58,0x4c5d1e,0x4c5d22,
                                      0x4c5d6c,0x4c5e1e,0x4c5e2e)),
    (0x1ed864,(0x34000000,),(0x4c6040,)),
    (0x1edd5c,(0x47c35000,0x461c4000,0x4afffe00),(0x4c617a,0x4c617e,0x4c61f6)),
    (0x1ef1f0,(0x3dcccccd,0x3f7d70a4,0x3f733333,0x3d4cccd0),(0x4c791c,0x4c7a00,
                                                            0x4c7aa8,0x4c7ab0)),
    (0x1ef9ec,(0xbb449ba6,0xc119e331,0xc166d4ca,0,0xc2fc0000,0x42f28c51,0x409af5f8,
               0x41ddd2fe,0xbfbebc8d,0x4b000000,0x3b449ba6,0x3a83126f),
              tuple(range(0x4c7e9e,0x4c7ece,4))),
)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args=parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified 10 sensor segment 4 ANC data ranges (148 bytes) and one nominal PCM decimator entry.")


if __name__=="__main__":
    main()
