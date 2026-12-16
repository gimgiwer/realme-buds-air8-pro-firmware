#!/usr/bin/env python3
"""Verify ordinary audio data and entry witnesses in the Main RAM2 tail."""
import argparse
from hashlib import sha256
import math
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory

XIP, LOAD, DELTA = 0x0C018000, 0x200B9B20, 0x1FE00000
RAM2_FILE, LO, HI = 0x00B5A8, 0x015790, 0x019B88
ISA = LOAD - DELTA
# Primary instruction-side entries proved by XIP or upper-SRAM witnesses.
ROOTS = tuple(x+DELTA for x in (0x002C3D08, 0x002C3D14, 0x002C3D6C, 0x002C438C))
# Footprints of inline pools, one PC-relative consumer per word.
POOLS = {
    0x015798: ("ram2-tail-cp-ready-literal", (0x002C3D08,)),
    0x0157E8: ("ram2-tail-a2dp-zero-alloc-literals", (0x002C3D56,0x002C3D58,0x002C3D18)),
    0x015840: ("ram2-tail-a2dp-free-literals", (0x002C3D72,0x002C3D9C,0x002C3D9E,0x002C3DB0)),
    0x015884: ("ram2-tail-a2dp-alloc-literals", (0x002C3DCA,0x002C3DF4,0x002C3DF6)),
    0x015918: ("ram2-tail-cp-queue-init-literals", (0x002C3E0C,0x002C3E0E,0x002C3E2C,0x002C3E38,0x002C3E46,0x002C3E54)),
    0x015A90: ("ram2-tail-cp-queue-push-literals", (0x002C3EAC,0x002C3EBA,0x002C3EBC,0x002C3EC4,0x002C3F92,0x002C3EF4)),
    0x015B34: ("ram2-tail-cp-queue-read-literals", (0x002C4046,0x002C404C,0x002C404E,0x002C408A)),
    0x015B88: ("ram2-tail-cp-queue-release-literals", (0x002C40BE,0x002C40C4,0x002C40C6)),
    0x015FBC: ("ram2-tail-audio-run-literals", (0x002C4390,0x002C43C0,0x002C4434,0x002C43DA,0x002C4522,
                                              0x002C4524,0x002C452A,0x002C452C,0x002C43C2,0x002C4430)),
}
# Calls to the previously verified non-returning diagnostic entry; only these
# sites may suppress a generic BL fallthrough in a conservative walker.
NORETURN = tuple(v+DELTA for v in (0x002C3D5A,0x002C3DA0,0x002C3DB2,0x002C3DF8,0x002C4526,0x002C452E))
# (offset, full transform size, selected frame size, first nonzero, first 32767)
# Storage footprints exclude the following two-byte alignment gap.
WINDOWS = (
    (0x01642C,256,120,17,120),
    (0x016530,128,64,1,64),
    (0x0166B8,512,240,33,239),
    (0x0168BC,256,128,1,124),
    (0x0169C0,512,256,1,256),
    (0x016BC4,128,60,9,60),
)
# Configuration prefix, section count, witness factory load.
FILTERS = (
    (0x016CBC,4,0x0C1B458A),
    (0x016EA8,5,0x0C1B45AC),
    (0x017094,5,0x0C1B45D0),
    (0x017280,5,0x0C1B45F6),
)
TEXT = (
    (0x016388,b"[%s] frame_size(%d) is not support",0x002C2DF8,"ram2-tail-half-window-frame-message"),
    (0x0163AC,b"[%s] win_size(%d) is not support",0x002C2D66,"ram2-tail-half-window-size-message"),
    (0x0163D0,b"get_conj_win_half",0x002C2D64,"ram2-tail-half-window-selector-name"),
    (0x0163E4,b"get_conj_win_half_512",0x002C2E0E,"ram2-tail-half-window-512-name"),
    (0x0163FC,b"get_conj_win_half_256",0x002C2E04,"ram2-tail-half-window-256-name"),
    (0x016414,b"get_conj_win_half_128",0x002C2DFA,"ram2-tail-half-window-128-name"),
    (0x016C48,b"currently samplerate convert not supported",0x0C1B467C,"ram2-tail-iir-rate-message"),
    (0x016C74,b"[%s]: no resampler needed",0x0C1B487C,"ram2-tail-iir-no-resampling-message"),
    (0x016CA0,b"iir_resample_choose_mode",0x0C1B487A,"ram2-tail-iir-mode-name"),
)
DATA = tuple(sorted((
    *((a,a+len(row)*4,name) for a,(name,row) in POOLS.items()),
    *((a,a+n+2,f"ram2-tail-window-{n}-{frame}") for a,n,frame,*_ in WINDOWS),
    *((a,a+12+24*q,f"ram2-tail-iir-config-{i}") for i,(a,q,_) in enumerate(FILTERS)),
    *((a,a+len(s)+1,name) for a,s,_,name in TEXT),
    (0x016C90,0x016C95,"ram2-tail-iir-ratio-first-smaller"),
    (0x016C98,0x016C9D,"ram2-tail-iir-ratio-first-larger"),
)))


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("expected unpacked 1.1.0.90 image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def off(v):
        if v >= XIP:
            return v-XIP
        if RAM2_FILE <= v-ISA+RAM2_FILE < HI:
            return v-ISA+RAM2_FILE
        if 0x0035C000 <= v < 0x0035F540:
            return 0x019B88+v-0x0035C000
        raise ValueError(f"unmapped witness {v:#x}")

    def at(v):
        p=off(v)
        i=next(md.disasm(image[p:p+4], v, count=1),None)
        if i is None:
            raise ValueError(f"cannot decode {v:#x}")
        return i

    def insn(v,m,o):
        i=at(v)
        equal((i.mnemonic.split(".")[0],i.op_str),(m,o),f"Thumb {v:#x}")

    def bl(v,to):
        insn(v,"bl",f"#{to:#x}")

    def literal(v,p=None,w=None):
        i=at(v)
        o=i.operands[-1]
        equal((i.mnemonic.split(".")[0],o.type,o.mem.base),("ldr",ARM_OP_MEM,ARM_REG_PC),"literal LDR")
        q=off(((v+4)&~3)+o.mem.disp)
        x=unpack_from("<I",image,q)[0]
        if p is not None:
            equal(q,p,f"literal offset at {v:#x}")
        if w is not None:
            equal(x,w,f"literal value at {v:#x}")
        return x

    equal(next(r for r in inventory(image) if r[2]=="Main RAM2"),
          (RAM2_FILE,HI,"Main RAM2",LOAD),"RAM2 mapping")
    equal(all(LO<=a<b<=HI for a,b,_ in DATA),True,"scoped spans")
    equal(all(a[1]<=b[0] for a,b in zip(DATA,DATA[1:])),True,"disjoint spans")
    for a,(_,consumers) in POOLS.items():
        for j,v in enumerate(consumers):
            literal(v,a+4*j)

    bl(0x0C10389A,0x0C1B53F0)
    literal(0x0C1B53F2,0x19D3FC,0x002C3D09)
    literal(0x0C1038C8,0x0EB8FC,0x002C3D09)
    literal(0x0C102940,0x0EAB0C,0x002C3D6D)
    literal(0x0C102942,0x0EAB10,0x002C3D15)
    bl(0x0C102946,0x0C0B3B84)
    insn(0x0C0B3B90,"blx","r1")
    insn(0x0C0B3B94,"strd","r4, r5, [r0, #0x10]")
    insn(0x002C3D3C,"bl","#0x2bb054")
    insn(0x002C3D4A,"bl","#0x2b028c")
    bl(0x0035F24E,0x002C438C)
    insn(0x002C43B2,"asrs","r2, r2, #2")
    insn(0x002C4506,"asrs","r0, r0, #2")
    insn(0x002C4482,"str","r2, [r1, r3, lsl #2]")
    insn(0x002C4486,"str","r2, [r5, r3, lsl #2]")
    for v in NORETURN:
        bl(v-DELTA,0x002B4A48)

    # Constructor's actual six selections of transform size and inclusive
    # final index, as preparation for a signed halfword load loop.
    for v,m,o in (
        (0x0C0E449A,"cmp","r5, #0x40"), (0x0C0E44A4,"cmp","r5, #0x3c"),
        (0x0C0E44A8,"cmp","r5, #0x80"), (0x0C0E44AE,"cmp","r5, #0x78"),
        (0x0C0E44B4,"cmp","r5, #0x100"), (0x0C0E44BC,"cmp","r5, #0xf0"),
        (0x0C0E44CE,"mov","r7, #0x100"), (0x0C0E44E0,"movs","r7, #0x40"),
        (0x0C0E466C,"mov","r7, r5"), (0x0C0E4682,"movs","r7, #0x80"),
        (0x0C0E468C,"mov","r7, r5"), (0x0C0E469C,"mov","r7, r5"),
        (0x0C0E45FE,"subs","r1, r0, #2"), (0x0C0E4600,"add","r0, r0, r7, lsl #1"),
        (0x0C0E4604,"ldrsh","r2, [r1, #2]!"), (0x0C0E4616,"cmp","r0, r1"),
        (0x0C0E463A,"bne","#0xc0e4604"),
    ):
        insn(v,m,o)
    bl(0x0C0E45DA,0x0C1B6450)
    literal(0x0C1B6452,None,0x002C2D51)
    for (a,n,frame,first,peak),pointer_reader in zip(WINDOWS,(
        0x002C2DDA,0x002C2D9E,0x002C2DD2,0x002C2DE2,0x002C2DC2,0x002C2DCA,
    )):
        literal(pointer_reader,None,LOAD+a-RAM2_FILE)
        raw=unpack_from("<"+str(n//2+1)+"h",image,a)
        equal((raw[0],raw[-1],next(i for i,x in enumerate(raw) if x),raw.index(32767)),
              (0,32767,first,peak),f"window exact endpoints {n}/{frame}")
        equal(all(v<=w for v,w in zip(raw,raw[1:])),True,"monotone half-window")
        equal(image[a+n+2:a+n+4],b"\0\0","following halfword is outside table")
        match={0x01642C:(16,104,32768),0x016530:(0,64,32767),0x0166B8:(32,208,32768),0x016BC4:(8,52,32767)}
        if a in match:
            start,width,gain=match[a]
            equal(tuple(min(32767,round(gain*math.sin(math.pi/2*min(1,max(0,(k-start)/width)))))
                        for k in range(n//2+1)),raw,"exact quantized quarter-sine envelope")

    for p,s,v,_ in TEXT:
        equal(image[p:p+len(s)+1],s+b"\0","exact bounded diagnostic text")
        literal(v,None,LOAD+p-RAM2_FILE)
    literal(0x0C1B486E,0x19C884,0x200C5208)
    literal(0x0C1B4874,0x19C888,0x200C5210)
    equal(image[0x016C90:0x016C95],bytes((0,1,2,8,3)),"first-smaller ratio mapping")
    equal(image[0x016C98:0x016C9D],bytes((4,5,6,8,7)),"first-larger ratio mapping")
    for v,m,o in (
        (0x0C1B4850,"subs","r3, #2"),(0x0C1B4852,"cmp","r3, #4"),
        (0x0C1B4868,"subs","r3, #2"),(0x0C1B486A,"cmp","r3, #4"),
        (0x0C1B4870,"ldrb","r0, [r2, r3]"),(0x0C1B4876,"ldrb","r0, [r2, r3]"),
        (0x0C0E1A32,"ldr","r3, [r1]"),(0x0C0E1A3A,"vldr","s0, [r1, #4]"),
        (0x0C0E1A60,"ldr","r3, [sb, #8]"),(0x0C0E1B6E,"cmp","r3, r5"),
        (0x0C0E1B70,"add","r4, r4, #0x18"),(0x0C0E1B76,"ldrb","r3, [r4, #0xc]"),
        (0x0C0E1BB0,"vldr","s4, [r4, #0x14]"),(0x0C0E1BB4,"vldr","s3, [r4, #0x10]"),
        (0x0C0E1BB8,"vldr","s2, [r4, #0x20]"),(0x0C0E1BBC,"vldr","s1, [r4, #0x1c]"),
        (0x0C0E1BC0,"vldr","s0, [r4, #0x18]"),
    ):
        insn(v,m,o)
    bl(0x0C1B492A,0x0C0E1A20)
    for p, count, v in FILTERS:
        literal(v,None,LOAD+p-RAM2_FILE)
        equal(unpack_from("<III",image,p),(0,0,count),"filter initializer header")
        for i in range(count):
            tag,*coefs=unpack_from("<I5f",image,p+12+24*i)
            equal((tag,all(math.isfinite(x) for x in coefs)),(1,True),"one fixed-coefficient section")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked",type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, StopIteration) as e:
        parser.error(str(e))
    print(f"OK: {len(ROOTS)} audio seeds; {len(DATA)} spans/{sum(b-a for a,b,_ in DATA)} bytes")


if __name__=="__main__":
    main()
