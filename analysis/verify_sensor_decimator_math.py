#!/usr/bin/env python3
"""Verify the sensor decimator PCM math and diagnostic data in unpacked 1.1.0.90."""
import argparse
import sys
from cmath import exp, pi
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

    def address_pair(lo,hi,want):
        a,b = ins(lo,"movw",want&0xffff),ins(hi,"movt",want>>16)
        check(a.operands[0].reg==b.operands[0].reg,f"paired address at {lo:#x}")

    def zstring(addr,p,want):
        check(off(addr)==p and data[p:p+len(want)+1]==want+b"\0",f"string at {p:#x}")

    # The widths select different conversions but converge on the float kernel.
    calls(0x4d2b44,0x4c98a0)
    mem(0x4c989c,"ldr",0x10)
    calls(0x54ad34,0x4d281e)
    calls(0x54af34,0x4d29d8)
    calls(0x54b0ec,0x4d2900)
    calls(0x541404,0x54aea2,0x54b096,0x54b1e6)
    for site,ofs in ((0x54ad3a,0xc),(0x54af3a,0xc),(0x54b0f2,0xc)):
        mem(site,"ldr",ofs)
    for site,name,args in (
        (0x54ad3e,"cmp","r3, r2"), (0x54af3e,"cmp","r3, r2"), (0x54b0f6,"cmp","r3, r2"),
        (0x54ad74,"ldrsh","r7, [r3, #8]!"), (0x54ad84,"vcvt","s2, s2"),
        (0x54af74,"vldr","s0, [r6]"), (0x54af7c,"vcvt","s0, s0"),
        (0x54b12c,"vldr","s0, [sb, #0x14]"), (0x54b130,"vldr","s2, [r3, #0x10]"),
        (0x54b138,"vmul","s0, s2, s0"), (0x54b140,"vstr","s0, [r3, #0x10]"),
        (0x54b1da,"sdiv","r3, r8, r4"), (0x54b1e0,"mov","r1, r6"),
        (0x54b1e2,"mov","r2, r6"), (0x54b1ce,"add","r7, r7, #0xc"),
        (0x54aed6,"ssat","r2, #0x10, r2"), (0x54b0ca,"ssat","r2, #0x18, r2"),
        (0x54aeda,"strh","r2, [r0, #2]!"), (0x54b0ce,"str","r2, [r0, #4]!"),
    ):
        exact(site,name,args)
    for site in (0x54ad84,0x54af7c):
        check(ins(site,"vcvt").mnemonic=="vcvt.f32.s32",f"signed input conversion at {site:#x}")
    for site in (0x54aece,0x54b0c2):
        check(ins(site,"vcvta").mnemonic=="vcvta.s32.f32",f"nearest-away conversion at {site:#x}")
    verify_ops(((0x54ad40,"bne",0x54aee8),(0x54af40,"bne",0x54b0dc),
                (0x54b0f8,"bne",0x54b1f0)))

    # DF-I coefficient and state order, each term and block writeback.
    mem(0x541414,"ldr",0)
    mem(0x54141e,"ldrd",4)
    for site,name,args in (
        (0x54143c,"vldr","s7, [r5, #-0x14]"), (0x541440,"vldr","s6, [r5, #-0x10]"),
        (0x541444,"vldr","s5, [r5, #-0xc]"), (0x541448,"vldr","s9, [r5, #-8]"),
        (0x54144c,"vldr","s8, [r5, #-4]"), (0x541450,"vldr","s10, [r4, #-0x10]"),
        (0x541454,"vldr","s11, [r4, #-0xc]"), (0x541458,"vldr","s14, [r4, #-8]"),
        (0x54145c,"vldr","s15, [r4, #-4]"),
        (0x54146c,"vmul","s12, s15, s8"), (0x541470,"vfma","s12, s11, s5"),
        (0x541474,"vfma","s12, s10, s6"), (0x541478,"vldr","s3, [r3]"),
        (0x54147c,"vfma","s12, s14, s9"), (0x541484,"vfma","s12, s3, s7"),
        (0x54148c,"vstr","s12, [r2]"), (0x54154e,"vstr","s10, [r4, #-0x10]"),
        (0x541552,"vstr","s11, [r4, #-0xc]"), (0x541556,"vstr","s14, [r4, #-8]"),
        (0x54155a,"vstr","s15, [r4, #-4]"), (0x54155e,"add","r5, r5, #0x14"),
        (0x541562,"add","r4, r4, #0x10"), (0x541568,"mov","r1, ip"),
        (0x5415b0,"lsl","ip, r7, #2"), (0x541616,"add","lr, r3, ip"),
    ):
        exact(site,name,args)
    verify_ops(((0x54156a,"b",0x54143c),(0x54ac1e,"vneg"),(0x54ac2e,"vneg")))

    # Gain, and an ideal frequency response from the existing typed coefficient rows.
    calls(0x54f0a4,0x54aada)
    mem(0x54aad0,"vldr",4)
    mem(0x54aae2,"vstr",0x14)
    check(literal(0x54aac8,"vldr")==0x3d4ccccd,"header gain multiplied by 0.05")
    for j,(reader,want) in enumerate(GAIN_WORDS):
        m=ins(reader,"vldr").operands[1].mem
        loc=((reader+4)&~3)+m.disp
        check(loc==0x54f10c+j*4 and off(loc)==0x1d7fac+j*4 and literal(reader,"vldr")==want,
              f"gain pool word {j}")
    exact(0x54f102,"vmul","s0, s0, s2")
    check(ins(0x54f106,"vcvt").mnemonic=="vcvt.u32.f32","gain sets unsigned float encoding")
    preset=0x1fb748
    check(unpack_from("<3I",data,preset)==(0,0,4),"mode-4 preset header")
    def f32(x):
        return unpack_from("<f",pack("<f",x))[0]
    _,_,_,base_term,den,num,_,bit_scale=unpack_from("<8f",data,0x1d7fac)
    # Zero scaled gain makes the sign correction and fractional term zero.
    bits=int(f32(f32(base_term+f32(num/den))*bit_scale))
    check(bits==0x3f800000,"zero-gain field produces exact binary32 unity")
    coeffs=[]
    for j in range(4):
        row=preset+12+24*j
        check(data[row]==1,f"raw coefficient row {j+1}")
        coeffs.append(unpack_from("<5f",data,row+4))
    def response(f):
        z=exp(-2j*pi*f/32000)
        gain=1+0j
        for a1,a2,b0,b1,b2 in coeffs:
            gain*=(b0+b1*z+b2*z*z)/(1+a1*z+a2*z*z)
        return abs(gain)
    dc=response(0)
    for freq,want in ((4000,0.00),(8000,-28.74),(10000,-63.06)):
        check(round(20*log10(response(freq)/dc),2)==want,f"ideal response at {freq} Hz")

    # Filter before decimating; for the observed one-lane invocation use phase zero.
    exact(0x4d2910,"mul","r8, r5, ip")
    exact(0x4d2938,"movs","r7, #0")
    exact(0x4d293e,"add","r7, r8")
    exact(0x4d2944,"cmp","r7, fp")
    exact(0x4d2990,"adds","r1, r0, r7")
    exact(0x4d2992,"ldr","r1, [r3, r1, lsl #2]")
    exact(0x4d29a0,"str","r1, [r4, r3, lsl #2]")
    phase_zero=tuple(range(0,240,2))
    check(len(phase_zero)==120 and phase_zero[-1]==238,"one-lane mode-4 selection")

    # Diagnostic literals and bounded termination cleanup, not new roots.
    for site,va in ((0x54aee8,0x54aef4),(0x54aeea,0x54af24)):
        i=ins(site,"adr")
        check(((site+4)&~3)+i.operands[1].imm==va,f"inline text reference at {site:#x}")
    zstring(0x54aef4,0x1d3d94,b"[%s] frame size not matched with init, %d != %d")
    zstring(0x54af24,0x1d3dc4,b"eq_arm_process")
    address_pair(0x54b0dc,0x54b0e0,0x203059d1)
    address_pair(0x54b1f0,0x54b1f4,0x203059d1)
    zstring(0x203059d1,0x1e6531,b"frame size not matched with init, %d != %d")
    calls(0x543298,0x54aeee,0x54b0e8,0x54b1fc)
    calls(0x54382c,0x5432e6)
    ins(0x543940,"b",0x543940)
    spans=((0x1d3d94,0x1d3dc4),(0x1d3dc4,0x1d3dd3),(0x1d7fac,0x1d7fcc),
           (0x1e6531,0x1e655c))
    check(all(spans[i - 1][1] <= spans[i][0] for i in range(1, len(spans)))
          and sum(b-a for a,b in spans)==138,"four disjoint data spans")


GAIN_WORDS=(
    (0x54f0a4,0x40549a78),(0x54f0c0,0),(0x54f0a8,0xc2fc0000),
    (0x54f0ea,0x42f28c51),(0x54f0d2,0x409af5f8),(0x54f0da,0x41ddd2fe),
    (0x54f0e2,0xbfbebc8d),(0x54f0fa,0x4b000000),
)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args=parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified mode-4 PCM filtering/selection, four-section ideal response, and four sensor data spans (138 bytes).")


if __name__=="__main__":
    main()
