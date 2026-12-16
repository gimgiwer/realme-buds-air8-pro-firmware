#!/usr/bin/env python3
"""Verify the 240-tap peak-normalized sensor FIR quantizers in unpacked 1.1.0.90."""
import argparse
import sys
from hashlib import sha256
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

    def code_range(a,b):
        decoded=list(cs.disasm(data[off(a):off(b)],a))
        check(decoded and decoded[-1].address+decoded[-1].size==b,f"complete loop at {a:#x}")
        return decoded

    # Each partially unrolled peak scan reads the same twelve offsets and takes 20 groups.
    for head,compare,src,slot,read,store,zero in BANKS:
        exact(read,"ldr",f"r1, [r4, #{src:#x}]")
        exact(store,"str",f"r0, [r4, #{slot:#x}]")
        check(literal(zero,"vldr")==0,"peak initialization")
        loop=code_range(head,compare)
        ldrs=[i for i in loop if i.mnemonic=="vldr"]
        check([i.operands[1].mem.disp for i in ldrs]==list(range(0,0x30,4))
              and all(i.reg_name(i.operands[1].mem.base)=="r3" for i in ldrs),
              f"12 consecutive binary32 loads at {head:#x}")
        check(sum(i.mnemonic.startswith("vabs.") for i in loop)==12
              and sum(i.mnemonic.startswith("vneg.") for i in loop)==12
              and sum(i.mnemonic.startswith("vselgt.") for i in loop)==24
              and sum(i.mnemonic=="vmrs" for i in loop)==24,f"absolute-peak selection at {head:#x}")
        check(any(i.mnemonic.split(".")[0]=="add" and i.op_str=="r2, r2, #0x30" for i in loop),
              f"12-word group stride at {head:#x}")
        exact(compare,"cmp","r2, #0x3c0")
        ins(compare+4,"bne",head)

    # First element: a signed choice copied from the comparison with zero, then max by magnitude.
    for addr,name,args in (
        (0x4c32b2,"vcmp","s2, #0"), (0x4c32b6,"vabs","s12, s2"),
        (0x4c32ba,"vneg","s10, s2"), (0x4c32be,"vmrs","apsr_nzcv, fpscr"),
        (0x4c32c6,"vcmp","s0, s12"), (0x4c32ca,"vselgt","s2, s2, s10"),
        (0x4c32ce,"vmrs","apsr_nzcv, fpscr"), (0x4c32d6,"vselgt","s0, s0, s2"),
    ):
        exact(addr,name,args)

    # Three copies of the scalar S16 quantization loop.
    exact(0x4c3466,"vmov","s20, #1.000000e+00")
    for start,reciprocal,count,mscale,outgain,field in QUANTIZERS:
        exact(reciprocal,"vdiv","s2, s20, s0")
        ins(count,"movs",240)
        exact(start,"vldr","s4, [r2, #4]")
        exact(start+4,"adds","r2, #4")
        exact(start+6,"vmul","s4, s4, s18")
        exact(start+10,"subs","r1, #1")
        exact(start+12,"vmul","s4, s4, s2")
        check(ins(start+16,"vcvt").mnemonic=="vcvt.s32.f32","truncating signed conversion")
        exact(start+20,"vmov","r3, s4")
        exact(start+24,"ssat","r3, #0x10, r3")
        exact(start+28,"strh","r3, [r0, #2]!")
        ins(start+32,"bne",start)
        exact(mscale,"vmul","s0, s0, s22")
        mem(outgain,"vstr",field)

    # Verify both banks feeding the known profile selector and each exact literal cell.
    calls(0x4c1080,0x4c3506,0x4c3aba)
    calls(0x4c12a8,0x4c503e,0x4c5664)
    for reader,target,p,value in (
        (0x4c329c,0x4c300c,0x1ea818,0),
        (0x4c3472,0x4c3484,0x1eac90,0x47000000),
        (0x4c34b2,0x4c3488,0x1eac94,0x38000000),
        (0x4c368a,0x4c348c,0x1eac98,0),
        (0x4c3894,0x4c38a0,0x1eb0ac,0),
    ):
        m=ins(reader,"vldr").operands[1].mem
        check(((reader+4)&~3)+m.disp==target and off(target)==p and literal(reader,"vldr")==value,
              f"exact PC-relative literal at {reader:#x}")

    spans=((0x1ea818,0x1ea81c),(0x1eac90,0x1eac9c),(0x1eb0ac,0x1eb0b0))
    check(sum(b-a for a,b in spans)==20 and all(spans[i - 1][1] <= spans[i][0] for i in range(1, len(spans))),
          "three disjoint literal spans")

    # Arithmetic model only, on synthetic data. Each multiplication rounds to binary32.
    def f32(x):
        return unpack_from("<f",pack("<f",x))[0]
    def quantize(xs):
        scale,down=unpack_from("<2f",data,0x1eac90)
        peak=max(abs(x) for x in xs)
        inv=f32(1/peak)
        q=[max(-32768,min(32767,int(f32(f32(x*scale)*inv)))) for x in xs]
        return q,f32(peak*down)
    sample=[0.25,-0.5,0.5]+[0]*237
    q,gain=quantize(sample)
    check(q==[16384,-32768,32767]+[0]*237 and gain==2**-16,
          "synthetic positive saturation and negative endpoint")
    q2,gain2=quantize([0.75,-1.0,0.00001,-0.00001]+[0]*236)
    check(q2==[24576,-32768,0,0]+[0]*236 and gain2==2**-15,
          "synthetic signed conversion truncates both ways")


# Peak loop start/bound check, context fields, source load, output pointer store, zero load.
BANKS=(
    (0x4c32a8,0x4c345e,0x90,0x94,0x4c3298,0x4c32a2,0x4c329c),
    (0x4c3694,0x4c384a,0xd4,0xe0,0x4c3686,0x4c3690,0x4c368a),
    (0x4c38a4,0x4c3a5a,0xd0,0xd8,0x4c3890,0x4c389a,0x4c3894),
)

# Scalar loop, reciprocal, 240-count setup, peak rescale, gain store, gain field.
QUANTIZERS=(
    (0x4c3490,0x4c346e,0x4c347a,0x4c34b8,0x4c34be,0x98),
    (0x4c385c,0x4c3852,0x4c385a,0x4c387e,0x4c3884,0xe4),
    (0x4c3a6c,0x4c3a62,0x4c3a6a,0x4c3a8e,0x4c3a96,0xdc),
)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args=parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified three 240-tap peak-normalized FIR quantizers, three literal spans (20 bytes), and two synthetic cases.")


if __name__=="__main__":
    main()
