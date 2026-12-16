#!/usr/bin/env python3
"""Read-only checks for initialized volume, ANC and playback EQ state."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = (
    (0x23ED24, 0x23ED2C, "dac-volume-table-length-and-pointer-init"),
    (0x23EEA0, 0x23EEA4, "hardware-iir-branch-mask-init"),
    (0x23EEAC, 0x23EEBC, "anc-group-first-word-override-sentinels-init"),
    (0x23EEBC, 0x23EEC4, "anc-gain-and-coefficient-unity-scales-init"),
    (0x23EEC4, 0x23EEC6, "playback-eq-two-lane-record-limits-init"),
)


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def fields(p, fmt, expected):
        check(unpack_from("<"+fmt, d, p) == expected, f"{fmt} data at {p:#x}")

    def inst(addr, mn, *, ops=None, imm=None, it_start=None):
        base = addr if it_start is None else it_start
        seq = md.disasm(d[base-XIP:addr-XIP+4], base)
        i = next((x for x in seq if x.address >= addr), None)
        check(i is not None and i.address == addr and i.mnemonic in (mn,mn+".w"), f"{mn} at {addr:#x}")
        if ops is not None:
            check(i.op_str == ops, f"operands at {addr:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {addr:#x}")
        return i

    def lit(addr, value, reg):
        i = inst(addr,"ldr")
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {addr:#x}")
        check(i.reg_name(i.operands[0].reg) == reg, f"register at {addr:#x}")
        fields(((addr+4)&~3)+op.mem.disp-XIP, "I", (value,))

    # Bound the two previously mapped six-record hearing arrays; no zero-tail annotation.
    for load, addr, bound, step in (
        (0x0C08E9D2,0x200C8748,0x0C08E9E0,0x0C08EA0A),
        (0x0C08EA6E,0x200C89D4,0x0C08EA7A,0x0C08EAA2),
    ):
        lit(load,addr,"r5")
        inst(bound,"add",imm=0x60)
        inst(step,"adds",imm=0x10)
        inst(step+2,"cmp",ops="r3, r2")
    fields(0x23ED24,"2I",(18,0x2C255CB8))
    inst(0x0C097530,"cbz",imm=0x0C09753C)
    lit(0x0C097532,0x200C8DA4,"r2")
    lit(0x0C097534,0x200C8DA0,"r3")
    inst(0x0C097536,"str",ops="r0, [r2]")
    inst(0x0C097538,"str",ops="r1, [r3]")
    inst(0x0C09753C,"movs",imm=18)
    lit(0x0C097540,0x2C255CB8,"r0")
    inst(0x0C097544,"str",ops="r0, [r1]")
    inst(0x0C097546,"str",ops="r2, [r3]")
    lit(0x0C09755E,0x200C8DA4,"r3")
    lit(0x0C097564,0x200C8DA0,"r2")
    inst(0x0C09756E,"ldrsbhi",ops="r0, [r3, r0]",it_start=0x0C09756A)
    inst(0x0C097570,"ldrsbls",ops="r0, [r3, #-0x1]",it_start=0x0C09756A)

    # Distinct IIR branch flags, initialized to both bits set.
    fields(0x23EEA0,"I",(3,))
    inst(0x0C1A3A66,"movs",imm=3)
    inst(0x0C1A3A68,"bl",imm=0x0C0AE25C)
    lit(0x0C0AE25E,0x200C8F1C,"r3")
    inst(0x0C0AE266,"orrmi",imm=1,it_start=0x0C0AE264)
    inst(0x0C0AE26A,"bicpl",imm=1,it_start=0x0C0AE264)
    inst(0x0C0AE276,"orrmi",imm=2,it_start=0x0C0AE274)
    inst(0x0C0AE27A,"bicpl",imm=2,it_start=0x0C0AE274)
    inst(0x0C0AE280,"bl",imm=0x0C0ADFEC)
    lit(0x0C0ADFF2,0x200C8F1C,"r7")
    inst(0x0C0AE010,"lsls",imm=31)
    inst(0x0C0AE016,"lsls",imm=30)

    # Each selected coefficient group has a separate 32-bit no-override word.
    fields(0x23EEAC,"4I",(0xFFFF,)*4)
    for copy,span,load,addr,reg,check_cmp,patch,ops in (
        (0x0C0B0C8A,0x0C0B0C7A,0x0C0B0C92,0x200C8F2C,"r2",0x0C0B0C96,0x0C0B0C9A,"r2, [r0]"),
        (0x0C0B0DC4,0x0C0B0DB0,0x0C0B0DCC,0x200C8F28,"r2",0x0C0B0DD0,0x0C0B0DD6,"r2, [r3, #0x2a8]"),
        (0x0C0B0CBA,0x0C0B0CA6,0x0C0B0CC2,0x200C8F34,"r3",0x0C0B0CC6,0x0C0B0CCA,"r3, [r8, #0x550]"),
        (0x0C0B0CF4,0x0C0B0CE4,0x0C0B0CFC,0x200C8F30,"r3",0x0C0B0D00,0x0C0B0D04,"r3, [r5, #0x7f8]"),
    ):
        inst(span,"mov",imm=0x154)
        inst(copy,"bl",imm=0x0C1B5710)
        inst(copy+4,"movw",imm=0xFFFF)
        lit(load,addr,reg)
        inst(load+2,"ldr",ops=f"{reg}, [{reg}]")
        inst(check_cmp,"cmp",ops=f"{reg}, "+("r1" if reg=="r2" else "r2"))
        inst(patch,"strne",ops=ops,it_start=check_cmp+2)

    # Unity lives in two different arithmetic paths.
    fields(0x23EEBC,"2I",(0x3F800000,0x3F800000))
    inst(0x0C0F8EE8,"bl",imm=0x0C0B20C8)
    inst(0x0C0B20CC,"vcvt.s32.f32",ops="s15, s15, #9")
    inst(0x0C0B20E2,"b",imm=0x0C0B1FA8)
    lit(0x0C0B2030,0x200C8F38,"r3")
    inst(0x0C0B2036,"vldr",ops="s14, [r3]")
    inst(0x0C0B203A,"vmul.f32",ops="s15, s15, s14")
    inst(0x0C0B203E,"vcvt.u32.f32",ops="s15, s15")
    inst(0x0C0F70B4,"bl",imm=0x0C0B24F4)
    inst(0x0C0B2506,"cmp",imm=17)
    inst(0x0C0B2510,"b",imm=0x0C0B2278)
    lit(0x0C0B22E2,0x200C8F3C,"r7")
    inst(0x0C0B23A0,"vldr",ops="s14, [r7]")
    inst(0x0C0B23A8,"vmul.f32",ops="s15, s15, s14")
    inst(0x0C0B23AC,"vcvt.s32.f32",ops="s15, s15")
    inst(0x0C0B23E8,"vldr",ops="s13, [r7]")

    # Two byte caps, exact per-lane consumer and optional single-lane rewrite.
    fields(0x23EEC4,"2B",(20,20))
    for load,addr,read,call in (
        (0x0C0B2854,0x200C8F40,0x0C0B2858,0x0C0B285C),
        (0x0C0B283E,0x200C8F41,0x0C0B2842,0x0C0B2846),
    ):
        lit(load,addr,"r3")
        inst(read,"ldrb",ops="r2, [r3]")
        inst(call,"bl",imm=0x0C0B2618)
    inst(0x0C0B262C,"ldrh",ops="r3, [r1, #2]")
    inst(0x0C0B2630,"cmp",ops="r3, r2")
    inst(0x0C0B2638,"strh",ops="r6, [r0, #2]")
    inst(0x0C0B267A,"mov",imm=0x08000000)
    inst(0x0C0B26A2,"strh",ops="r6, [r4, #2]")
    lit(0x0C0B2AF8,0x200C8F40,"r5")
    inst(0x0C0B2B0E,"cmp",imm=1)
    inst(0x0C0B2B12,"moveq",imm=40,it_start=0x0C0B2B10)
    inst(0x0C0B2B1C,"strbeq",ops="r3, [r5]",it_start=0x0C0B2B18)

    previous = 0x23ED20
    for start,end,tag in SPANS:
        check(previous <= start < end <= 0x23EEC8, f"extent of {tag}")
        previous = end
        print(f"{start:#08x}\t{end:#08x}\t{tag}")
    print(f"{len(SPANS)} spans, {sum(b-a for a,b,_ in SPANS)} bytes verified")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError,ValueError,error) as exc:
        p.exit(2, f"{exc}\n")
