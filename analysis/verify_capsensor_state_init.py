#!/usr/bin/env python3
"""Check only ordinary flash defaults read by the capacitive sensor thread."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
GESTURE, WEAR = 0x2C21F4D0, 0x2C21F4F0
SPANS = (
    (0x2074D0, 0x2074D8, "capsensor-gesture-signed-comparison-inputs"),
    (0x2074D8, 0x2074DB, "capsensor-gesture-slot-source"),
    (0x2074E0, 0x2074E8, "capsensor-gesture-elapsed-comparison-halfwords"),
    (0x2074EC, 0x2074EE, "capsensor-baseline-elapsed-comparison"),
    (0x2074F0, 0x2074F4, "capsensor-wear-slot-source"),
    (0x2074F4, 0x207508, "capsensor-wear-working-thresholds"),
    (0x207508, 0x207509, "capsensor-wear-low-sum-count-limit"),
    (0x20750A, 0x20750B, "capsensor-wear-secondary-count-limit"),
    (0x20750C, 0x207510, "capsensor-wear-smoothing-difference-limits"),
    (0x207510, 0x207518, "capsensor-wear-reference-difference-limits"),
    (0x20751A, 0x20751C, "capsensor-wear-dual-history-comparison-input"),
    (0x20751C, 0x207520, "capsensor-wear-two-rebaseline-count-limits"),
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

    def inst(addr, mn, *, ops=None, imm=None):
        p = addr-XIP
        i = next(md.disasm(d[p:p+4],addr,count=1),None)
        check(i is not None and i.mnemonic in (mn,mn+".w"), f"{mn} at {addr:#x}")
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
        check(i.reg_name(i.operands[0].reg)==reg, f"register at {addr:#x}")
        fields(((addr+4)&~3)+op.mem.disp-XIP, "I", (value,))

    for p,fmt,v in (
        (0x2074D0,"2i",(-5000,-3500)),(0x2074D8,"3B",(6,3,2)),
        (0x2074E0,"4H",(400,)*4),(0x2074EC,"H",(20000,)),
        (0x2074F0,"4B",(4,0,5,1)),(0x2074F4,"5I",(5000,3000,3800,2500,5500)),
        (0x207508,"B",(12,)),(0x20750A,"B",(12,)),
        (0x20750C,"2h",(3000,1800)),(0x207510,"2I",(200000,200000)),
        (0x20751A,"h",(200,)),(0x20751C,"2h",(30,30)),
    ):
        fields(p,fmt,v)

    # Source-to-RAM relationships are in sufficient-width reads and writes.
    inst(0x0C10B76A,"bl",imm=0x0C10D004)
    inst(0x0C10B77C,"bl",imm=0x0C10BB70)
    lit(0x0C10D004,GESTURE,"r2")
    lit(0x0C10D006,0x20102F64,"r3")
    inst(0x0C10D008,"ldrb",ops="r1, [r2, #0xa]")
    inst(0x0C10D00A,"ldrh",ops="r2, [r2, #8]")
    inst(0x0C10D00C,"strb",ops="r1, [r3, #2]")
    inst(0x0C10D00E,"strh",ops="r2, [r3]")
    lit(0x0C10BB70,WEAR,"r2")
    lit(0x0C10BB72,0x200CD9C8,"r3")
    inst(0x0C10BB74,"ldrh",ops="r1, [r2, #2]")
    inst(0x0C10BB76,"ldrh",ops="r2, [r2]")
    inst(0x0C10BB78,"strh",ops="r1, [r3]")
    inst(0x0C10BB7A,"strh",ops="r2, [r3, #2]")

    # Signed gesture levels; elapsed comparisons read halfwords, not whole words.
    lit(0x0C10D530,GESTURE,"r8")
    inst(0x0C10D534,"ldr",ops="r6, [r8]")
    inst(0x0C10D53C,"vcvt.f32.s32",ops="s15, s15")
    inst(0x0C10D542,"vcmpe.f32",ops="s0, s15")
    lit(0x0C10D5EA,GESTURE,"r5")
    inst(0x0C10D5EC,"ldr",ops="r0, [r5, #4]")
    inst(0x0C10D5F2,"vcvt.f32.s32",ops="s15, s15")
    inst(0x0C10D5F6,"vcmpe.f32",ops="s0, s15")
    lit(0x0C10D882,GESTURE,"r8")
    inst(0x0C10D898,"vmul.f32",ops="s15, s15, s14")
    fields(0x0C10DB40-XIP,"I",(0x3F333333,))
    for load,read,off in (
        (0x0C10D95C,0x0C10D95E,0x10),(0x0C10DB0A,0x0C10DB0C,0x12),
        (0x0C10D9E6,0x0C10D9E8,0x14),(0x0C10D8D0,0x0C10D8D2,0x16),
        (0x0C10D170,0x0C10D172,0x1C),
    ):
        lit(load,GESTURE,"r0")
        inst(read,"ldrh",ops=f"r0, [r0, #{off:#x}]")
        inst(read+2,"cmp",ops="r0, r3" if off==0x1C else "r0, r2")
    inst(0x0C10B930,"mul",ops="r3, r1, r3")
    lit(0x0C10B934,GESTURE,"r1")
    inst(0x0C10B936,"ldrh",ops="r1, [r1, #0x10]")
    inst(0x0C10D16C,"mul",ops="r3, r0, r3")
    inst(0x0C10D176,"bgt",imm=0x0C10D064)

    # Nominal wear comparisons and independently sized count fields.
    lit(0x0C10BEBC,WEAR,"r5")
    for a,ops in (
        (0x0C10BEC0,"r6, [r5, #4]"),(0x0C10BEC6,"r6, [r5, #8]"),
        (0x0C10BECE,"r6, [r5, #0xc]"),(0x0C10BED0,"r5, [r5, #0x10]"),
    ):
        inst(a,"ldr",ops=ops)
    lit(0x0C10C9C8,WEAR,"r2")
    inst(0x0C10C9CC,"ldr",ops="r2, [r2, #0x14]")
    inst(0x0C10C9D8,"bls",imm=0x0C10CC3E)
    inst(0x0C10C9E0,"adds",imm=1)
    lit(0x0C10C9E2,WEAR,"r1")
    inst(0x0C10C9E6,"ldrb",ops="r1, [r1, #0x18]")
    inst(0x0C10C9EA,"bgt",imm=0x0C10C580)
    inst(0x0C10C9F0,"movs",imm=24)
    inst(0x0C10C9FC,"strb",ops="r1, [r4, #4]")
    lit(0x0C10C996,WEAR,"r2")
    inst(0x0C10C99A,"ldrb",ops="r5, [r2, #0x1a]")
    inst(0x0C10C9A0,"adds",imm=1)
    inst(0x0C10C9A2,"cmp",ops="r2, r5")
    lit(0x0C10CB3A,WEAR,"r3")
    inst(0x0C10CB3E,"ldrsh",ops="r3, [r3, #0x1c]")
    lit(0x0C10CB7C,WEAR,"r3")
    inst(0x0C10CB80,"ldrsh",ops="r3, [r3, #0x1e]")
    lit(0x0C10C536,WEAR,"r2")
    inst(0x0C10C538,"ldr",ops="r2, [r2, #0x20]")
    lit(0x0C10C546,WEAR,"r2")
    inst(0x0C10C54A,"ldr",ops="r2, [r2, #0x24]")
    lit(0x0C10CE7E,WEAR,"r3")
    inst(0x0C10CE80,"movs",imm=6)
    inst(0x0C10CE82,"ldrsh",ops="r3, [r3, #0x2a]")
    inst(0x0C10CE92,"bl",imm=0x0C10BB88)
    lit(0x0C10C6D2,WEAR,"r3")
    inst(0x0C10C6D4,"ldrsh",ops="r0, [r3, #0x2c]")
    inst(0x0C10C6D8,"ldrh",ops="r3, [r4]")
    inst(0x0C10C6DA,"adds",imm=1)
    inst(0x0C10C6E0,"strh",ops="r3, [r4]")
    lit(0x0C10C84E,WEAR,"r3")
    inst(0x0C10C850,"ldrsh",ops="r2, [r3, #0x2e]")
    inst(0x0C10C854,"ldr",ops="r3, [r1]")
    inst(0x0C10C856,"adds",imm=1)
    inst(0x0C10C85A,"str",ops="r3, [r1]")

    previous = 0x2074D0
    for start,end,tag in SPANS:
        check(previous <= start < end <= 0x207520, f"extent of {tag}")
        previous = end
        print(f"{start:#08x}\t{end:#08x}\t{tag}")
    print(f"{len(SPANS)} spans, {sum(b-a for a,b,_ in SPANS)} bytes verified")


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked",type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError,ValueError,error) as exc:
        p.exit(2,f"{exc}\n")
