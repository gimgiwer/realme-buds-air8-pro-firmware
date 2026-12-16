#!/usr/bin/env python3
"""Read-only byte and instruction checks for initialized DAC DC and ANC controls."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = (
    (0x23ED30, 0x23ED44, "dac-dc-row-a-mask-offsets-and-scales-init"),
    (0x23ED49, 0x23ED4A, "dac-dc-row-a-selector-init"),
    (0x23ED50, 0x23ED64, "dac-dc-row-b-mask-offsets-and-scales-init"),
    (0x23ED69, 0x23ED6D, "dac-dc-row-b-selector-and-packed-inputs-init"),
    (0x23ED72, 0x23ED73, "dac-dc-scratch-offset-02-init"),
    (0x23ED74, 0x23ED76, "dac-dc-scratch-offset-04-init"),
    (0x23ED78, 0x23ED7E, "dac-dc-scratch-offsets-08-through-0d-init"),
    (0x23ED7F, 0x23ED81, "dac-dc-scratch-two-six-bit-inputs-init"),
    (0x23ED82, 0x23ED83, "dac-dc-scratch-offset-12-init"),
    (0x23EEA4, 0x23EEA8, "local-anc-branch-mask-init"),
    (0x23EEA8, 0x23EEAC, "local-anc-alternate-setup-divisor-init"),
)


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def fields(p, fmt, v):
        require(unpack_from("<" + fmt, d, p) == v, f"{fmt} initializer at {p:#x}")

    def ins(a, mn, *, ops=None, imm=None, it=None):
        start = a if it is None else it
        seq = md.disasm(d[start-XIP:a-XIP+4], start)
        i = next((x for x in seq if x.address >= a), None)
        require(i is not None and i.address == a and i.mnemonic in (mn, mn+".w"), f"{mn} at {a:#x}")
        if ops is not None:
            require(i.op_str == ops, f"{ops} at {a:#x} (found {i.op_str})")
        if imm is not None:
            op = i.operands[-1]
            require(op.type == ARM_OP_IMM and op.imm == imm, f"immediate {imm:#x} at {a:#x}")
        return i

    def lit(a, v, dst, mnemonic="ldr"):
        i = ins(a, mnemonic)
        op = i.operands[1]
        require(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC literal at {a:#x}")
        require(i.reg_name(i.operands[0].reg) == dst, f"destination {dst} at {a:#x}")
        fields(((a+4)&~3) + op.mem.disp - XIP, "I", (v,))

    # Stored fields only; opaque neighboring bytes and the dynamically populated holes are not marked.
    fields(0x23ED30, "IiiII", (0, 0, 0, 0x3F800000, 0x3F800000))
    fields(0x23ED49, "B", (0,))
    fields(0x23ED50, "IiiII", (0, 0, 0, 0x4069BA5E, 0x4069BA5E))
    fields(0x23ED69, "4B", (15, 4, 4, 15))
    fields(0x23ED72, "B", (13,))
    fields(0x23ED74, "H", (0x800,))
    fields(0x23ED78, "IBB", (0x3000, 0, 0))
    fields(0x23ED7F, "2B", (48, 48))
    fields(0x23ED82, "B", (0,))
    fields(0x23EEA4, "II", (3, 1))

    # Main DAC compensation: two independently masked getter outputs and signed consumers.
    ins(0x0C1A49FE, "bl", imm=0x0C1A4314)
    ins(0x0C1A431C, "bl", imm=0x0C09CF48)
    for skip,load,test,bit,cond,offset,store,name in (
        (0x0C09CF48, 0x0C09CF4A, 0x0C09CF4E, 1, 0x0C09CF52, 4, 0x0C09CF56, "r0"),
        (0x0C09CF58, 0x0C09CF5A, 0x0C09CF5E, 2, 0x0C09CF62, 8, 0x0C09CF66, "r1"),
    ):
        ins(skip, "cbz", imm=store+2)
        lit(load, 0x200C8DAC, "r2")
        ins(load+2, "ldr", ops="r3, [r2]")
        ins(test, "ands", imm=bit)
        ins(cond+2, "ldrne", ops=f"r3, [r2, #{offset}]", it=cond)
        ins(store, "str", ops=f"r3, [{name}]")
    ins(0x0C1A432C, "sub", ops="r0, r0, r1, asr #31")
    ins(0x0C1A4330, "sub", ops="r3, r3, r2, asr #31")
    ins(0x0C1A4334, "cmp", ops="r0, r3")
    ins(0x0C1A433A, "adds", imm=1)
    lit(0x0C1A4338, 0x007FFFFE, "r4")
    ins(0x0C1A433E, "bhi", imm=0x0C1A437A)
    ins(0x0C1A4340, "vmov.f32", ops="s0, #1.000000e+00")
    ins(0x0C1A4344, "cbz", imm=0x0C1A435E)
    lit(0x0C1A434A, 0x4AFFFFFE, "s13", "vldr")
    ins(0x0C1A4356, "vdiv.f32", ops="s14, s15, s13")
    ins(0x0C1A435A, "vsub.f32", ops="s0, s0, s14")
    ins(0x0C1A435E, "bl", imm=0x0C09F358)
    ins(0x0C1A4362, "ldrsh", ops="r1, [sp, #4]")
    ins(0x0C1A4366, "ldrsh", ops="r0, [sp]")
    ins(0x0C1A436A, "bl", imm=0x0C09F364)

    # Exact two-row extent. The row selector and scale loads only execute in the respective mask branch.
    lit(0x0C09CFE0, 0x200C8DAC, "r3")
    lit(0x0C09CFE2, 0x200C8DEC, "r4")
    ins(0x0C09D00A, "add", imm=0x20)
    ins(0x0C09D00E, "add", imm=0x60)
    ins(0x0C09D012, "ldr", ops="r3, [r7, #-0x20]")
    ins(0x0C09D016, "lsls", imm=31)
    ins(0x0C09D018, "bpl", imm=0x0C09D08A)
    ins(0x0C09D01C, "ldr", ops="r2, [r7, #-0x1c]")
    ins(0x0C09D08A, "lsls", imm=30)
    ins(0x0C09D08C, "bmi", imm=0x0C09D142)
    ins(0x0C09D144, "ldr", ops="r2, [r7, #-0x18]")
    for load,scale,ops,bound,parity,convert,index in (
        (0x0C09D03A, 0x0C09D03E, "s15, [r7, #-0x14]", 0x0C09D042, 0x0C09D064, 0x0C09D068, 0x0C09D06C),
        (0x0C09D162, 0x0C09D166, "s15, [r7, #-0x10]", 0x0C09D16A, 0x0C09D19A, 0x0C09D19E, 0x0C09D1A2),
    ):
        ins(load, "ldrb", ops="fp, [r7, #-0x7]")
        ins(scale, "vldr", ops=ops)
        ins(bound, "cmp", imm=15)
        ins(parity, "tst", imm=1)
        ins(convert, "vcvt.s32.f32", imm=11)
        ins(index, "ldr", ops="r2, [r3, #-0x40]")
    for a in (0x0C09D02A, 0x0C09D02E, 0x0C09D032, 0x0C09D036):
        ins(a, "ldm", ops=("r6!, {r0, r1, r2, r3}" if a != 0x0C09D036 else "r6, {r0, r1, r2, r3}"))
    ins(0x0C09D08E, "adds", imm=0x20)
    ins(0x0C09D090, "cmp", ops="lr, r7")
    ins(0x0C09D092, "bne", imm=0x0C09D012)

    # Distinguish dynamic scratch copies from directly consumed initialization.
    for a,mn,ops in (
        (0x0C09CFE4,"ldrb","r2, [r3, #0x39]"), (0x0C09CFF0,"strb","r2, [r4, #1]"),
        (0x0C09CFE8,"ldrb","r0, [r3, #0x3b]"), (0x0C09D004,"strb","r0, [r4]"),
        (0x0C09CFEC,"ldrb","r1, [r3, #0x3a]"), (0x0C09D006,"strb","r1, [r4, #0xe]"),
        (0x0C09CFF2,"ldrb","r2, [r3, #0x3c]"), (0x0C09D008,"strb","r2, [r4, #0x11]"),
        (0x0C09D098,"ldrb","r5, [r4, #2]"), (0x0C09D0A2,"orr","r1, r1, r5, lsl #8"),
        (0x0C09D096,"ldrh","r1, [r4, #4]"), (0x0C09D09E,"lsls","r1, r1, #0x10"),
        (0x0C09D0BE,"ldr","r0, [r4, #8]"), (0x0C09D0C6,"ubfx","r0, r0, #0, #0x15"),
        (0x0C09D0C2,"ldrb","r5, [r4, #0xc]"), (0x0C09D0D6,"cbz","r5, #0xc09d0e4"),
        (0x0C09D09A,"ldrb","r2, [r4, #0xd]"), (0x0C09D0B6,"and","r2, r2, #0x1e00000"),
        (0x0C09D0E4,"ldrb","r3, [r4, #0xf]"), (0x0C09D0EA,"and","r3, r3, #0x3f"),
        (0x0C09D0E6,"ldrb","r0, [r4, #0x10]"), (0x0C09D0F0,"and","r0, r0, #0xfc0"),
        (0x0C09D0E8,"ldrb","r6, [r4, #0x12]"), (0x0C09D0F4,"orr","r3, r3, r6, lsl #16"),
    ):
        ins(a, mn, ops=ops)
    ins(0x0C09D0AC, "lsls", imm=21)
    ins(0x0C09D0DC, "orr", imm=0x2000000)
    ins(0x0C09D0EE, "lsls", imm=6)

    # ANC consumers and independent divisor, not a measured runtime clock.
    ins(0x0C0F754E, "mov", ops="r0, r4")
    ins(0x0C0F7550, "bl", imm=0x0C0B21E0)
    ins(0x0C0F7554, "mov", ops="r0, r4")
    ins(0x0C0F755A, "b", imm=0x0C0B2148)
    for a in (0x0C0B2148, 0x0C0B21E0):
        lit(a, 0x200C8F20, "r3")
        ins(a+2, "ldr", ops="r2, [r3]")
        ins(a+4, "cbz", imm=a+0x46)
        ins(a+6, "lsls", imm=31)
        ins(a+0x26, "lsls", imm=30)
    ins(0x0C0B2226, "lsls", imm=31)
    ins(0x0C0B222C, "lsls", imm=31)
    ins(0x0C0B226A, "lsls", imm=31)
    lit(0x0C0B121A, 0x200DAD84, "r3")
    ins(0x0C0B121C, "ldrb", ops="r3, [r3]")
    ins(0x0C0B1220, "bne", imm=0x0C0B1A84)
    ins(0x0C0B1A84, "mov", imm=2048)
    lit(0x0C0B1A88, 0x200C8F24, "r8")
    lit(0x0C0B1A8C, 786432000, "r0")
    ins(0x0C0B1A8E, "ldr", ops="r2, [r8]")
    ins(0x0C0B1A92, "ldr", ops="r1, [r8]")
    ins(0x0C0B1A96, "lsls", imm=2)
    ins(0x0C0B1A98, "udiv", ops="r3, r3, r1")
    ins(0x0C0B1A9E, "adds", imm=3)
    ins(0x0C0B1AA0, "bic", imm=3)
    ins(0x0C0B1AA4, "udiv", ops="r0, r0, r2")
    ins(0x0C0B1AA8, "str", ops="r3, [r1]")
    ins(0x0C0B1AAC, "bl", imm=0x0C09CA7C)
    for a in (0x0C0F84C0, 0x0C0F8C5A):
        ins(a-2, "movs", ops="r0, #0xc")
        ins(a, "bl", imm=0x0C0B0E9C)
    lit(0x0C0B0E9C, 0x200C8F24, "r3")
    ins(0x0C0B0E9E, "str", ops="r0, [r3]")

    prev = 0x23ED2E
    for start, end, label in SPANS:
        require(prev <= start < end <= 0x23EEC8, f"scope/overlap: {label}")
        print(f"{start:#08x}\t{end:#08x}\t{label}")
        prev = end
    total = sum(end-start for start,end,_ in SPANS)
    require(total == 65, "verified byte count")
    print(f"{len(SPANS)} spans, {total} bytes verified")


if __name__ == "__main__":
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("unpacked", type=Path)
    try:
        verify(arg.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        arg.exit(2, f"{exc}\n")
