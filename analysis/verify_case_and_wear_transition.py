#!/usr/bin/env python3
"""Read-only checks for the local case-to-wear mode transition."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = (
    (0x068DE0, 0x068DEC, "case-state-and-wear-mode-timer-literals"),
    (0x0F4750, 0x0F4768, "wear-mode-gate-config-and-working-state-literals"),
    (0x0F476C, 0x0F4770, "wear-mode-gate-candidate-state-literal"),
    (0x0F4778, 0x0F477C, "wear-mode-one-auxiliary-state-literal"),
    (0x0F47AC, 0x0F47B4, "wear-mode-one-counter-and-result-state-literals"),
    (0x0F4A68, 0x0F4A78, "wear-mode-two-reference-count-gate-literals"),
)


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, mn, *, ops=None, imm=None):
        i = next(md.disasm(d[a-XIP:a-XIP+4],a,count=1),None)
        require(i is not None and i.address == a and i.mnemonic in (mn,mn+".w"), f"{mn} at {a:#x}")
        if ops is not None:
            require(i.op_str == ops, f"{ops} at {a:#x} (found {i.op_str})")
        if imm is not None:
            op = i.operands[-1]
            require(op.type == ARM_OP_IMM and op.imm == imm, f"immediate {imm:#x} at {a:#x}")
        return i

    def lit(a, dst, v):
        i = ins(a, "ldr")
        op = i.operands[1]
        require(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC literal at {a:#x}")
        require(i.reg_name(i.operands[0].reg) == dst, f"destination {dst} at {a:#x}")
        at = ((a+4)&~3) + op.mem.disp - XIP
        require(unpack_from("<I",d,at)[0] == v, f"literal {v:#x} at {a:#x}")
        return at

    require(unpack_from("<hh",d,0x20751C) == (30,30), "previously mapped signed count limits")
    literals = set()

    def mapped_lit(a, dst, v):
        file = lit(a, dst, v)
        require(any(s<=file and file+4<=e for s,e,_ in SPANS), f"mapped pool word at {file:#x}")
        literals.add(file)

    # Event registration, normal qualifying branches and two different numbering domains.
    lit(0x0C081406,"r1",0x0C080DED)
    ins(0x0C081408,"movs",ops="r0, #0xa")
    ins(0x0C08140A,"bl",imm=0x0C07F8D4)
    lit(0x0C08140E,"r1",0x0C080E99)
    ins(0x0C081410,"movs",ops="r0, #0xb")
    ins(0x0C081412,"bl",imm=0x0C07F8D4)
    lit(0x0C080EA2,"r3",0x200D2E94)
    ins(0x0C080EA4,"ldrb",ops="r3, [r3]")
    ins(0x0C080EA6,"cbnz",imm=0x0C080EC8)
    lit(0x0C080EA8,"r3",0x200D2E8C)
    ins(0x0C080EAA,"ldrb",ops="r3, [r3]")
    ins(0x0C080EAC,"cmp",imm=1)
    ins(0x0C080EAE,"beq",imm=0x0C080EC4)
    ins(0x0C080EB0,"movs",ops="r0, #1")
    ins(0x0C080EB2,"bl",imm=0x0C080D88)
    lit(0x0C080DF8,"r3",0x200D2E8C)
    ins(0x0C080DFA,"ldrb",ops="r3, [r3]")
    ins(0x0C080DFC,"cmp",imm=2)
    ins(0x0C080DFE,"beq",imm=0x0C080E56)
    ins(0x0C080E00,"movs",ops="r0, #2")
    ins(0x0C080E02,"bl",imm=0x0C080D88)

    # Same requested value is requeued; the separate expiry clears only case_state.
    mapped_lit(0x0C080D8A,"r3",0x200D2E8C)
    ins(0x0C080D8C,"cmp",imm=1)
    ins(0x0C080D8E,"mov",ops="r4, r0")
    ins(0x0C080D92,"strb",ops="r0, [r3]")
    ins(0x0C080D94,"beq",imm=0x0C080DCC)
    ins(0x0C080D96,"cmp",imm=2)
    ins(0x0C080D98,"bne",imm=0x0C080DAE)
    ins(0x0C080D9A,"movs",ops="r0, #0")
    ins(0x0C080D9C,"bl",imm=0x0C10BAA8)
    ins(0x0C080DA0,"movs",ops="r1, #0")
    ins(0x0C080DA2,"movs",imm=200)
    mapped_lit(0x0C080DA6,"r3",0x0C07FF45)
    ins(0x0C080DA8,"str",ops="r1, [sp]")
    ins(0x0C080DAA,"bl",imm=0x0C07B6DC)
    ins(0x0C080DCC,"bl",imm=0x0C10BAA8)
    ins(0x0C080DD2,"movs",imm=100)
    mapped_lit(0x0C080DD6,"r3",0x0C07FF45)
    ins(0x0C080DD8,"str",ops="r4, [sp]")
    ins(0x0C080DDA,"bl",imm=0x0C07B6DC)
    ins(0x0C080DDE,"b",imm=0x0C080DAE)
    ins(0x0C080DB8,"movs",ops="r1, #0")
    ins(0x0C080DBA,"movw",imm=15000)
    mapped_lit(0x0C080DC0,"r3",0x0C07FE4D)
    ins(0x0C080DC2,"str",ops="r1, [sp]")
    ins(0x0C080DC4,"bl",imm=0x0C07B6DC)
    ins(0x0C07B786,"ldr",ops="r3, [sp, #0x30]")
    ins(0x0C07B78A,"str",ops="r3, [sb, #0xa]")
    ins(0x0C07B78E,"str",ops="r4, [sb, #6]")
    ins(0x0C07FE4C,"movs",ops="r2, #0")
    lit(0x0C07FE4E,"r3",0x200D2E8C)
    ins(0x0C07FE50,"strb",ops="r2, [r3]")
    ins(0x0C07FE52,"bx",ops="lr")

    ins(0x0C07FF50,"bl",imm=0x0C10BAB4)
    ins(0x0C07FF56,"cmp",ops="r3, r4")
    ins(0x0C07FF58,"beq",imm=0x0C07FF64)
    ins(0x0C07FF5A,"cmp",imm=1)
    ins(0x0C07FF5C,"beq",imm=0x0C07FF68)
    ins(0x0C07FF5E,"cmp",imm=2)
    ins(0x0C07FF60,"beq",imm=0x0C07FF68)
    ins(0x0C07FF62,"cbz",imm=0x0C07FF68)
    ins(0x0C07FF68,"mov",ops="r0, r4")
    ins(0x0C07FF6A,"bl",imm=0x0C10BAA8)
    lit(0x0C10BAA8,"r3",0x201029DC)
    ins(0x0C10BAAA,"str",ops="r0, [r3]")
    lit(0x0C10BAB4,"r3",0x201029DC)
    ins(0x0C10BAB6,"ldr",ops="r3, [r3]")
    ins(0x0C10BAB8,"str",ops="r3, [r0]")

    # Ordinary wear consumer reads a mode word. Mode zero arms at a halfword boundary.
    ins(0x0C10B7E6,"bl",imm=0x0C10BEB4)
    ins(0x0C10B7EE,"cbz",imm=0x0C10B800)
    ins(0x0C10B7F4,"beq",imm=0x0C10B800)
    mapped_lit(0x0C10C4B4,"r3",0x201029DC)
    ins(0x0C10C4B6,"ldr",ops="r3, [r3]")
    ins(0x0C10C4B8,"cmp",imm=0)
    ins(0x0C10C4BA,"bne",imm=0x0C10C69A)
    mapped_lit(0x0C10C4BE,"r2",0x20102ADE)
    ins(0x0C10C4C0,"ldrb",ops="r1, [r2]")
    ins(0x0C10C4C2,"cmp",imm=0)
    ins(0x0C10C4C4,"beq",imm=0x0C10C6D0)
    mapped_lit(0x0C10C6D0,"r4",0x20102ADC)
    mapped_lit(0x0C10C6D2,"r3",0x2C21F4F0)
    ins(0x0C10C6D4,"ldrsh",ops="r0, [r3, #0x2c]")
    ins(0x0C10C6D8,"ldrh",ops="r3, [r4]")
    ins(0x0C10C6DA,"adds",imm=1)
    ins(0x0C10C6DC,"uxth",ops="r3, r3")
    ins(0x0C10C6DE,"cmp",ops="r3, r0")
    ins(0x0C10C6E0,"strh",ops="r3, [r4]")
    ins(0x0C10C6E2,"blt",imm=0x0C10C4C8)
    ins(0x0C10C6E6,"movs",ops="r3, #1")
    ins(0x0C10C6E8,"strh",ops="r1, [r4]")
    ins(0x0C10C6EA,"strb",ops="r3, [r2]")
    ins(0x0C10C6EC,"b",imm=0x0C10C4C8)
    for address,value,reg in ((0x0C10C4CA,0x20102ABC,"r2"),(0x0C10C4CE,0x20102AC4,"r2"),(0x0C10C4D2,0x20102914,"r2"),
                              (0x0C10C6A2,0x20102ABC,"r1"),(0x0C10C6A8,0x20102AC4,"r1"),(0x0C10C6AC,0x20102914,"r1")):
        mapped_lit(address,reg,value)
    for a,mn,ops in (
        (0x0C10C4C8,"movs","r3, #0"),(0x0C10C4CC,"strb","r3, [r2]"),
        (0x0C10C4D0,"strb","r3, [r2]"),(0x0C10C4D4,"str","r3, [r2]"),
        (0x0C10C6A0,"movs","r2, #0"),(0x0C10C6A6,"strb","r2, [r1]"),
        (0x0C10C6AA,"strb","r2, [r1]"),(0x0C10C6AE,"str","r2, [r1]"),
    ):
        ins(a,mn,ops=ops)

    # Mode one: candidate 23 -> 24 unconditionally within this branch (no 12-sample low-sum rule).
    ins(0x0C10C69A,"cmp",imm=2)
    ins(0x0C10C69C,"beq",imm=0x0C10C83C)
    ins(0x0C10C6A4,"cmp",imm=1)
    ins(0x0C10C6B0,"bne",imm=0x0C10C4D6)
    mapped_lit(0x0C10C6B4,"r4",0x20102F58)
    mapped_lit(0x0C10C6B6,"r0",0x201029C1)
    ins(0x0C10C6B8,"ldrb",ops="r3, [r4, #4]")
    mapped_lit(0x0C10C6BA,"r1",0x20102ADC)
    ins(0x0C10C6BC,"cmp",imm=23)
    ins(0x0C10C6BE,"strb",ops="r2, [r0]")
    ins(0x0C10C6C0,"strh",ops="r2, [r1]")
    ins(0x0C10C6C2,"bne",imm=0x0C10C580)
    ins(0x0C10C6C6,"movs",imm=24)
    mapped_lit(0x0C10C6C8,"r1",0x201029C4)
    ins(0x0C10C6CA,"strb",ops="r3, [r4, #4]")
    ins(0x0C10C6CC,"str",ops="r2, [r1]")
    ins(0x0C10C6CE,"b",imm=0x0C10C580)
    ins(0x0C10C580,"ldm",ops="r4, {r0, r1}")
    ins(0x0C10C584,"ldr",ops="r3, [r7, #0x28]")
    ins(0x0C10C586,"stm",ops="r3, {r0, r1}")

    # Mode two: armed byte and separate word counter are necessary before reference processing.
    mapped_lit(0x0C10C83C,"r3",0x20102ADE)
    ins(0x0C10C83E,"ldrb",ops="r3, [r3]")
    ins(0x0C10C840,"cmp",imm=0)
    ins(0x0C10C842,"beq",imm=0x0C10C990)
    ins(0x0C10C846,"movs",ops="r2, #0")
    mapped_lit(0x0C10C848,"r3",0x20102ADC)
    mapped_lit(0x0C10C84A,"r1",0x20102914)
    ins(0x0C10C84C,"strh",ops="r2, [r3]")
    mapped_lit(0x0C10C84E,"r3",0x2C21F4F0)
    ins(0x0C10C850,"ldrsh",ops="r2, [r3, #0x2e]")
    ins(0x0C10C854,"ldr",ops="r3, [r1]")
    ins(0x0C10C856,"adds",imm=1)
    ins(0x0C10C858,"cmp",ops="r3, r2")
    ins(0x0C10C85A,"str",ops="r3, [r1]")
    ins(0x0C10C85C,"blt",imm=0x0C10C990)
    lit(0x0C10C860,"r3",0x20102918)
    lit(0x0C10C990,"r4",0x20102F58)
    ins(0x0C10C992,"b",imm=0x0C10C580)

    expect = {i for s,e,_ in SPANS for i in range(s,e,4)}
    require(expect == literals, "exact set of consumed literal words")
    for a,b,n in SPANS:
        print(f"{a:#08x}\t{b:#08x}\t{n}")
    print(f"{len(SPANS)} spans, {sum(b-a for a,b,_ in SPANS)} bytes and local mode transitions verified")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError,ValueError,error) as exc:
        p.exit(2, f"{exc}\n")
