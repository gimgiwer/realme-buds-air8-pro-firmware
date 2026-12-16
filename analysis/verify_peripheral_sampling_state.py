#!/usr/bin/env python3
"""Read-only checks for the local NTC class transition policy."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = (
    (0x05DF94, 0x05DF99, "ntc-charge-policy-five-class-offsets"),
    (0x23E118, 0x23E11B, "ntc-charge-policy-class-enable-profile-init"),
)


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, mn, *, ops=None, imm=None, it=None):
        start = a if it is None else it
        seq = md.disasm(d[start-XIP:a-XIP+4], start)
        i = next((x for x in seq if x.address >= a), None)
        require(i is not None and i.address == a and i.mnemonic in (mn,mn+".w"), f"{mn} at {a:#x}")
        if ops is not None:
            require(i.op_str == ops, f"{ops} at {a:#x} (found {i.op_str})")
        if imm is not None:
            op = i.operands[-1]
            require(op.type == ARM_OP_IMM and op.imm == imm, f"immediate {imm:#x} at {a:#x}")
        return i

    def lit(a, dst, v, mn="ldr", *, it=None):
        i = ins(a, mn, it=it)
        op = i.operands[1]
        require(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC literal at {a:#x}")
        require(i.reg_name(i.operands[0].reg) == dst, f"destination {dst} at {a:#x}")
        at = ((a+4)&~3) + op.mem.disp - XIP
        require(unpack_from("<I",d,at)[0] == v, f"literal {v:#x} at {a:#x}")

    require(d[0x23E118:0x23E11B] == bytes((4,1,2)), "initial last class, enable, profile")
    base = 0x0C075F94
    table = d[base-XIP:base-XIP+5]
    require(tuple(table) == (0x18,3,0x1F,0x2C,3), "five bounded offset bytes")
    targets = tuple(base + 2*x for x in table)
    require(targets == (0x0C075FC4,0x0C075F9A,0x0C075FD2,0x0C075FEC,0x0C075F9A), "computed targets")

    # Three getter-only functions and the mode-1 early-out/forced class-4 preamble.
    lit(0x0C07E89C, "r3", 0x200CEF9C)
    ins(0x0C07E89E, "ldrb", ops="r0, [r3, #0x26f]")
    ins(0x0C07E8A2, "bx", ops="lr")
    lit(0x0C07E444, "r3", 0x200CEF9C)
    ins(0x0C07E446, "ldrb", ops="r0, [r3, #0x18]")
    ins(0x0C07E448, "bx", ops="lr")
    lit(0x0C07DE2C, "r3", 0x200C81C2)
    ins(0x0C07DE2E, "ldrb", ops="r0, [r3]")
    ins(0x0C07DE30, "bx", ops="lr")

    ins(0x0C075F2E, "bl", imm=0x0C07E89C)
    ins(0x0C075F32, "cmp", imm=1)
    ins(0x0C075F34, "bne", imm=0x0C075F7A)
    lit(0x0C075F36, "r7", 0x200CE5BC)
    ins(0x0C075F38, "ldrb", ops="r6, [r7]")
    ins(0x0C075F3A, "cbz", imm=0x0C075F3E)
    ins(0x0C075F3C, "pop", ops="{r3, r4, r5, r6, r7, pc}")
    ins(0x0C075F3E, "mov", ops="r4, r0")
    ins(0x0C075F40, "bl", imm=0x0C07E444)
    ins(0x0C075F44, "cmp", imm=68)
    ins(0x0C075F46, "bhi", imm=0x0C075F3C)
    ins(0x0C075F48, "movs", ops="r3, #4")
    lit(0x0C075F4A, "r5", 0x200C8194)
    ins(0x0C075F4C, "strb", ops="r4, [r7]")
    ins(0x0C075F4E, "strb", ops="r3, [r5]")
    ins(0x0C075F50, "bl", imm=0x0C07E444)
    lit(0x0C075F54, "r3", 0x200CE5BD)
    ins(0x0C075F56, "strb", ops="r6, [r3]")
    ins(0x0C075F58, "bl", imm=0x0C07DE2C)
    ins(0x0C075EC4, "bl", imm=0x0C07E444)
    ins(0x0C075EC8, "cmp", imm=68)
    ins(0x0C075ECA, "bls", imm=0x0C075E36)
    ins(0x0C075ECC, "movs", ops="r5, #0")
    lit(0x0C075EDC, "r2", 0x200CE5BC)
    ins(0x0C075EE4, "strb", ops="r5, [r2]")

    # Class 3 intercepts the table; repeat suppression depends on enable only in this branch.
    ins(0x0C075F5C, "cmp", imm=3)
    ins(0x0C075F5E, "bne", imm=0x0C075F84)
    lit(0x0C075F60, "r3", 0x200C8195)
    ins(0x0C075F62, "ldrb", ops="r2, [r3]")
    ins(0x0C075F64, "cbnz", imm=0x0C075FB6)
    ins(0x0C075F66, "ldrb", ops="r2, [r5]")
    ins(0x0C075F68, "cmp", imm=3)
    ins(0x0C075F6A, "beq", imm=0x0C075F3C)
    ins(0x0C075F6C, "strb", ops="r0, [r5]")
    ins(0x0C075F6E, "movs", ops="r2, #0")
    ins(0x0C075F70, "strb", ops="r2, [r3]")
    ins(0x0C075F76, "b", imm=0x0C0A2F64)
    ins(0x0C075FB6, "movs", ops="r2, #0")
    ins(0x0C075FB8, "strb", ops="r2, [r3]")
    ins(0x0C075FBA, "strb", ops="r0, [r5]")
    ins(0x0C075FC0, "b", imm=0x0C0A2F64)

    ins(0x0C075F7A, "bl", imm=0x0C07DE2C)
    ins(0x0C075F7E, "cmp", imm=3)
    lit(0x0C075F80, "r5", 0x200C8194)
    ins(0x0C075F82, "beq", imm=0x0C075F60)
    ins(0x0C075F84, "ldrb", ops="r3, [r5]")
    ins(0x0C075F86, "cmp", ops="r3, r0")
    ins(0x0C075F88, "beq", imm=0x0C075F3C)
    ins(0x0C075F8A, "strb", ops="r0, [r5]")
    ins(0x0C075F8C, "cmp", imm=4)
    ins(0x0C075F8E, "bhi", imm=0x0C075F3C)
    ins(0x0C075F90, "tbb", ops="[pc, r0]")

    # Every active target has exact conditional profile and auxiliary writes.
    lit(targets[1], "r3", 0x200C8196)
    ins(0x0C075F9C, "ldrb", ops="r2, [r3]")
    ins(0x0C075F9E, "cbz", imm=0x0C075FA4)
    ins(0x0C075FA0, "movs", ops="r2, #0")
    ins(0x0C075FA2, "strb", ops="r2, [r3]")
    lit(0x0C075FA4, "r3", 0x200CE5D1)
    ins(0x0C075FA6, "ldrb", ops="r2, [r3]")
    ins(0x0C075FA8, "cbz", imm=0x0C075FAE)
    ins(0x0C075FAA, "movs", ops="r2, #0")
    ins(0x0C075FAC, "strb", ops="r2, [r3]")
    ins(0x0C075FB2, "b", imm=0x0C075D00)
    for target,it,end in ((targets[0],0x0C075FCA,0x0C075FD0),(targets[2],0x0C075FD8,0x0C075FDE)):
        lit(target, "r3", 0x200C8196)
        ins(target+2, "ldrb", ops="r2, [r3]")
        ins(target+4, "cmp", imm=1)
        ins(it+2, "movne", imm=1, it=it)
        ins(end-2, "strbne", ops="r2, [r3]", it=it)
    ins(0x0C075FD0, "b", imm=0x0C075FA4)
    lit(0x0C075FDE, "r3", 0x200CE5D1)
    ins(0x0C075FE0, "ldrb", ops="r2, [r3]")
    ins(0x0C075FE2, "cmp", imm=1)
    ins(0x0C075FE4, "beq", imm=0x0C075FAE)
    ins(0x0C075FE6, "movs", ops="r2, #1")
    ins(0x0C075FE8, "strb", ops="r2, [r3]")
    ins(0x0C075FEA, "b", imm=0x0C075FAE)
    lit(targets[3], "r3", 0x200C8195)
    ins(0x0C075FEE, "b", imm=0x0C075F6E)
    ins(0x0C075D00, "movs", ops="r2, #1")
    lit(0x0C075D04, "r3", 0x200C8195)
    ins(0x0C075D0C, "strb", ops="r2, [r3]")

    # Ordinary gauge consumer tests equality to 1, not a three-way index.
    lit(0x0C0766A8, "r2", 0x200C8196)
    ins(0x0C0766AA, "ldrb", ops="r2, [r2]")
    ins(0x0C0766AC, "cmp", imm=1)
    lit(0x0C0766B0, "r2", 0x200CE5A4, "ldrne", it=0x0C0766AE)
    lit(0x0C0766B2, "r2", 0x200CE5A0, "ldreq", it=0x0C0766AE)
    ins(0x0C0766B4, "ldr", ops="r2, [r2]")
    ins(0x0C0766B6, "ldrh", ops="r0, [r2, r3, lsl #2]")

    # Periodic callback bypass: qualify on state and test the distinct low-sample flag.
    ins(0x0C076014, "bl", imm=0x0C0FCB1C)
    ins(0x0C076018, "cbnz", imm=0x0C076048)
    lit(0x0C0FCB1C, "r3", 0x200F80AC)
    ins(0x0C0FCB1E, "ldrb", ops="r0, [r3, #4]")
    ins(0x0C0FCB20, "sub", imm=1)
    ins(0x0C0FCB24, "clz", ops="r0, r0")
    ins(0x0C0FCB28, "lsrs", imm=5)
    lit(0x0C07DD00, "r3", 0x200CEF86)
    ins(0x0C07DD02, "ldrb", ops="r0, [r3]")
    ins(0x0C076048, "bl", imm=0x0C07DD00)
    ins(0x0C07604C, "cbnz", imm=0x0C07605E)
    ins(0x0C07604E, "bl", imm=0x0C075F2C)
    ins(0x0C07605E, "movs", ops="r2, #0")
    lit(0x0C076060, "r3", 0x200C8195)
    ins(0x0C076062, "strb", ops="r2, [r3]")
    ins(0x0C076064, "bl", imm=0x0C0A2F64)
    ins(0x0C076068, "movs", ops="r2, #4")
    lit(0x0C07606A, "r3", 0x200C8194)
    ins(0x0C07606C, "strb", ops="r2, [r3]")
    ins(0x0C07606E, "b", imm=0x0C076022)

    for a,b,n in SPANS:
        print(f"{a:#08x}\t{b:#08x}\t{n}")
    print("Five class offsets, three initializer bytes and local NTC transition logic verified")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError,ValueError,error) as exc:
        p.exit(2, f"{exc}\n")
