#!/usr/bin/env python3
"""Read-only evidence checks for the local battery-level timing history."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = (
    (0x07108C, 0x071098, "battery-history-local-time-split-divisors"),
    (0x0711C4, 0x0711E0, "battery-history-state-and-timebase-literals"),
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

    require(d[0x23E298:0x23E29A] == bytes((255,255)), "stored previous/anchor bytes")
    require(unpack_from("<I",d,0x23E29C)[0] == 255, "stored previous time")
    require(unpack_from("<3I",d,0x07108C) == (0x91A2B3C5,0xAAAAAAAB,0xC22E4507), "time split pool")
    require(unpack_from("<7I",d,0x0711C4) ==
            (0x200C8315,0x10624DD3,0x200C8314,0x200D2F64,0x200D2F62,0x200C8318,0x200D2F94),
            "history worker literal pool")
    for a in (0x0C076608,0x0C0767B0,0x0C0767C0):
        ins(a,"b",imm=0x0C08909C)
    ins(0x0C0890A2,"bl",imm=0x0C07B9A8)
    ins(0x0C07B9AA,"bl",imm=0x0C07E444)
    ins(0x0C07B9B2,"b",imm=0x0C076084)
    ins(0x0C0890A8,"bl",imm=0x0C1B6290)
    ins(0x0C0890AC,"bl",imm=0x0C1B63B0)
    lit(0x0C1B6292,"r0",0x002B6F95)
    lit(0x0C1B63B2,"r0",0x002B7345)
    lit(0x0C0890B0,"r7",0x200C8315)
    lit(0x0C0890B2,"r1",0x10624DD3)
    ins(0x0C0890B4,"ldrb",ops="r2, [r7]")
    ins(0x0C0890B6,"umull",ops="r1, r3, r1, r0")
    ins(0x0C0890BA,"cmp",ops="r2, r6")
    ins(0x0C0890BC,"beq",imm=0x0C089184)
    ins(0x0C0890BE,"cmp",imm=255)
    ins(0x0C0890C0,"lsr",ops="r5, r3, #6")
    ins(0x0C0890C4,"beq",imm=0x0C089172)
    ins(0x0C089184,"movs",ops="r0, #0")
    ins(0x0C089188,"pop",ops="{r4, r5, r6, r7, r8, pc}")

    # Reanchor on a rise or at/above the anchor. First observation seeds without the clear.
    ins(0x0C0890C6,"cmp",ops="r2, r6")
    lit(0x0C0890C8,"r4",0x200C8314)
    ins(0x0C0890CA,"bls",imm=0x0C089158)
    ins(0x0C0890CC,"ldrb",ops="r3, [r4]")
    ins(0x0C0890CE,"cmp",ops="r3, r6")
    ins(0x0C0890D0,"bls",imm=0x0C089158)
    lit(0x0C1B5CE2,"r0",0x002B028D)
    ins(0x0C089158,"movs",ops="r2, #0x32")
    ins(0x0C08915A,"movs",ops="r1, #0")
    lit(0x0C08915C,"r0",0x200D2F64)
    ins(0x0C08915E,"bl",imm=0x0C1B5CE0)
    ins(0x0C089162,"movs",ops="r0, #1")
    lit(0x0C089164,"r3",0x200C8318)
    ins(0x0C089166,"strb",ops="r6, [r4]")
    ins(0x0C089168,"strb",ops="r6, [r7]")
    ins(0x0C08916A,"str",ops="r5, [r3]")
    ins(0x0C089172,"movs",ops="r0, #1")
    lit(0x0C089174,"r2",0x200C8314)
    lit(0x0C089176,"r3",0x200C8318)
    ins(0x0C089178,"strb",ops="r6, [r2]")
    ins(0x0C08917A,"strb",ops="r6, [r7]")
    ins(0x0C08917C,"str",ops="r5, [r3]")
    ins(0x0C089180,"pop",ops="{r4, r5, r6, r7, r8, pc}")

    # Within 25 points of anchor: one indexed write, skipping the earlier comparison.
    ins(0x0C0890D2,"subs",ops="r3, r3, r6")
    ins(0x0C0890D4,"cmp",imm=25)
    ins(0x0C0890D6,"ble",imm=0x0C08918C)
    lit(0x0C08918C,"r8",0x200C8318)
    lit(0x0C089190,"r1",0x200D2F64)
    ins(0x0C089192,"ldr",ops="r2, [r8]")
    ins(0x0C089196,"subs",imm=1)
    ins(0x0C089198,"subs",ops="r2, r5, r2")
    ins(0x0C08919A,"add",imm=0x30)
    ins(0x0C08919E,"strh",ops="r2, [r1, r3, lsl #1]")
    ins(0x0C0891A2,"b",imm=0x0C089132)

    # Deeper than 25: shift on step 1..24, then fill step-1 bins before the newest.
    ins(0x0C0890D8,"subs",ops="r2, r2, r6")
    ins(0x0C0890DA,"uxtb",ops="r2, r2")
    ins(0x0C0890DC,"cmp",imm=24)
    ins(0x0C0890DE,"bhi",imm=0x0C0891AA)
    ins(0x0C0890E0,"movs",ops="r3, #0")
    ins(0x0C0890E2,"mov",ops="r1, r3")
    lit(0x0C0890E4,"r4",0x200D2F64)
    ins(0x0C0890E6,"rsb",ops="r0, r2, #0x19")
    ins(0x0C0890EA,"add",ops="ip, r2, r1")
    ins(0x0C0890EE,"adds",imm=1)
    ins(0x0C0890F2,"ldrh",ops="ip, [r4, ip, lsl #1]")
    ins(0x0C0890F6,"cmp",ops="r3, r0")
    ins(0x0C0890F8,"strh",ops="ip, [r4, r1, lsl #1]")
    ins(0x0C0890FC,"mov",ops="r1, r3")
    ins(0x0C0890FE,"blt",imm=0x0C0890EA)
    ins(0x0C089100,"subs",imm=1)
    ins(0x0C089102,"lsls",imm=1)
    ins(0x0C089104,"add",ops="r0, r4, r0, lsl #1")
    ins(0x0C089108,"movs",ops="r1, #0")
    ins(0x0C08910A,"bl",imm=0x0C1B5CE0)
    ins(0x0C08910E,"movs",ops="r2, #0")
    lit(0x0C089110,"r8",0x200C8318)
    ins(0x0C089114,"ldr",ops="r3, [r8]")
    ins(0x0C089118,"subs",ops="r3, r5, r3")
    ins(0x0C08911A,"strh",ops="r3, [r4, #0x30]")
    lit(0x0C08911C,"r3",0x200D2F62)
    ins(0x0C08911E,"add",ops="r4, r3, #0x32")
    ins(0x0C089122,"ldrh",ops="r1, [r3, #2]!")
    ins(0x0C089126,"cmp",ops="r3, r4")
    ins(0x0C089128,"add",ops="r2, r1")
    ins(0x0C08912A,"bne",imm=0x0C089122)
    ins(0x0C08912C,"cmp",imm=1800)
    ins(0x0C089130,"bls",imm=0x0C0891A4)
    ins(0x0C0891A4,"bl",imm=0x0C087E84)
    ins(0x0C0891A8,"b",imm=0x0C089132)

    # Step >=25 clears without an interval write or the sliding branch's sum guard.
    ins(0x0C0891AA,"movs",ops="r2, #0x32")
    ins(0x0C0891AC,"movs",ops="r1, #0")
    lit(0x0C0891AE,"r0",0x200D2F64)
    ins(0x0C0891B0,"bl",imm=0x0C1B5CE0)
    lit(0x0C0891B4,"r8",0x200C8318)
    ins(0x0C0891B8,"strb",ops="r6, [r4]")
    ins(0x0C0891BA,"bl",imm=0x0C087E84)
    lit(0x0C0891BE,"r4",0x200D2F94)
    ins(0x0C0891C0,"b",imm=0x0C089132)

    # Common save, second sum, then a local four-byte conversion sink. Returns a change flag.
    ins(0x0C089132,"movs",ops="r1, #0")
    lit(0x0C089134,"r3",0x200D2F62)
    ins(0x0C089136,"strb",ops="r6, [r7]")
    ins(0x0C089138,"str",ops="r5, [r8]")
    ins(0x0C08913C,"ldrh",ops="r2, [r3, #2]!")
    ins(0x0C089140,"cmp",ops="r4, r3")
    ins(0x0C089142,"add",ops="r1, r2")
    ins(0x0C089144,"bne",imm=0x0C08913C)
    ins(0x0C089146,"movs",ops="r0, #0")
    ins(0x0C089148,"add",ops="r2, sp, #4")
    ins(0x0C08914A,"str",ops="r0, [sp, #4]")
    ins(0x0C08914C,"bl",imm=0x0C088F5C)
    ins(0x0C089150,"movs",ops="r0, #1")
    ins(0x0C089154,"pop",ops="{r4, r5, r6, r7, r8, pc}")

    ins(0x0C088F5E,"cmp",imm=0)
    ins(0x0C088F60,"bne",imm=0x0C08902A)
    ins(0x0C088F62,"sub",imm=0x77777777)
    ins(0x0C088F66,"umull",ops="r4, r3, r0, r1")
    ins(0x0C088F6A,"lsrs",imm=5)
    ins(0x0C088F6C,"umull",ops="r4, r0, r0, r3")
    ins(0x0C088F70,"lsrs",imm=5)
    ins(0x0C088F7A,"sub",ops="r3, r3, r0, lsl #2")
    ins(0x0C088F80,"sub",ops="r4, r1, r4, lsl #2")
    lit(0x0C088F86,"r0",0x91A2B3C5)
    ins(0x0C088F8A,"umull",ops="r5, r0, r0, r1")
    lit(0x0C088F8E,"r5",0xAAAAAAAB)
    ins(0x0C088F90,"lsrs",imm=11)
    ins(0x0C088F92,"umull",ops="r5, ip, r5, r0")
    lit(0x0C088F96,"r5",0xC22E4507)
    ins(0x0C088F98,"lsr",imm=4)
    ins(0x0C088FA0,"sub",ops="r0, r0, ip, lsl #3")
    ins(0x0C088FA4,"umull",ops="r1, ip, r5, r1")
    ins(0x0C088FAA,"strb",ops="r3, [r2, #1]")
    ins(0x0C088FB8,"add",ops="r4, r4, ip, lsr #16")
    ins(0x0C088FBE,"strb",ops="r1, [r2]")
    ins(0x0C088FC0,"strb",ops="r0, [r2, #2]")
    ins(0x0C088FC2,"strb",ops="r4, [r2, #3]")

    # Each nonnegative reciprocal error is below 1/divisor throughout the proven domain.
    bound = 25 * 0xFFFF
    for mult,shift,div,max_input in (
        (0x10624DD3,38,1000,0xFFFFFFFF),
        (0x88888889,37,60,bound),
        (0x91A2B3C5,43,3600,bound),
        (0xAAAAAAAB,36,24,bound//3600),
        (0xC22E4507,48,86400,bound),
    ):
        delta = mult*div-(1<<shift)
        require(0 <= delta and delta*max_input < 1<<shift,f"exact integer division by {div}")

    for a,b,n in SPANS:
        print(f"{a:#08x}\t{b:#08x}\t{n}")
    print(f"{len(SPANS)} spans, {sum(b-a for a,b,_ in SPANS)} bytes and battery timing-history logic verified")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError,ValueError,error) as exc:
        p.exit(2, f"{exc}\n")
