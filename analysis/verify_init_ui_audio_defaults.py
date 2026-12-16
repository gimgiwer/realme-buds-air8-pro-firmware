#!/usr/bin/env python3
"""Read-only checks for initialized battery, audio-interval and gesture state."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
RAM1 = 0x002B0200 - 0x20B0
SPANS = (
    (0x23E298, 0x23E29A, "battery-history-anchor-and-previous-level-init"),
    (0x23E29C, 0x23E2A0, "battery-history-previous-time-init"),
    (0x23E2A0, 0x23E2A1, "a2dp-local-interval-bucket-init"),
    (0x23E2B8, 0x23E2B9, "call-audio-local-interval-bucket-init"),
    (0x23E2C0, 0x23E2C3, "gesture-alternate-route-state-defaults"),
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

    def inst(addr, mn, *, ops=None, imm=None, base=XIP):
        p = addr-base
        i = next(md.disasm(d[p:p+4], addr, count=1), None)
        check(i is not None and (i.mnemonic == mn or i.mnemonic == mn+".w"), f"{mn} at {addr:#x}")
        if ops is not None:
            check(i.op_str == ops, f"operands at {addr:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {addr:#x}")
        return i

    def lit(addr, value, reg, base=XIP):
        i = inst(addr, "ldr", base=base)
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {addr:#x}")
        check(i.reg_name(i.operands[0].reg) == reg, f"register at {addr:#x}")
        fields(((addr+4)&~3)+op.mem.disp-base, "I", (value,))

    # Stored widths, from byte/word accesses below rather than alignment padding.
    fields(0x23E298, "2B", (255,255))
    fields(0x23E29C, "I", (255,))
    fields(0x23E2A0, "B", (255,))
    fields(0x23E2B8, "B", (255,))
    fields(0x23E2C0, "3B", (1,1,1))
    for a,b in (
        (0x0C076608,0x0C08909C),(0x0C0767B0,0x0C08909C),(0x0C0767C0,0x0C08909C),
        (0x0C07B9B2,0x0C076084),(0x0C082840,0x0C08D53C),
    ):
        inst(a,"b",imm=b)
    for a,b in (
        (0x0C0890A2,0x0C07B9A8),(0x0C07B9AA,0x0C07E444),
        (0x0C0890A8,0x0C1B6290),(0x0C0890AC,0x0C1B63B0),
        (0x0C1A88AE,0x0C08598C),(0x0C102F7A,0x0C085A68),(0x0C1A8C5A,0x0C0859E4),
        (0x0C1A9790,0x0C085B30),(0x0C100CFE,0x0C085BE4),(0x0C100F0C,0x0C085BE4),
        (0x0C1A938A,0x0C085B74),(0x0C08281C,0x0C089EEC),(0x0C082836,0x0C089EEC),
    ):
        inst(a,"bl",imm=b)
    lit(0x0C1B6292,0x002B6F95,"r0")
    lit(0x0C1B63B2,0x002B7345,"r0")
    lit(0x002B7348,0x200B96EC,"r2",RAM1)
    inst(0x002B7350,"mov",imm=1000,base=RAM1)
    inst(0x002B7356,"mla",ops="r0, r1, r0, r3",base=RAM1)
    inst(0x002B735A,"udiv",ops="r0, r0, r2",base=RAM1)

    # Battery history reads the mapped level and explicitly replaces the defaults.
    lit(0x0C0890B0,0x200C8315,"r7")
    lit(0x0C0890B2,0x10624DD3,"r1")
    inst(0x0C0890B4,"ldrb",ops="r2, [r7]")
    inst(0x0C0890B6,"umull",ops="r1, r3, r1, r0")
    inst(0x0C0890BC,"beq",imm=0x0C089184)
    inst(0x0C0890BE,"cmp",imm=255)
    inst(0x0C0890C0,"lsr",ops="r5, r3, #6")
    inst(0x0C0890C4,"beq",imm=0x0C089172)
    lit(0x0C0890C8,0x200C8314,"r4")
    inst(0x0C0890D4,"cmp",imm=25)
    inst(0x0C0890D6,"ble",imm=0x0C08918C)
    lit(0x0C089174,0x200C8314,"r2")
    lit(0x0C089176,0x200C8318,"r3")
    inst(0x0C089178,"strb",ops="r6, [r2]")
    inst(0x0C08917A,"strb",ops="r6, [r7]")
    inst(0x0C08917C,"str",ops="r5, [r3]")
    lit(0x0C08918C,0x200C8318,"r8")
    lit(0x0C089190,0x200D2F64,"r1")
    inst(0x0C089192,"ldr",ops="r2, [r8]")
    inst(0x0C089196,"subs",imm=1)
    inst(0x0C089198,"subs",ops="r2, r5, r2")
    inst(0x0C08919E,"strh",ops="r2, [r1, r3, lsl #1]")
    lit(0x0C08911C,0x200D2F62,"r3")
    inst(0x0C08911E,"add",imm=0x32)
    inst(0x0C089122,"ldrh",ops="r1, [r3, #2]!")
    inst(0x0C08912C,"cmp",imm=1800)
    inst(0x0C089130,"bls",imm=0x0C0891A4)

    # Separate interval-statistic bytes, direct writers and session-end reads.
    for a,reg,value in (
        (0x0C085992,"r2",0x200C831C),(0x0C0859F0,"r2",0x200C831C),
        (0x0C085AA2,"r3",0x200C831C),(0x0C085A80,"r2",120000),
        (0x0C085B36,"r2",0x200C8334),(0x0C085B80,"r3",0x200C8334),
        (0x0C085C0A,"r3",0x200C8334),
    ):
        lit(a,value,reg)
    for a,ops in (
        (0x0C0859A8,"r1, [r2]"),(0x0C085AA6,"ip, [r3]"),
        (0x0C085B4C,"r1, [r2]"),(0x0C085C0E,"ip, [r3]"),
    ):
        inst(a,"strb",ops=ops)
    inst(0x0C0859F4,"ldrb",ops="r2, [r2]")
    inst(0x0C0859F8,"cmp",imm=255)
    inst(0x0C085B84,"ldrb",ops="r3, [r3]")
    inst(0x0C085B88,"cmp",imm=255)
    for a,v in ((0x0C085AD0,15000),(0x0C085AD8,60000),(0x0C085AE0,30000),
                 (0x0C085C24,15000),(0x0C085C2E,30000)):
        inst(a,"movw",imm=v)
    for a,v in ((0x0C085A88,4),(0x0C085AE8,2),(0x0C085AEE,0),(0x0C085AF4,3),
                 (0x0C085AFA,1),(0x0C085C36,1),(0x0C085C48,0),(0x0C085C64,2)):
        inst(a,"movs",imm=v)

    # The predicate checks exactly the three initialized gesture-state bytes.
    lit(0x0C089EDA,0x200C833C,"r3")
    inst(0x0C089EE0,"strh",ops="r1, [r3]")
    inst(0x0C089EE2,"strb",ops="r2, [r3, #2]")
    lit(0x0C089EEC,0x200C833C,"r3")
    inst(0x0C089EEE,"ldrb",ops="r2, [r3]")
    inst(0x0C089EF0,"cbz",imm=0x0C089F00)
    inst(0x0C089EF2,"ldrb",ops="r2, [r3, #1]")
    inst(0x0C089EF4,"cbz",imm=0x0C089F00)
    inst(0x0C089EF6,"ldrb",ops="r0, [r3, #2]")
    inst(0x0C089EF8,"clz",ops="r0, r0")
    inst(0x0C089EFC,"lsrs",imm=5)
    inst(0x0C089F00,"movs",imm=1)
    inst(0x0C082820,"cbz",imm=0x0C082844)
    inst(0x0C082830,"ldrb",ops="r3, [r4, #4]")
    inst(0x0C082832,"cmp",imm=9)

    previous = 0x23E254
    for start, end, tag in SPANS:
        check(previous <= start < end <= 0x23E6D4, f"extent of {tag}")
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
