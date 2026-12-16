#!/usr/bin/env python3
"""Read-only checks for initialized ANC registrars and call-audio fields."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
CP0 = 0x00200B80 - 0x01DCA8
RAM1 = 0x002B0200 - 0x20B0
INIT, SRAM = 0x23E104, 0x200C8180
SPANS = (
    (0x24223C, 0x242244, "anc-assist-wd-table-pair-init"),
    (0x242244, 0x24224C, "anc-assist-kws-table-pair-init"),
    (0x24224C, 0x242254, "anc-assist-pnc-adapt-anc-table-pair-init"),
    (0x24225C, 0x242264, "anc-assist-custom-leak-table-pair-init"),
    (0x242548, 0x242558, "call-ecns-stored-format-and-channel-map-init"),
    (0x242560, 0x24256C, "cp-two-band-magnitude-edge-words-init"),
)
# File, registry key (its flash offset, literal text), initializer base loads,
# first and second table VAs, first slot, second table's rate slot.
MODULES = (
    (0x24223C, 0x2C1C06F8, b"wd", 0x0C0F7C66, 0x2C21D92C, 0x2C21D938, 0x0C0F7C05, 0x0C0F7BED),
    (0x242244, 0x2C1C06FC, b"kws", 0x0C0F7D0A, 0x2C21D978, 0x2C21D958, 0x0C0F7CF9, 0x0C0F7CF1),
    (0x24224C, 0x2C1C0700, b"pnc_adapt_anc", 0x0C0F7D86, 0x2C21D9A4, 0x2C21D984, 0x0C0F7D71, 0x0C0F7D69),
    (0x24225C, 0x2C1C0710, b"custom_leak_detect", 0x0C0F7F36, 0x2C21D9D0, 0x2C21D9B0, 0x0C0F7DBD, 0x0C0F7DB5),
)


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def check_fields(p, fmt, expected):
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
        check_fields(((addr+4)&~3)+op.mem.disp-base, "I", (value,))

    for pos, key, name, load, table1, table2, cb, rate in MODULES:
        lit(load, SRAM+pos-INIT, "r5")
        lit(load+2, key, "r4")
        check(d[key-FLASH:key-FLASH+len(name)+1] == name+b"\0", f"key at {key:#x}")
        inst(load+4, "mov", ops="r1, r5")
        inst(load+10, "bl", imm=0x0C0F621C)
        inst(load+24, "bl", imm=0x0C0F61F4)
        check_fields(pos, "2I", (table1, table2))
        check_fields(table1-FLASH, "I", (cb,))
        check_fields(table2-FLASH+0x10, "I", (rate,))
        inst(cb-1, "push", ops="{r3, lr}")
        inst(rate-1, "mov", imm=16000)
        inst(rate+3, "bx", ops="lr")
    for a,b in (
        (0x0C0F7D3E, 0x0C0F6DA8), (0x0C0F6DAA, 0x0C0F7D08),
        (0x0C0F7D42, 0x0C0F7F34), (0x0C0F7D52, 0x0C0F7D84), (0x0C0F7D56, 0x0C0F7C64),
    ):
        inst(a, "bl", imm=b)
    lit(0x0C0F6230, 0x200E7178, "r1")
    inst(0x0C0F622E, "ldr", ops="r0, [r1]")
    inst(0x0C0F6234, "str", ops="r0, [r1, r3, lsl #2]")
    lit(0x0C0F61F6, 0x200E70F4, "r3")
    inst(0x0C0F61FA, "ldr", ops="r2, [r2, #4]")
    inst(0x0C0F61FE, "str", ops="r2, [r3, r1, lsl #2]")
    lit(0x0C0F55D0, 0x200E7178, "r8")
    inst(0x0C0F55D8, "tst", ops="r3, r5")
    inst(0x0C0F55E2, "ldr", ops="r3, [r3]")
    inst(0x0C0F55E6, "blx", ops="r3")
    lit(0x0C0F64A0, 0x200E70F4, "r5")
    inst(0x0C0F64DA, "ldr", ops="r3, [r3, #0x10]")
    inst(0x0C0F64DE, "blx", ops="r3")
    inst(0x0C0F64E0, "cmp", imm=16000)
    inst(0x0C0F64EA, "ldr", ops="r3, [r3, #0x1c]")
    inst(0x0C0F64EC, "blx", ops="r3")

    # Call plugin stored configuration and the fields explicitly overridden in setup.
    lit(0x0C104FFC, 0x2C21E5D4, "r3")
    check_fields(0x2065D4, "2I", (0x200CCE04, 0x200CC5B8))
    check_fields(0x242548, "IHH4BI", (16000, 256, 0x200, 4, 1, 1, 16, 0x2C21E5E0))
    check_fields(0x2065E0, "4H", (1, 2, 0, 0x101))
    inst(0x002B2CA8, "ldrd", ops="sl, r5, [r5]", base=RAM1)
    inst(0x002B2CCA, "strb", ops="r7, [r5, #0x17]", base=RAM1)
    inst(0x002B2CCC, "strb", ops="r3, [r5, #0x14]", base=RAM1)
    inst(0x002B2CE0, "strh", ops="r1, [r5, #0x10]", base=RAM1)
    inst(0x002B2CE2, "str", ops="fp, [r5, #0xc]", base=RAM1)
    inst(0x002B2D22, "ldr", ops="r3, [sl]", base=RAM1)
    inst(0x002B2D26, "mov", ops="r0, r5", base=RAM1)
    inst(0x002B2D28, "blx", ops="r3", base=RAM1)
    for a,m,ops in (
        (0x0020773A, "ldr", "r5, [r4, #0xc]"),
        (0x0020774A, "ldrh", "r1, [r4, #0x12]"),
        (0x00207754, "ldrb", "r1, [r4, #0x14]"),
        (0x0020775C, "ldr", "r2, [r4, #0x18]"),
        (0x002077A2, "ldrb", "r1, [r4, #0x15]"),
        (0x002077AA, "ldrb", "r6, [r4, #0x16]"),
        (0x002077B2, "ldrb", "r3, [r4, #0x17]"),
        (0x002077C0, "ldrh", "r1, [r4, #0x10]"),
    ):
        inst(a,m,ops=ops,base=CP0)
    for a,k in ((0x0020773C,16000),(0x00207742,8000),(0x0020774C,0x200),(0x00207756,4)):
        inst(a,"cmp",imm=k,base=CP0)

    # Disjoint bin ranges and identical calls in the two spectra.
    check_fields(0x242560, "3I", (4,16,32))
    for load,count,call in ((0x00204C0A,0x00204C10,0x00204C14),(0x00204C1E,0x00204C22,0x00204C26)):
        lit(load, 0x200CC5DC, "r2", CP0)
        inst(count,"movs",imm=2,base=CP0)
        inst(call,"bl",imm=0x002080B4,base=CP0)
    for a,m,ops in (
        (0x002080B8,"subs","r1, #1"),
        (0x002080C8,"vadd.f32","s0, s0, s0"),
        (0x002080D6,"ldr","r2, [r6, #4]"),
        (0x002080D8,"ldr","r3, [r6]"),
        (0x002080E2,"adds","r1, r2, #1"),
        (0x002080E4,"subs","r1, r1, r3"),
        (0x00208104,"vfma.f32","s15, s14, s14"),
        (0x00208118,"vdiv.f32","s0, s13, s0"),
        (0x00208134,"ldr","r1, [r6]"),
        (0x00208136,"ldr","r2, [r6, #4]!"),
        (0x0020813E,"add","ip, r1, #1"),
        (0x00208142,"subs","r3, r2, r1"),
        (0x00208178,"vdiv.f32","s0, s13, s0"),
        (0x002081E6,"vsqrt.f32","s0, s15"),
        (0x00204C32,"vadd.f32","s15, s15, s15"),
        (0x00204C36,"vcmpe.f32","s14, s15"),
    ):
        inst(a,m,ops=ops,base=CP0)
    check_fields(0x00208194-CP0, "I", (0x3FBAE148,))

    previous = 0x24223C
    for start, end, tag in SPANS:
        check(previous <= start < end <= 0x242594, f"extent of {tag}")
        previous = end
        print(f"{start:#08x}\t{end:#08x}\t{tag}")
    print(f"{len(SPANS)} spans, {sum(b-a for a,b,_ in SPANS)} bytes verified")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        p.exit(2, f"{exc}\n")
