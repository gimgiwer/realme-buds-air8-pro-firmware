#!/usr/bin/env python3
"""Verify local A2DP focus/recheck timer names and their consumers, offline."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
# slot, abandon (name start/end, descriptor load, constructor, handle store),
#                  recheck (name start/end, descriptor load, constructor, handle store)
SLOTS = (
    (0, (0x1A4720, 0x1A473E, 0x0C14C056, 0x0C14C058, 0x0C14C060),
        (0x1A4740, 0x1A475F, 0x0C14C02C, 0x0C14C02E, 0x0C14C036)),
    (1, (0x1A45D8, 0x1A45F6, 0x0C14C0BE, 0x0C14C0C0, 0x0C14C0C8),
        (0x1A467C, 0x1A469B, 0x0C14C094, 0x0C14C096, 0x0C14C09E)),
    (2, (0x1A4558, 0x1A4576, 0x0C14BFEA, 0x0C14BFEC, 0x0C14BFF4),
        (0x1A45B8, 0x1A45D7, 0x0C14BF44, 0x0C14BFC2, 0x0C14BFCA)),
)


def verify(d):
    def check(ok, label):
        if not ok:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr, mnemonic, imm=None, operands=None):
        p = addr - XIP
        ins = next(md.disasm(d[p:p+4], addr, count=1), None)
        check(ins is not None and ins.mnemonic.split(".")[0] == mnemonic,
              f"{mnemonic} at {addr:#x}")
        if imm is not None:
            op = ins.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {addr:#x}")
        if operands is not None:
            check(ins.op_str == operands, f"operands at {addr:#x}")
        return ins

    def lit(addr, register):
        ins = inst(addr, "ldr")
        op = ins.operands[1]
        check(ins.op_str.startswith(f"{register}, "), f"literal destination at {addr:#x}")
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", d, ((addr+4)&~3)+op.mem.disp-XIP)[0]

    # Descriptor array slots are in slot order, not the name strings' file order.
    spans = []
    for slot, abandon, recheck in SLOTS:
        for record, descriptor_base, stem, callback, handle in (
            (abandon, 0x209BA8, "APP_A2DP_ABANDON_FOCUS_TIMER", 0x0C1A2C81, 0x14C),
            (recheck, 0x209BE4, "APP_A2DP_STREAM_RECHECK_TIMER", 0x0C1A0705, 0xA8),
        ):
            start, end, load, create, store = record
            name = f"{stem}{slot}"
            check(d[start:end] == name.encode("ascii")+b"\0", f"exact text and NUL at {start:#x}")
            desc = descriptor_base + slot*20
            check(unpack_from("<5I", d, desc) == (callback, FLASH+start, 0, 0, 0),
                  f"timer descriptor at {desc:#x}")
            via_sl = load == 0x0C14BF44
            check(lit(load, "sl" if via_sl else "r0") == FLASH+desc, f"descriptor load {load:#x}")
            if via_sl:
                inst(0x0C14BFC0, "mov", operands="r0, sl")
            inst(create, "bl", 0x0C1ACCD8)
            inst(store, "str", operands=f"r0, [r4, #{handle:#x}]")
            spans.append((start, end, name))
    for a in (0x0C14BFB4, 0x0C14BFE2, 0x0C14C04E, 0x0C14C0B6):
        inst(a, "mov", operands="r2, r4")
    inst(0x0C14BF52, "bl", 0x0C14E750)
    inst(0x0C14BF56, "mov", operands="r4, r0")
    inst(0x0C1ACCDC, "ldr", operands="r0, [r3], #4")
    inst(0x0C1ACCE0, "b", 0x0C1AD36C)

    # The checked abandon-start path requires an allocated handle and the signed -1 state.
    inst(0x0C1A1C30, "ldr", operands="r0, [r0, #0x14c]")
    inst(0x0C1A1C36, "beq", 0x0C1A1BFC)
    inst(0x0C1A1C38, "ldrsb", operands="r3, [r4, #0x12c]")
    inst(0x0C1A1C3C, "adds", operands="r3, #1")
    inst(0x0C1A1C3E, "bne", 0x0C1A1BFC)
    inst(0x0C1A1C40, "bl", 0x0C1AD3BC)
    inst(0x0C1A1C44, "mov", 8000)
    inst(0x0C1A1C48, "ldr", operands="r0, [r4, #0x14c]")
    inst(0x0C1A1C52, "b", 0x0C1AD398)
    inst(0x0C1A2C80, "cbz", 0x0C1A2C9A)
    inst(0x0C1A2C84, "ldr", operands="r3, [r0, #0x14c]")
    inst(0x0C1A2C8C, "cbz", 0x0C1A2C96)
    inst(0x0C1A2C8E, "ldrsb", operands="r3, [r0, #0x12c]")
    inst(0x0C1A2C94, "beq", 0x0C1A2C9C)
    check(lit(0x0C1A2C9C, "r3") == 0x2011E054, "local device array")
    inst(0x0C1A2C9E, "ldrb", operands="r3, [r3, #0x501]")
    inst(0x0C1A2CA2, "cbz", 0x0C1A2CAC)
    inst(0x0C1A2CA4, "ldrb", operands="r3, [r0, #0x4d]")
    inst(0x0C1A2CAA, "bne", 0x0C1A2C96)
    inst(0x0C1A2CAC, "movs", 0, "r5, #0")
    inst(0x0C1A2CC4, "strb", operands="r5, [r4, #0x131]")
    inst(0x0C1A2CCA, "strb", operands="r5, [r4, #0x12c]")
    inst(0x0C1A2CDC, "bl", 0x0C19F3D8)

    # The other start path marks a pending recheck and uses a different handle.
    inst(0x0C1A1EF0, "movs", 2, "r3, #2")
    inst(0x0C1A1EF2, "strb", operands="r3, [r0, #0x9b]")
    inst(0x0C1A1F00, "ldr", operands="r0, [r0, #0xa8]")
    inst(0x0C1A1F04, "cbz", 0x0C1A1F16)
    inst(0x0C1A1F06, "bl", 0x0C1AD3BC)
    inst(0x0C1A1F0A, "movw", 10000)
    inst(0x0C1A1F0E, "ldr", operands="r0, [sb, #0xa8]")
    inst(0x0C1A1F12, "bl", 0x0C1AD398)
    inst(0x0C1A0704, "movs", 0, "r1, #0")
    check(lit(0x0C1A0706, "r2") == 0x0C1A1361, "queued local recheck callback")
    inst(0x0C1A0708, "b", 0x0C152280)
    check(lit(0x0C152284, "r7") == 0x2011E768, "local mailbox handle address")
    inst(0x0C1522A2, "movs", 15)
    inst(0x0C1522AA, "str", operands="r5, [r4, #8]")
    inst(0x0C1522AC, "str", operands="r8, [r4, #0xc]")
    inst(0x0C1522B2, "str", operands="r2, [r4, #4]")
    inst(0x0C1522B6, "bl", 0x0C1ACE5C)
    inst(0x0C152150, "cmp", 15)
    inst(0x0C152152, "beq", 0x0C152196)
    inst(0x0C152196, "ldr", operands="r5, [r4, #8]")
    inst(0x0C1521A0, "ldrd", operands="r0, r1, [r4, #0xc]")
    inst(0x0C1521A4, "blx", operands="r5")
    check(lit(0x0C1A1362, "r5") == 0x2011E054, "local device array for recheck")
    inst(0x0C1A1366, "ldrb", operands="r6, [r5, #0x453]")
    inst(0x0C1A1370, "ldrb", operands="r3, [r5, #0x457]")
    inst(0x0C1A1374, "cbnz", 0x0C1A1398)
    inst(0x0C1A1376, "ldrb", operands="r2, [r4, #0x9b]")
    inst(0x0C1A137A, "cmp", 2)
    inst(0x0C1A137C, "beq", 0x0C1A1384)
    inst(0x0C1A1384, "cmp", 0xFF)
    inst(0x0C1A1386, "strb", operands="r3, [r4, #0x9b]")
    inst(0x0C1A138A, "bne", 0x0C1A1382)
    inst(0x0C1A138C, "ldrb", operands="r3, [r4, #0x4d]")
    inst(0x0C1A1392, "beq", 0x0C1A1382)

    spans.sort()
    check(all(0x1A4514 <= a < b <= 0x1A475F for a,b,_ in spans), "name range")
    check(all(spans[i - 1][1] <= spans[i][0] for i in range(1, len(spans))), "disjoint names")
    for start, end, name in spans:
        print(f"{start:06x}..{end:06x} {end-start:3} {name}")
    print(f"{sum(b-a for a,b,_ in spans)} name bytes and six 20-byte descriptors verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
