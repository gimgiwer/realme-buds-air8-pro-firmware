#!/usr/bin/env python3
"""Verify the stock slot-8 nominal decoder wiring without executing it."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

from map_firmware import DIGEST, FLASH

TEXT = 0x00200B80
TEXT_FILE = (0x039888, 0x042168)
DATA_FILE = (0x05A4CC, 0x05BC60)
XIP = 0x0C018000


def verify(d):
    def need(ok, what):
        if not ok:
            raise ValueError(f"Evidence mismatch: {what}")

    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", d, 0x1C1414)
    need(tuple(directory[i]-FLASH for i in (34, 47, 8, 21)) == (*TEXT_FILE, *DATA_FILE),
         "slot 8 load bounds")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def off(addr):
        return addr-XIP if addr >= XIP else addr-TEXT+TEXT_FILE[0]

    def ins(addr):
        p = off(addr)
        return next(cs.disasm(d[p:p+4], addr, count=1), None)

    def form(addr, mnemonic, args):
        i = ins(addr)
        need(i is not None and (i.mnemonic, i.op_str) == (mnemonic, args),
             f"{addr:#x} {mnemonic} {args}")

    def edge(addr, target, mnemonic="bl"):
        i = ins(addr)
        need(i is not None and i.mnemonic == mnemonic and
             i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == target,
             f"{addr:#x} {mnemonic} {target:#x}")

    def literal(addr, target):
        i = ins(addr)
        need(i is not None and i.mnemonic.startswith("ldr") and
             i.operands[1].type == ARM_OP_MEM and i.operands[1].mem.base == ARM_REG_PC,
             f"PC literal at {addr:#x}")
        p = off(((addr+4) & ~3) + i.operands[1].mem.disp)
        need(unpack_from("<I", d, p)[0] == target, f"literal {target:#x} at {addr:#x}")

    # The slot tail contains 27 stock veneers to Main XIP, not another overlay.
    veneer = bytes.fromhex("01 b4 02 48 84 46 01 bc 60 47 00 bf")
    for addr in range(0x002092B0, 0x00209460, 16):
        p = off(addr)
        word = unpack_from("<I", d, p+12)[0]
        need(d[p:p+12] == veneer and word & 1 and XIP <= (word & ~1) < XIP+len(d),
             f"Main XIP veneer at {addr:#x}")

    # The descriptor's init and registered CP worker are different entries.
    need(unpack_from("<I", d, 0x05A674)[0] == 0x00201131, "slot-8 init entry")
    literal(0x00201248, 0x00200B89)
    edge(0x0020124A, 0x00209320)
    for site, target in ((0x00200BEE, 0x0020651C), (0x00206612, 0x00205F08),
                         (0x002060A6, 0x00204A68)):
        edge(site, target)

    # MCU mask query, sizing bool, init bool and the distinct zero selector.
    literal(0x00209412, 0x0C1A85AD)
    for site, m, args in (
        (0x0C14C3F8, "ldrb.w", "r3, [r0, #0x42]"),
        (0x0C14C3FC, "bics.w", "r3, r4, r3"),
        (0x0C14C36A, "strb.w", "r2, [r0, #0x40]"),
        (0x0C14C382, "orr", "r3, r3, #0x80"),
        (0x00201136, "movs", "r6, #0"),
        (0x00201150, "movs", "r0, #0x80"),
        (0x0020115C, "mov", "r4, r0"),
        (0x0020116E, "mov", "r2, r6"),
        (0x00201170, "mov", "r3, r4"),
        (0x00206EDA, "ldr", "r3, [pc, #0x134]"),
        (0x002011A0, "str", "r4, [sp, #4]"),
        (0x002011A4, "mov", "r3, r6"),
        (0x002061CA, "mov", "r5, r3"),
        (0x00206260, "ldr", "r3, [r4, #0x28]"),
        (0x0020626C, "cmp", "r3, #0"),
        (0x002063F0, "str", "r3, [sp, #8]"),
        (0x0020640A, "movs", "r3, #0"),
        (0x00206F2E, "movs", "r3, #0"),
        (0x00208C7A, "mov", "r4, r3"),
        (0x00208CFA, "mov", "r4, r3"),
        (0x00208CDA, "mov.w", "r4, #-1"),
        (0x00208D4C, "mov.w", "r0, #-1"),
        (0x00201266, "movs", "r0, #0x80"),
        (0x00201296, "movw", "r6, #0x272"),
        (0x0020128A, "movw", "r3, #0x522"),
        (0x00201318, "mov.w", "r6, #0x36c"),
        (0x0C14C3DE, "ldrb.w", "r0, [r0, #0x40]"),
        (0x0C1A905C, "mov.w", "r1, #0xf00"),
        (0x0C1A9062, "mov.w", "r1, #0x3c00"),
    ):
        form(site, m, args)
    edge(0x00201158, 0x00209410)
    edge(0x00201178, 0x00206ED4)
    edge(0x002011AC, 0x002061A4)
    edge(0x0020126E, 0x00209410)
    edge(0x0C1A8FB2, 0x0C14C3D4)
    edge(0x0020626E, 0x002063E6, "beq.w")
    # Verify the taken null-workspace branch preserves the zero in r3 to BL.
    got = [(i.mnemonic, i.op_str) for i in cs.disasm(
        d[off(0x002063E6):off(0x002063F2)], 0x002063E6)]
    need(got == [("add", "r7, sp, #8"), ("str", "r7, [sp]"), ("movs", "r2, #0x32"),
                 ("ldr", "r1, [r4, #4]"), ("ldr", "r0, [r4, #0x14]"),
                 ("str", "r3, [sp, #8]")], "workspace branch preserves r3")
    for addr, target in ((0x00208CCA, 0x00208CDA), (0x00208D3E, 0x00208D4C)):
        edge(addr, target, "cbnz")
    for addr, target in ((0x00206F3A, 0x00208C78), (0x002063F2, 0x00208C78),
                         (0x00206416, 0x00208CE8), (0x00208CD0, 0x002089C8),
                         (0x00208D44, 0x002089C8)):
        edge(addr, target)

    # The byte confused with the core mode governs PCM channel layout.
    for site, m, args in (
        (0x002063B2, "strb", "r2, [r4, #0x1c]"),
        (0x002063BA, "strb", "r5, [r4, #0x1c]"),
        (0x002066CC, "ldr", "r0, [r4, #8]"),
        (0x002066DE, "ldrb", "r3, [r4, #0x1c]"),
        (0x0020670E, "ldr", "r2, [r0, #-0x10]"),
        (0x00206714, "str", "r2, [r3, #-0x20]"),
        (0x00206718, "ldr", "r2, [r1, #-0x10]"),
        (0x0020671E, "str", "r2, [r3, #-0x1c]"),
        (0x00206B1A, "ldrb", "r0, [r4, #0x1c]"),
        (0x00206B58, "ldrb", "r0, [r4, #0x1c]"),
    ):
        form(site, m, args)

    # Conservative raw halfword search, not a reconstruction of all indirect edges.
    sites = set()
    targets = {0x00208C78, 0x00208CE8, 0x002089C8}
    for p in range(TEXT_FILE[0], TEXT_FILE[1]-1, 2):
        va = TEXT + p-TEXT_FILE[0]
        for addr, _, name, arg in cs.disasm_lite(d[p:min(p+4, TEXT_FILE[1])], va, count=1):
            if name in ("bl", "b", "b.w") and arg.startswith("#"):
                dst = int(arg[1:], 0)
                if dst in targets:
                    sites.add((addr, dst))
    need(sites == {(0x00206F3A, 0x00208C78), (0x002063F2, 0x00208C78),
                   (0x00206416, 0x00208CE8), (0x00208CD0, 0x002089C8),
                   (0x00208D44, 0x002089C8)}, "direct edges to checked nominal workspace entries")

    print("Verified: registered slot-8 callback, direct decoder chain, and three zero-r3 workspace calls.")
    print("Feature-mask bool and PCM layout flag are not the core's fourth argument.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
