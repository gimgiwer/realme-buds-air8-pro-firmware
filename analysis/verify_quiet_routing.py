#!/usr/bin/env python3
"""Read-only checks of separate PCM quiet-flag consumers in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000


def verify(data):
    def check(value, context):
        if not value:
            raise ValueError(f"Evidence mismatch: {context}")

    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        pos = (addr & 0x1FFFFFFF) - BASE
        check(0 <= pos < len(data), hex(addr))
        return pos

    def ins(addr, name, value=None):
        p = off(addr)
        i = next(md.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == name, f"{name} at {addr:#x}")
        if value is not None:
            op = i.operands[-1]
            n = op.imm if op.type == ARM_OP_IMM else (op.mem.disp if op.type == ARM_OP_MEM else None)
            check(n == value, f"operand at {addr:#x}")
        return i

    def literal(addr):
        op = ins(addr, "ldr").operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal {addr:#x}")
        return unpack_from("<I", data, off(((addr+4) & ~3)+op.mem.disp))[0]

    def cstring(addr):
        p = off(addr)
        return data[p:data.index(b"\0", p, p+80)].decode("ascii")

    def hits(rows):
        for addr, op, value in rows:
            ins(addr, op, value)

    # Per-device result, active-slot mirrors, and common reset at init.
    for site in (0x0C101AE6, 0x0C101BDC, 0x0C102AB6):
        check(literal(site) == 0x20100220, "shared quiet block")
    check(literal(0x0C077ECC) == 0x200C81B6 and literal(0x0C077F00) == 0x200C81B9,
          "quiet mirror setters")
    hits((
        (0x0C102F6E, "bl", 0x0C101A98),
        (0x0C102AB2, "movs", 32), (0x0C102AB4, "movs", 0),
        (0x0C102AB8, "bl", 0x0C1B5CE0),
        (0x0C101AF8, "strb", 0x18), (0x0C101B88, "strb", 0x18),
        (0x0C101AFA, "bl", 0x0C1A022C), (0x0C101B8A, "bl", 0x0C1A022C),
        (0x0C101B08, "beq", 0x0C101BB0), (0x0C101B94, "bne", 0x0C101B0A),
        (0x0C101B98, "bl", 0x0C077ECC), (0x0C101B9E, "bl", 0x0C077F00),
        (0x0C101BB2, "bl", 0x0C077ECC), (0x0C101BBA, "bl", 0x0C077F00),
        (0x0C101BDE, "add", None), (0x0C101BE0, "ldrb", 0x18), (0x0C101BE2, "bx", None),
        (0x0C077ECE, "strb", 0), (0x0C077F02, "strb", 0),
    ))

    # Received-packet side uses the result as a level, then rejoins packet processing.
    hits((
        (0x0C14D238, "bl", 0x0C19ECFC), (0x0C14D23E, "beq", 0x0C14C598),
        (0x0C14D244, "bl", 0x0C101BDC), (0x0C14D24A, "bne", 0x0C14D766),
        (0x0C14D766, "movs", 0), (0x0C14D768, "movs", 0x2E),
        (0x0C14D76C, "bl", 0x0C1A1D90), (0x0C14D770, "b", 0x0C14D24E),
        (0x0C1A1DBA, "subs", 3), (0x0C1A1DBC, "cmp", 0x2E),
        (0x0C1A1DC0, "tbh", None),
        (0x0C1A2584, "bl", 0x0C14E750), (0x0C1A2588, "ldrb", 0x4D),
        (0x0C1A2594, "cmp", 3), (0x0C1A2596, "bne", 0x0C1A2582),
        (0x0C1A2598, "cmp", 1), (0x0C1A259A, "bls", 0x0C1A1E42),
        (0x0C1A25A0, "ldrb", 0x453), (0x0C1A25A6, "bne", 0x0C1A1E42),
        (0x0C1A25AC, "bl", 0x0C124E10), (0x0C1A25B2, "beq", 0x0C1A1E42),
        (0x0C1A25B6, "bl", 0x0C11F830),
        (0x0C11F834, "bl", 0x0C1A0284), (0x0C11F83A, "bl", 0x0C1A0260),
        (0x0C11F840, "bl", 0x0C1A01DC), (0x0C11F856, "cmp", 0xFF),
        (0x0C11F85E, "cmp", 0), (0x0C11F862, "cmp", 1),
        (0x0C11F872, "b", 0x0C152280),
    ))
    base = 0x0C1A1DC4
    idx = 0x2E-3
    check(base + 2*unpack_from("<H", data, off(base)+2*idx)[0] == 0x0C1A257E,
          "event 0x2e target")
    check(literal(0x0C1A259E) == 0x2011E054, "device array")
    check(cstring(literal(0x0C11F84C)) == "app_ibrt_if_switch_streaming_a2dp", "switch wrapper")
    check(literal(0x0C11F86A) == 0x0C0F21B5, "posted callback")
    print("Per-device result: reset on init; level can request multipoint streaming handover")

    # The earlier byte-pattern latch is not part of that zero-initialized block.
    for addr in (0x200C81B6, 0x200C81B7, 0x200C81B9):
        check(data[0x23E104 + addr-0x200C8180] == 1, f"initializer {addr:#x}")
    for site in (0x0C078196, 0x0C0781A2, 0x0C077F20, 0x0C077F30):
        check(literal(site) == 0x200C81B7, "byte-pattern latch")
    check(literal(0x0C078198) == 0x200CE667, "byte-pattern counter")
    hits((
        (0x0C102F22, "bl", 0x0C078178), (0x0C102F26, "mov", None),
        (0x0C07819A, "strb", 0), (0x0C07819C, "strb", 0),
        (0x0C0781A6, "cbz", 0x0C0781AC), (0x0C0781AC, "bl", 0x0C1AA528),
        (0x0C0781C2, "cmp", 14), (0x0C0781C6, "movs", 1), (0x0C0781CC, "strb", 0),
        (0x0C081A56, "bl", 0x0C077F30), (0x0C081A5A, "cbz", 0x0C081A6C),
        (0x0C081ADA, "bl", 0x0C077F30), (0x0C081ADE, "eor", 1),
        (0x0C081C4C, "bl", 0x0C081AAC), (0x0C081C50, "cbnz", 0x0C081C58),
        (0x0C081C5A, "movs", 0x44), (0x0C081C60, "b", 0x0C081BDC),
        (0x0C081EE2, "bl", 0x0C081A2C), (0x0C081EE8, "cbz", 0x0C081F0E),
        (0x0C081EF8, "movs", 0x46), (0x0C081F0A, "b", 0x0C081BDC),
        (0x0C081F14, "mov", 1000), (0x0C081F1C, "bl", 0x0C07B6DC),
        (0x0C081C78, "bl", 0x0C081A2C), (0x0C081C8A, "movs", 0x46),
        (0x0C081C92, "b", 0x0C081BDC), (0x0C081BFC, "b", 0x0C0F9FFC),
        (0x0C077F24, "eor", 1), (0x0C0EABC0, "bl", 0x0C077F18),
        (0x0C0EABC4, "cbnz", 0x0C0EABF2), (0x0C0EABF2, "bl", 0x0C1AA5A8),
        (0x0C0EABF6, "movs", 200), (0x0C0EABF8, "bl", 0x0C1AD004),
        (0x0C0EABFC, "b", 0x0C0EABC6), (0x0C0EABCE, "bl", 0x0C0FF6C0),
    ))
    check(literal(0x0C081F18) == 0x0C081C6D, "retry callback")
    check(literal(0x0C1AD016) == 0x0C1ACFF1, "wait service pointer")
    hits(((0x0C1AD01A, "svc", 0), (0x0C1ACFFA, "movs", 0x13),
          (0x0C1ACFFC, "bl", 0x0C1AE5C4)))
    print("Separate byte-pattern latch: initial 1, distinct gated AVRCP and wait paths")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
