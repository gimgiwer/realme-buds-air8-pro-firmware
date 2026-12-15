#!/usr/bin/env python3
"""Read-only checks of the 1.1.0.90 prompt queue, dispatch and map selector."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"


def verify(data):
    def check(test, note):
        if not test:
            raise ValueError(f"Evidence mismatch: {note}")

    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        pos = (addr & 0x1FFFFFFF) - 0x0C018000
        check(0 <= pos < len(data), hex(addr))
        return pos

    def words(addr, n=1):
        return unpack_from(f"<{n}I", data, off(addr))

    def string(addr):
        p = off(addr)
        return data[p:data.index(b"\0", p, p+80)].decode("ascii")

    def ins(addr, name, value=None):
        p = off(addr)
        i = next(md.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == name, f"{name} at {addr:#x}")
        if value is not None:
            op = i.operands[-1]
            if op.type == ARM_OP_IMM:
                actual = op.imm
            elif op.type == ARM_OP_MEM:
                actual = op.mem.disp
            else:
                raise ValueError(f"Unexpected operand at {addr:#x}")
            check(actual == value, f"operand at {addr:#x}")
        return i

    def literal(addr):
        op = ins(addr, "ldr").operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal {addr:#x}")
        return words(((addr+4) & ~3) + op.mem.disp)[0]

    def targets(pc, n):
        ins(pc-4, "tbh")
        return tuple(pc+2*i for i in unpack_from(f"<{n}H", data, off(pc)))

    ins(0x0C0FFAC6, "bl", 0x0C1AC104)
    check(words(literal(0x0C1AC138), 2) == (8, 12), "pool count and size")
    ins(0x0C1AC13A, "bl", 0x0C1ACD2C)
    ins(0x0C1ACD30, "ldrd", 0)
    entry, label = words(literal(0x0C1AC114), 2)
    check(entry == 0x0C1AC1C1 and string(label) == "app_prompt_handler", "thread")
    check(literal(0x0C1AC10C) == literal(0x0C1AA8FC) == literal(0x0C1AAE0C)
          == 0x2013C4F8, "common list handle")
    check(literal(0x0C1AC106) == literal(0x0C1AA6EA) == literal(0x0C1AA9C4)
          == 0x2013C580, "common pool handle")
    for addr, op, n in (
        (0x0C1AA8E2, "strb", 6), (0x0C1AA8E8, "str", 8),
        (0x0C1AA93C, "strb", 4), (0x0C1AA940, "strb", 5),
        (0x0C1AA8F0, "movs", 9), (0x0C1AA8FE, "str", 12),
        (0x0C1AA6F8, "str", 0), (0x0C1AA6FA, "str", 4), (0x0C1AA700, "str", 8),
    ):
        ins(addr, op, n)
    check(literal(0x0C1AA8F8) == 0x0C1AB141, "deferred callback")

    # The predicate is passed to the same list search on both insertion paths.
    check(literal(0x0C1AA6DA) == literal(0x0C1AA918) == 0x0C1AA651, "predicate")
    for site in (0x0C1AA6DC, 0x0C1AA91E):
        ins(site, "bl", 0x0C0B3F04)
    ins(0x0C0B3F18, "blx")
    for start, operand, name in ((0x0C1AA650, 2, "ldrb"), (0x0C1AA658, 4, "ldr"),
                                 (0x0C1AA660, 0, "ldrb")):
        ins(start, name, operand)
        ins(start+2, name, operand)
        ins(start+4, "cmp")
        ins(start+6, "bne", 0x0C1AA676)
    ins(0x0C1AA668, "sub", 0x45)
    ins(0x0C1AA66C, "cmp", 1)
    ins(0x0C1AA66E, "ite")
    ins(0x0C1AA670, "movs", 0)
    ins(0x0C1AA672, "movs", 1)
    ins(0x0C1AA676, "movs", 0)
    for site, target, label_at, expected in (
        (0x0C1AA702, 0x0C0B3D50, 0x0C0B3D92, "list_append"),
        (0x0C1AA9E4, 0x0C0B3CFC, 0x0C0B3D3A, "list_prepend"),
        (0x0C1AAF08, 0x0C0B3DA8, 0x0C0B3E08, "list_remove"),
        (0x0C1AA880, 0x0C0B3E18, 0x0C0B3E60, "list_clear"),
    ):
        ins(site, "bl", target)
        check(string(literal(label_at)) == expected, expected)
    check(literal(0x0C1AA8F6) == 0x2013C4F4 and literal(0x0C1AA906) == 0x2013C584,
          "insertion gates")
    ins(0x0C1AA90A, "cbz", 0x0C1AA956)
    ins(0x0C1AA952, "beq", 0x0C1AA90C)
    print("Prompt requests: 8 x 12-byte pool, two insertion paths; repeat exceptions 0x45/0x46")

    # Distinguish the thread signal mask from request types and sound IDs.
    ins(0x0C1AC1E2, "bl", 0x0C1ACC80)
    for a, op, operand in ((0x0C1AC1E8, "cmp", 8), (0x0C1AC1EE, "ands", 1),
                           (0x0C1AC1F4, "ands", 2), (0x0C1AC1FA, "lsls", 29),
                           (0x0C1AC212, "bl", 0x0C1AAE08),
                           (0x0C1AC218, "bl", 0x0C1AA840),
                           (0x0C1AAEEA, "cmp", 9), (0x0C1AAEEC, "bne", 0x0C1AAE76),
                           (0x0C1AAEEE, "ldrd", 4), (0x0C1AAEF4, "ldrb", 2),
                           (0x0C1AAEA0, "cmp", 11), (0x0C1AAEA2, "bhi", 0x0C1AB0C4)):
        ins(a, op, operand)
    ins(0x0C1AAF1A, "bx")
    tbl = targets(0x0C1AAEAA, 12)
    check(tbl == (0x0C1AAFC4, 0x0C1AAF56, 0x0C1AAF84, 0x0C1AAF1C, 0x0C1AAFA4,
                  0x0C1AB002, 0x0C1AB022, 0x0C1AB048, 0x0C1AB076, 0x0C1AB0C4,
                  0x0C1AAFDA, 0x0C1AAFEC), "request-type switch")
    check(string(literal(tbl[9])) == "Invalid prompt req type %d.", "type 9 diagnostic")
    for site, callback, timer in (
        (0x0C1AB0BA, 0x0C1AAB0D, "app_prompt_protector_timer"),
        (0x0C1AB0CE, 0x0C1AA69D, "app_prompt_wait_master_sync_play_req_timer"),
        (0x0C1AAFF8, 0x0C1AA6AD, "app_prompt_wait_slave_play_req_timer"),
    ):
        target, label = words(literal(site), 2)
        check(target == callback and string(label) == timer, timer)
    for site, count in ((0x0C1AAE94, 15000), (0x0C1AAFE2, 3000), (0x0C1AAB40, 15000)):
        ins(site, "movw", count)
        ins(site+4, "b" if site == 0x0C1AAB40 else "bl", 0x0C1AD398)
    for a in (0x0C1AA69E, 0x0C1AA6B4):
        ins(a, "movs", 4)
    print("Dispatch: 12 table slots; special type 9; timer arguments 15,000 and 3,000")

    # The LANGUAGE_SWITCH request alone cannot prove a second voice bank.
    check(string(words(literal(0x0C143134)+8)[0]) == "[LANGUAGE_SWITCH]", "ID 2 label")
    check(literal(0x0C1ABBBC) == literal(0x0C1ABBC8) == literal(0x0C1AB930)
          == literal(0x0C1ABC5E) == 0x2013C4D0, "map selector")
    ins(0x0C1ABBBE, "str", 0)
    ins(0x0C1ABBCA, "ldr", 0)
    for a in (0x0C0FB6F4, 0x0C0FD7A0, 0x0C0FD968):
        ins(a, "ldrsb", 4)
        ins(a+4, "bl", 0x0C1ABBBC)
    ins(0x0C0FB504, "bl", 0x0C1ABBC8)
    ins(0x0C0FB508, "mov")
    ins(0x0C0FB50A, "bl", 0x0C1ABBBC)
    ins(0x0C0FB516, "strb", 4)
    ins(0x0C0FB51E, "movs", 2)
    ins(0x0C0FB520, "bl", 0x0C1AB140)
    ins(0x0C1AB15A, "bl", 0x0C1AAA1C)
    ins(0x0C1AAA30, "cmp", 0x15)
    ins(0x0C1AAA34, "cmp", 0x24)
    ins(0x0C1AAA36, "ble", 0x0C1AAA76)
    ins(0x0C1AAA76, "movs", 0)
    ins(0x0C1AB64C, "cmp", 0x5E)
    check(targets(0x0C1AB654, 95)[2] == 0x0C1AB930, "ID 2 asset switch")
    ins(0x0C1AB936, "bne", 0x0C1ABB32)
    check(literal(0x0C1AB93A) == 0x2C2333A8, "ID 2 pointer")
    ins(0x0C1AB93C, "b", 0x0C1AB716)
    ins(0x0C1AB720, "str", 0)
    ins(0x0C1ABC68, "bne", 0x0C1AC014)
    check(string(literal(0x0C1ABB32)) == string(literal(0x0C1AC014))
          == "media map invalide", "map diagnostic")
    print("Map selector: ID 2 has a label but selects a zero-length span on the traced branch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
