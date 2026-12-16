#!/usr/bin/env python3
"""Verify the MCU's nominal noise counter and wind-assist disable request."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, DATA_ALIAS = 0x0C018000, 0x2C018000


def need(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d: bytes) -> None:
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(addr: int, mnemonic: str, args: str | int | None):
        p = addr - XIP
        i = next(md.disasm(d[p:p + 4], addr, count=1), None)
        need(i is not None and i.mnemonic == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} target {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    for load, mnemonic, reg, va, value in (
        (0x0C0F61F6, "ldr", "r3", 0x0C0F6204, 0x200E70F4),
        (0x0C0F64A0, "ldr", "r5", 0x0C0F6500, 0x200E70F4),
        (0x0C0F5E54, "ldr", "r6", 0x0C0F603C, 0x200E3888),
        (0x0C0F5E56, "ldr", "r5", 0x0C0F6040, 0x200E7174),
        (0x0C0F5786, "ldr", "r5", 0x0C0F57F0, 0x200E3888),
        (0x0C0F7B4E, "ldr", "r0", 0x0C0F7B98, 0x2C1B98E4),
        (0x0C0F7B62, "vldr", "s14", 0x0C0F7B9C, 0x42C80000),
        (0x0C0F7B74, "ldr", "r3", 0x0C0F7BA0, 0x200F6CB0),
        (0x0C0F7BBE, "ldr", "r5", 0x0C0F7BE0, 0x200CBCC4),
        (0x0C0F7BC0, "ldr", "r4", 0x0C0F7BE4, 0x2C1C06E8),
        (0x0C0F7BCE, "ldr", "r0", 0x0C0F7BE8, 0x200F6CAC),
        (0x0C0F7C2A, "ldr", "r0", 0x0C0F7C54, 0x2C1B98E4),
        (0x0C0F7C40, "ldr", "r3", 0x0C0F7C58, 0x200F6CB4),
        (0x0C0F7C66, "ldr", "r5", 0x0C0F7C88, 0x200CC2B8),
        (0x0C0F7C68, "ldr", "r4", 0x0C0F7C8C, 0x2C1C06F8),
        (0x0C0F7C76, "ldr", "r0", 0x0C0F7C90, 0x200F6CB4),
    ):
        i = ins(load, mnemonic, None)
        dest, ptr = i.operands
        need(i.reg_name(dest.reg) == reg and ptr.type == ARM_OP_MEM and
             ptr.mem.base == ARM_REG_PC and ((load + 4) & ~3) + ptr.mem.disp == va,
             f"{load:#x} literal load")
        need(unpack_from("<I", d, va - XIP)[0] == value, f"{load:#x} literal value")
    for addr, name in ((0x2C1B98E4, b"anc\0"), (0x2C1C06E8, b"noise_adapt_anc\0"), (0x2C1C06F8, b"wd\0")):
        p = addr - DATA_ALIAS
        need(d[p:p + len(name)] == name, f"local name at {addr:#x}")

    # Pair[1] supplies the slot record, whose +0x1c field is a Thumb callback.
    for offset, first, second, callback in (
        (0x241C48, 0x2C21D920, 0x2C21D900, 0x0C0F7B4D),
        (0x24223C, 0x2C21D92C, 0x2C21D938, 0x0C0F7C29),
    ):
        need(unpack_from("<2I", d, offset) == (first, second), f"{offset:#x} selector pair")
        need(unpack_from("<I", d, second + 0x1C - DATA_ALIAS)[0] == callback,
             f"{second:#x} result callback")
    for addr, mnemonic, args in (
        (0x0C0F61F8, "ldr", "r1, [r1]"),
        (0x0C0F61FA, "ldr", "r2, [r2, #4]"),
        (0x0C0F61FE, "str.w", "r2, [r3, r1, lsl #2]"),
        (0x0C0F64EA, "ldr", "r3, [r3, #0x1c]"),
        (0x0C0F64EC, "blx", "r3"),
        (0x0C0F7BD0, "mov", "r2, r5"),
        (0x0C0F7BD6, "bl", 0x0C0F61F4),
        (0x0C0F7C78, "mov", "r2, r5"),
        (0x0C0F7C7E, "bl", 0x0C0F61F4),
        (0x0C0F7B92, "bl", 0x0C1B60C0),
        (0x0C0F7C50, "bl", 0x0C1B60C0),
        (0x0C0F621C, "push", "{r4, r5}"),
        (0x0C0F623A, "mov", "r0, r3"),
        (0x0C0F7BC8, "bl", 0x0C0F621C),
        (0x0C0F7BCC, "mov", "r3, r0"),
        (0x0C0F7BD4, "str", "r3, [r0]"),
        (0x0C0F7C70, "bl", 0x0C0F621C),
        (0x0C0F7C74, "mov", "r3, r0"),
        (0x0C0F7C7C, "str", "r3, [r0]"),
        (0x0C0F7B50, "bl", 0x0C0F61C4),
        (0x0C0F7B54, "ldr", "r3, [r0, #4]"),
        (0x0C0F7B56, "cbz", 0x0C0F7B8E),
        (0x0C0F7B58, "ldr.w", "r2, [r3, #0x84]"),
        (0x0C0F7B5C, "cbz", 0x0C0F7B7C),
        (0x0C0F7B5E, "vldr", "s15, [r3, #0x88]"),
        (0x0C0F7B66, "vmul.f32", "s15, s15, s14"),
        (0x0C0F7B6A, "vcvt.s32.f32", "s15, s15"),
        (0x0C0F7B6E, "vmov", "r3, s15"),
        (0x0C0F7B72, "cmp", "r3, #0x95"),
        (0x0C0F7B76, "bgt", 0x0C0F7B80),
        (0x0C0F7B78, "movs", "r2, #0"),
        (0x0C0F7B7A, "str", "r2, [r3]"),
        (0x0C0F7B7C, "movs", "r0, #0"),
        (0x0C0F7B7E, "pop", "{r3, pc}"),
        (0x0C0F7B80, "ldr", "r2, [r3]"),
        (0x0C0F7B82, "adds", "r2, #1"),
        (0x0C0F7B84, "cmp", "r2, #9"),
        (0x0C0F7B86, "str", "r2, [r3]"),
        (0x0C0F7B88, "bgt", 0x0C0F7B78),
        (0x0C0F7B8A, "movs", "r0, #0"),
        (0x0C0F7B8C, "pop", "{r3, pc}"),
        (0x0C0F7C2C, "bl", 0x0C0F61C4),
        (0x0C0F7C30, "ldr", "r3, [r0, #4]"),
        (0x0C0F7C32, "cbz", 0x0C0F7C4C),
        (0x0C0F7C34, "ldrb.w", "r3, [r3, #0xa4]"),
        (0x0C0F7C38, "cmp", "r3, #1"),
        (0x0C0F7C3A, "beq", 0x0C0F7C40),
        (0x0C0F7C42, "ldr", "r0, [r3]"),
        (0x0C0F7C44, "bl", 0x0C0F63AC),
        (0x0C0F63AE, "mov", "r3, r0"),
        (0x0C0F63B0, "movs", "r4, #0"),
        (0x0C0F63B4, "add", "r0, sp, #4"),
        (0x0C0F63B6, "strd", "r4, r3, [sp, #8]"),
        (0x0C0F63BA, "strd", "r4, r4, [sp, #0x10]"),
        (0x0C0F63BE, "strd", "r4, r4, [sp, #0x18]"),
        (0x0C0F63C2, "str", "r4, [sp, #4]"),
        (0x0C0F63C4, "bl", 0x0C0F5784),
        (0x0C0F5788, "mov", "r4, r0"),
        (0x0C0F5790, "bl", 0x0C1ACE20),
        (0x0C0F57BE, "str.w", "r2, [lr, #0x18]"),
        (0x0C0F57C8, "b.w", 0x0C1ACE5C),
        (0x0C0F5E78, "ldr.w", "r4, [sb]"),
        (0x0C0F5E8C, "cmp", "r4, #2"),
        (0x0C0F5E90, "beq", 0x0C0F5EC2),
        (0x0C0F5E92, "cmp", "r4, #3"),
        (0x0C0F5E94, "bne", 0x0C0F5EB6),
        (0x0C0F5EB6, "cbz", 0x0C0F5EDA),
        (0x0C0F5EDA, "movs", "r4, #1"),
        (0x0C0F5EDC, "ldrd", "sl, r3, [sb, #8]"),
        (0x0C0F5EE0, "ldr", "r1, [r5]"),
        (0x0C0F5EE2, "lsl.w", "r4, r4, sl"),
        (0x0C0F5EE6, "cmp", "r3, #0"),
        (0x0C0F5EE8, "beq", 0x0C0F5FA8),
        (0x0C0F5FA8, "bic.w", "r4, r1, r4"),
        (0x0C0F5FAC, "b", 0x0C0F5EEC),
        (0x0C0F5EEC, "cmp", "r1, r4"),
        (0x0C0F5EEE, "beq", 0x0C0F5EAC),
        (0x0C0F5F86, "str", "r4, [r5]"),
    ):
        ins(addr, mnemonic, args)

    # Synthetic nominal inputs distinguish truncation, skip, and reset.
    def next_count(count: int, gate: bool, metric: float) -> int:
        if not gate:
            return count
        as_f32 = unpack("<f", pack("<f", metric))[0]
        scaled = unpack("<f", pack("<f", as_f32 * 100.0))[0]
        if int(scaled) <= 149:
            return 0
        count += 1
        return 0 if count > 9 else count

    for count, gate, metric, want in (
        (7, False, 0.1, 7), (7, True, 1.495, 0), (8, True, 1.5, 9), (9, True, 1.5, 0),
    ):
        need(next_count(count, gate, metric) == want, f"example eligible flag {gate}, metric {metric}")
    need(0b1101 & ~(1 << 2) == 0b1001, "example mailbox slot disable")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: MCU ANC noise counter, wind byte gate, and local slot-disable request")


if __name__ == "__main__":
    main()
