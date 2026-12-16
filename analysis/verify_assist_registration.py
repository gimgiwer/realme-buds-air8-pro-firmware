#!/usr/bin/env python3
"""Check the eight local ANC-assist joins and enumerate synthetic mask aliases."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

XIP, FLASH = 0x0C018000, 0x2C018000
INIT, RAM = 0x23E104, 0x200C8180
# Registration order. Each row gives the initializer, pair file offset, name
# offset, saved handle, three even code addresses, and local setup return.
ROWS = (
    ("anc", 0x7198, 0x240818, 0x1A18E4, 0x200F103C, 0x6F60, 0x6DD4, 0x6FF0, 7),
    ("kws", 0x7D08, 0x242244, 0x1A86FC, 0x200F6CBC, 0x7CF8, 0x7CF0, 0x7C94, 4),
    ("custom_leak_detect", 0x7F34, 0x24225C, 0x1A8710, 0x200F6CCC, 0x7DBC, 0x7DB4, 0x7DE0, 0x80002),
    ("fir_anc_open_leak", 0x7B14, 0x241C40, 0x1A86D4, 0x200F6CA8, 0x7AE0, 0x7AD8, 0x7AF0, 1),
    ("fir_lms", 0x79E4, 0x241C38, 0x1A86CC, 0x200F104C, 0x727C, 0x7274, 0x744C, 0xC0007),
    ("noise_adapt_anc", 0x7BBC, 0x241C48, 0x1A86E8, 0x200F6CAC, 0x7BAC, 0x7B44, 0x7B4C, 1),
    ("pnc_adapt_anc", 0x7D84, 0x24224C, 0x1A8700, 0x200F6CC8, 0x7D70, 0x7D68, 0x7D64, 0x80007),
    ("wd", 0x7C64, 0x24223C, 0x1A86F8, 0x200F6CB4, 0x7C04, 0x7BEC, 0x7C28, 0x80002),
)
PAGE = 0x0C0F0000


def need(test, label):
    if not test:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def insn(a, op, args=None):
        ins = next(md.disasm(d[a-XIP:a-XIP+4], a, 1), None)
        need(ins and ins.mnemonic.removesuffix(".w") == op, f"{a:#x}: {op}")
        if args is not None:
            need(ins.op_str == args, f"{a:#x}: {op} {args}, got {ins.op_str}")
        return ins

    def call(a, target):
        need(insn(a, "bl").operands[0].imm == target, f"call at {a:#x}")

    def literal(a, reg, value):
        ins = insn(a, "ldr")
        op = ins.operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal {a:#x}")
        need(ins.reg_name(ins.operands[0].reg) == reg, f"destination {a:#x}")
        off = ((a+4) & ~3) + op.mem.disp - XIP
        need(unpack_from("<I", d, off)[0] == value, f"word at {off:#x}")
        return off

    def seq(a, text):
        for chunk in text.split("; "):
            op, _, args = chunk.partition(" ")
            a += insn(a, op, args).size
        return a

    # A running count assigns each first table. The other registrar indexes
    # by the saved handle; this is not a second, independent numbering.
    literal(0x0C0F621E, "r5", 0x200E7200)
    literal(0x0C0F6220, "r4", 0x200E7204)
    seq(0x0C0F6222, "ldr r3, [r5]; str r0, [r4, r3, lsl #3]; add r4, r4, r3, lsl #3; str r2, [r4, #4]; ldr r0, [r1]")
    literal(0x0C0F6230, "r1", 0x200E7178)
    seq(0x0C0F6232, "adds r2, r3, #1; str r0, [r1, r3, lsl #2]; str r2, [r5]; mov r0, r3")
    insn(0x0C0F61F4, "mov", "r1, r0")
    literal(0x0C0F61F6, "r3", 0x200E70F4)
    seq(0x0C0F61F8, "ldr r1, [r1]; ldr r2, [r2, #4]; movs r0, #0; str r2, [r3, r1, lsl #2]")
    call(0x0C0FD78E, 0x0C0F7D38)
    call(0x0C0FD95A, 0x0C0F7D38)
    call(0x0C0F6DAA, 0x0C0F7D08)
    output = []
    for idx, (name, entry, pair, label, slot, setup, rate, frame, mask) in enumerate(ROWS):
        a = PAGE + entry
        call(0x0C0F7D3A + idx*4, 0x0C0F6DA8 if name == "kws" else a)
        need(d[label:label+len(name)+1] == name.encode()+b"\0", name)
        if name == "anc":
            literal(a+2, "r2", 0x200F1040)
            literal(a+8, "r3", 0x200F0F4C)
            literal(a+10, "r1", 0x200CBCCC)
            seq(a+12, "mov r0, r4; strd r1, r3, [r2]; mov r1, r5")
            start, first = a+4, a+20
        else:
            seq(a+6, "mov r1, r5; movs r2, #0; mov r0, r4")
            start, first = a+2, a+12
        literal(start, "r5", RAM+pair-INIT)
        literal(start+2, "r4", FLASH+label)
        call(first, 0x0C0F621C)
        insn(first+4, "mov", "r3, r0")
        literal(first+6, "r0", slot)
        seq(first+8, "mov r2, r5; mov r1, r4; str r3, [r0]")
        call(first+14, 0x0C0F61F4)
        one, two = (x-FLASH for x in unpack_from("<II", d, pair))
        values = tuple(unpack_from("<I", d, v)[0] for v in (one, two+16, two+28))
        need(values == tuple(PAGE+x+1 for x in (setup, rate, frame)), name+" method pointers")
        hz = 32000 if name == "fir_lms" else 16000
        insn(PAGE+rate, "mov", f"r0, #{hz:#x}")
        insn(PAGE+rate+4, "bx", "lr")
        output.append((name, slot, one, two, hz, mask))

    # Check each type of return: a literal, a constant or a copied register.
    for a, val in ((0x7294, 0xC0007), (0x7C1E, 0x80002), (0x7D7C, 0x80007), (0x7DD6, 0x80002)):
        literal(PAGE+a, "r0", val)
        insn(PAGE+a+2, "pop", "{r3, pc}")
    seq(0x0C0F7D04, "movs r0, #4; pop {r3, pc}")
    for a in (0x0C0F7AE6, 0x0C0F7BB2):
        insn(a, "movs", "r3, #1")
        insn(a+2, "str", "r3, [r0, #0x5c]" if a == 0x0C0F7AE6 else "r3, [r0, #0x20]")
        seq(a+4, "mov r0, r3; pop {r3, pc}")
    insn(0x0C0F6F74, "movs", "r0, #7")
    need(all(i.mnemonic in ("str", "strd") for i in md.disasm(d[0x0DEF76:0x0DEFA0], 0x0C0F6F76)), "ANC setup stores")
    insn(0x0C0F6FA0, "pop", "{r3, pc}")

    # The OR reduction and the in-place setup writes have different semantics.
    seq(0x0C0F55C8, "movs r4, #0; movs r6, #1; mov r5, r0; mov r7, r4")
    literal(0x0C0F55D0, "r8", 0x200E7178)
    seq(0x0C0F55D4, "lsl r3, r6, r4; tst r3, r5; beq #0xc0f55ea; ldr r3, [r8, r4, lsl #2]; cbz r3, #0xc0f55ea; ldr r3, [r3]; cbz r3, #0xc0f55ea; blx r3; orrs r7, r0")
    seq(0x0C0F55EA, "adds r4, #1; cmp r4, #0x20; bne #0xc0f55d4; ubfx r0, r7, #0, #0x14")
    for a in (0x0C0F7DBE, 0x0C0F7C06):
        call(a, 0x0C0F70E8)
    literal(0x0C0F70F6, "r0", 0x200CBCCC)
    seq(0x0C0F7DC2, "movs r2, #1; mov r3, r0; movs r1, #0; str r2, [r3, #0x2c]; str r1, [r3, #0x260]; str r1, [r3, #0x2bc]; str r2, [r3, #0x2f8]")
    seq(0x0C0F7C0A, "movs r1, #1; mov r3, r0; movs r2, #0; str r1, [r3, #0x2c]; str r2, [r3, #0x260]; str r1, [r3, #0x2bc]; str r2, [r3, #0x2f8]")
    for a, hz in ((0x0C0F645A, 32000), (0x0C0F64D6, 16000)):
        insn(a, "ldr", "r2, [r3, #0x1c]")
        insn(a+4, "ldr", "r3, [r3, #0x10]")
        insn(a+8, "blx", "r3")
        insn(a+10, "cmp", f"r0, #{hz:#x}")
        seq(a+20, "ldr r3, [r3, #0x1c]; blx r3")
    call(0x0C0F7866, 0x0C0E43D8)
    for a in (0x0C0E24C4, 0x0C0E2674, 0x0C0E33AE, 0x0C0E3548, 0x0C0F6FA6, 0x0C0F74C6, 0x0C0F7B04, 0x0C1B4D1A, 0x0C1B4D24):
        call(a, 0x0C1B60C0)
    return output


def subsets(rows):
    counts = Counter()
    for selection in range(1 << len(rows)):
        mask = 0
        for bit, row in enumerate(rows):
            if selection & (1 << bit):
                mask |= row[-1]
        counts[mask & 0xFFFFF] += 1
    need(counts == {0: 1, 1: 3, 4: 1, 5: 3, 7: 8, 0x80002: 3, 0x80003: 9,
                    0x80006: 3, 0x80007: 97, 0xC0007: 128}, "synthetic mask counts")
    return counts


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--matrix", action="store_true", help="show table offsets and synthetic subset counts")
    args = parser.parse_args()
    try:
        rows = verify(args.image.read_bytes())
        counts = subsets(rows)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.matrix:
        print("relative_slot name saved_handle first_file second_file rate_hz low20")
        for idx, (name, slot, one, two, hz, mask) in enumerate(rows):
            print(idx, name, hex(slot), hex(one), hex(two), hz, hex(mask))
        print("synthetic_subsets", " ".join(f"{key:#x}:{n}" for key, n in sorted(counts.items())))
    print("Verified 8 registrations, 24 method pointers, 256 synthetic subsets and 10 masks.")


if __name__ == "__main__":
    main()
