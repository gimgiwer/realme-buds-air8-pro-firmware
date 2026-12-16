#!/usr/bin/env python3
"""Check AudioFlinger object creation, thread descriptors and operation-name lookup."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, XIP = 0x2C018000, 0x0C018000


def need(test, what):
    if not test:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def run(a, expected):
        ops = expected.split("; ")
        it = md.disasm(d[a-XIP:a-XIP+4*len(ops)], a, count=len(ops))
        for i, op in zip(it, ops, strict=True):
            need(f"{i.mnemonic} {i.op_str}" == op, f"{i.address:#x}: {op}")

    def literal(a, reg, p, value):
        i = next(md.disasm(d[a-XIP:a-XIP+4], a, count=1), None)
        need(i and i.mnemonic == "ldr" and i.reg_name(i.operands[0].reg) == reg, f"load {a:#x}")
        op = i.operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
             and ((a+4) & ~3) + op.mem.disp - XIP == p, f"position {p:#x}")
        need(unpack_from("<I", d, p)[0] == value, f"value {p:#x}")

    def strings(cursor, end, rows):
        for p, label in rows:
            need(p == (cursor+3) & ~3 and not any(d[cursor:p]), "interior alignment")
            cursor = p + len(label) + 1
            need(d[p:cursor] == label + b"\0", f"name at {p:#x}")
        need(cursor == end, f"last terminator at {end-1:#x}")

    mutexes = (
        (0x20B9C4, b"audioflinger_cap_mutex"),
        (0x20B9DC, b"audioflinger_mutex"),
        (0x20B9F0, b"audioflinger_playback_mutex"),
    )
    strings(0x20B9C4, 0x20BA0C, mutexes)
    for n, (p, _) in enumerate(mutexes):
        need(unpack_from("<4I", d, 0x20BA0C+16*n) == (p+FLASH, 11, 0, 0), "mutex attributes")

    # The order in code differs from the order of the mutex records.
    for n, handle, load, handle_word, create, slot in (
        (2, 0x20136D28, 0xC1A4972, 0x18CA80, 0xC1A4A12, 0x18CAA4),
        (0, 0x20136D20, 0xC1A497A, 0x18CA84, 0xC1A4A22, 0x18CAA8),
        (1, 0x20136D24, 0xC1A4982, 0x18CA88, 0xC1A4A08, 0x18CAA0),
    ):
        literal(load, "r4", handle_word, handle)
        run(load+2, f"ldr r3, [r4]; cmp r3, #0; beq #{create:#x}")
        literal(create, "r0", slot, FLASH+0x20BA0C+16*n)
        run(create+2, "bl #0xc1acce8; str r0, [r4]")
    literal(0xC1A4A1A, "r4", 0x18CA84, 0x20136D20)
    run(0xC1A4A1C, "ldr r3, [r4]; cmp r3, #0; bne #0xc1a4982")
    run(0xC1A4A2A, "b #0xc1a4982")
    run(0xC1A4A10, "b #0xc1a498a")
    run(0xC1A498C, "mov.w r1, #-1; ldr r0, [r4]; bl #0xc1acb04")
    run(0xC1ACCE8, "cbz r0, #0xc1accee; b.w #0xc1acae0")
    run(0xC1ACC3C, "mov r2, r0; cbz r0, #0xc1acc48; ldr r0, [r2], #4; b.w #0xc1aee1c")

    for p, entry, name, stack, priority, site, word, handle_load, handle_word, handle in (
        (0x20BA64, 0xC1A5AE5, 0x1A5858, 0x20139570, 48, 0xC1A4A2E, 0x18CAAC,
         0xC1A49E6, 0x18CA98, 0x20136D1C),
        (0x20BA3C, 0xC1A5B25, 0x1A5844, 0x20136D70, 40, 0xC1A4A52, 0x18CAB4,
         0xC1A49EC, 0x18CA9C, 0x20136D18),
    ):
        need(unpack_from("<10I", d, p) == (entry, name+FLASH, 0, 0, 0, stack, 0x2800,
                                            priority, 1, 0), f"thread record {p:#x}")
        literal(site, "r0", word, FLASH+p)
        literal(handle_load, "r5", handle_word, handle)
        run(site+2, "bl #0xc1acc3c; str r0, [r5]")
    run(0xC1A49E8, "ldr r6, [r5]; cbz r6, #0xc1a4a2c")
    run(0xC1A49EE, "ldr r6, [r5]; cmp r6, #0; beq #0xc1a4a50")
    literal(0xC1A4A40, "r5", 0x18CA9C, 0x20136D18)
    run(0xC1A4A4A, "ldr r6, [r5]; cmp r6, #0; bne #0xc1a49f4")
    run(0xC1A49F4, "ldr r0, [r4]; bl #0xc1acb28")
    run(0xC1A4A66, "ldr r0, [r4]; bl #0xc1acb28")

    # Six diagnostic names, not an array of six callable handlers.
    labels = ((0x1A58A4, b"[OPEN]"), (0x1A58AC, b"[CLOSE]"), (0x1A58B4, b"[SETUP]"),
              (0x1A58BC, b"[RESTART]"), (0x1A58C8, b"[CLOSEALL]"), (0x1A58D4, b"[CLOSEMEDIA]"))
    strings(0x1A58A4, 0x1A58E1, labels)
    need(unpack_from("<6I", d, 0x20BA8C) == tuple(FLASH+p for p, _ in labels), "name lookup")
    run(0xC1A8120, "cmp r0, #5; itte ls; ldrls r3, [pc, #8]; ldrls.w r0, [r3, r0, lsl #2]; "
                   "ldrhi r0, [pc, #8]; bx lr")
    literal(0xC1A8124, "r3", 0x190130, FLASH+0x20BA8C)
    literal(0xC1A812A, "r0", 0x190134, FLASH+0x1AC51C)
    need(d[0x1AC51C:0x1AC522] == b"[N/A]\0", "previously indexed fallback")
    run(0xC0FF6D0, "mov r0, r4; bl #0xc1a8120; ldr r1, [pc, #0x24]; ldrb r1, [r1]; "
                   "cbz r1, #0xc0ff6f6; movs r3, #1; orr.w r4, r4, r5, lsl #16; add r0, sp, #4")
    run(0xC0FF6F6, "mov.w r0, #-1; b #0xc0ff6f2")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("AudioFlinger: three mutexes, two threads, six operation names and their direct readers")
