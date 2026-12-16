#!/usr/bin/env python3
"""Verify the ordinary RAM2 playback-EQ lane adapter without running firmware."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, RAM2 = 0x0C018000, 0x002B9B20 - 0x00B5A8


def need(ok, what):
    if not ok:
        raise ValueError(what)


def adapt(samples, processed, counts):
    """Model only complete prepared pairs and a stable state."""
    if counts[0] == counts[1]:
        return len(samples), samples[:], processed[:]
    need(counts == (1, 2) and len(samples) == 2 * len(processed), "fixture layout")
    n = len(processed)
    for j in range(n):
        samples[j] = samples[2*j]
    kept = samples[:n]
    samples[:n] = processed
    for j in range(n - 1, -1, -1):
        word = samples[j]
        samples[2*j + 1] = word
        samples[2*j] = word
    return n, kept, samples


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected, base=XIP):
        off = pc - base
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * len(expected)], pc, count=len(expected)))
        need(got == expected, f"instruction block {pc:#x}")

    def literal(pc, expected, off, value, base=XIP):
        ops(pc, expected, base=base)
        ins = next(cs.disasm(data[pc - base:pc - base + 4], pc, count=1))
        ref = ins.operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - base == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    state = 0x200CE120
    start = 0x23E104 + state - 0x200C8180
    need(start == 0x2440A4 and data[start] == 24, "initialized width byte")
    need(data[start + 8:start + 10] == bytes((2, 2)), "initialized lane bytes")
    need(unpack_from("<I", data, start + 0x10)[0] == 0, "initialized EQ pointer")

    ops(0x0C1A3A30, "mov r5, r3")
    literal(0x0C1A3A32, "ldr r4, [pc, #0xec]", 0x18BB20, state)
    ops(0x0C1A3A34, "movs r3, #0", "mov r6, r1", "mov r7, r2", "strb r5, [r4, #9]")
    ops(0x0C1A3A4E, "strb r6, [r4]", "strb r7, [r4, #8]")
    ops(0x0C1A3ADC, "mov r3, r7")
    ops(0x0C1A3AF0, "bl #0xc0de610", "str r0, [r4, #0x10]")
    ops(0x0C0DE61C, "mov r5, r3")
    ops(0x0C0DE62E, "strd r6, r5, [r4, #0xc]")

    literal(0x002C4390, "ldr r6, [pc, #0x1a0]", 0x015FBC, state, base=RAM2)
    ops(0x002C4394, "ldrb r2, [r6]", "cmp r2, #0x10", "beq.w #0x2c44f6",
        "cmp r2, #0x18", "bne.w #0x2c452a", "lsrs r4, r1, #2", base=RAM2)
    ops(0x002C44F6, "lsrs r4, r1, #1", base=RAM2)
    ops(0x002C4400, "ldrb r2, [r6, #8]", "ldrb r3, [r6, #9]", "cmp r2, r3",
        "beq #0x2c4430", "movw r1, #0x201", "ldrh r0, [r6, #8]", "cmp r0, r1",
        "bne.w #0x2c4522", "ldrb r3, [r6]", "cmp r3, #0x10", "beq #0x2c4496", base=RAM2)
    ops(0x002C441C, "movs r3, #0", "subs r2, r5, #4", "ldr.w r1, [r5, r3, lsl #2]",
        "adds r3, #2", "cmp r3, r4", "str r1, [r2, #4]!", "blo #0x2c4420",
        "asrs r4, r4, #1", base=RAM2)
    ops(0x002C449A, "subs r1, r4, #1", "bic r1, r1, #1", "subs r3, r5, #2", "add r1, r5",
        "rsb.w r0, r5, #4", "ldrsh.w r2, [r0, r3, lsl #1]", "strh r2, [r3, #2]!",
        "cmp r3, r1", "bne #0x2c44a8", "asrs r4, r4, #1", "b #0x2c4430", base=RAM2)
    ops(0x002C443C, "ldr r0, [r6, #0x10]", base=RAM2)
    ops(0x002C4450, "mov r2, r4", "mov r1, r5", "bl #0x2c4850", base=RAM2)

    ops(0x002C4458, "ldrb r2, [r6, #8]", "ldrb r3, [r6, #9]", "cmp r2, r3",
        "beq #0x2c4490", "movw r1, #0x201", "ldrh r0, [r6, #8]", "cmp r0, r1",
        "bne #0x2c4522", "ldrb r3, [r6]", "cmp r3, #0x10", "beq #0x2c44b8", base=RAM2)
    ops(0x002C4470, "subs r2, r4, #1", "lsls r3, r2, #1", "adds r2, #1", "beq #0x2c4490",
        "add.w r4, r5, r4, lsl #2", "adds r1, r5, #4", "ldr r2, [r4, #-0x4]!",
        "str.w r2, [r1, r3, lsl #2]", "str.w r2, [r5, r3, lsl #2]", "subs r3, #2",
        "adds r2, r3, #2", "bne #0x2c447e", base=RAM2)
    ops(0x002C44B8, "subs r3, r4, #1", "lsls r6, r3, #1", "adds r3, #1", "beq #0x2c4490",
        "rsb r3, r4, r4, lsl #30", "rsb.w r1, r5, #6", "rsb.w r0, r5, #4",
        "add.w r4, r5, r4, lsl #1", "add.w r1, r1, r3, lsl #2",
        "add.w r0, r0, r3, lsl #2", "ldrsh r2, [r4, #-0x2]!", "adds r3, r6, r4",
        "cmp r4, r5", "strh.w r2, [r1, r3, lsl #1]", "strh.w r2, [r0, r3, lsl #1]",
        "bne #0x2c44d8", base=RAM2)

    need(adapt([12, 90, -3, 80, 7, 70], [11, -2, 8], (1, 2))
         == (3, [12, -3, 7], [11, 11, -2, -2, 8, 8]), "paired adaptation fixture")
    need(adapt([1, 2, 3, 4], [-1, -2, -3, -4], (2, 2))
         == (4, [1, 2, 3, 4], [-1, -2, -3, -4]), "same-count bypass fixture")
    # Independent addresses from the 16-bit path, with addresses treated as u32.
    base = 0x20000000
    mask = 0xFFFFFFFF
    for n in (2, 3, 4):
        for j in range(n):
            before_store = base - 2 + 2*j
            even_source = (4 - base + 2*before_store) & mask
            read_pointer = 2*j + base
            share = 2*(n - 1) + read_pointer
            rsb_low = (((n << 30) - n) << 2) & mask
            d1 = (6 - base + rsb_low + 2*share) & mask
            d0 = (4 - base + rsb_low + 2*share) & mask
            need((even_source, d0, d1) == (base + 4*j, base + 4*j, base + 4*j + 2),
                 "halfword address simplification")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("RAM2 playback EQ: exact halfword/word lane adaptation and 11 data bytes")


if __name__ == "__main__":
    main()
