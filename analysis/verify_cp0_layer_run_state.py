#!/usr/bin/env python3
"""Check CP0 layer scheduling and graph-local marker updates, without running a graph."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP = 0x00200000 - 0x01D128
FLASH = 0x2C018000
XIP = 0x0C018000
# In file order. Each witness is a literal word and one load of that word.
NAMES = (
    (b"enn_create", (0x025400, 0x2082BC)),
    (b"init_graph", (0x025860, 0x2086AC)),
    (b"init_tensor", (0x02586C, 0x208712)),
    (b"init_layer", (0x025858, 0x208588)),
    (b"load_input", (0x025A44, 0x2088EA)),
    (b"run_graph", (0x025A3C, 0x208760)),
    (b"get_graph_input_attr", (0x025A84, 0x20894E)),
    (b"clr_graph_input_state", (0x025B28, 0x2089D0)),
    (b"set_graph_input_ptr", (0x025B58, 0x208A24)),
    (b"get_graph_output_ptr", (0x025B8C, 0x208A58)),
    (b"get_graph_output_attr", (0x025BC0, 0x208A8A)),
    (b"enn_registry_register", (0x0F0CE4, 0xC108C64), (0x0F0E9C, 0xC108E2C)),
    (b"enn_registry_init_layer", (0x0F0D6C, 0xC108D4A)),
)


def need(test, what):
    if not test:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def ins(a, base=CP):
        i = next(md.disasm(d[a-base:a-base+4], a, count=1), None)
        need(i is not None, f"decode {a:#x}")
        return i

    def run(a, expected):
        for op in expected.split("; "):
            i = ins(a)
            need(f"{i.mnemonic} {i.op_str}" == op, f"{a:#x}: {op}")
            a += i.size

    def literal(a, reg, p, value):
        base = XIP if a >= XIP else CP
        i = ins(a, base)
        operand = i.operands[1]
        need(i.mnemonic == "ldr" and i.reg_name(i.operands[0].reg) == reg
             and operand.type == ARM_OP_MEM and operand.mem.base == ARM_REG_PC, f"load {a:#x}")
        need(((a+4) & ~3) + operand.mem.disp - base == p, f"literal offset {p:#x}")
        need(unpack_from("<I", d, p)[0] == value, f"literal value {p:#x}")

    cursor = 0x207174
    for name, *witnesses in NAMES:
        p = (cursor+3) & ~3
        need(not any(d[cursor:p]), "interior alignment")
        cursor = p + len(name) + 1
        need(d[p:cursor] == name + b"\0", f"label {p:#x}")
        for off, site in witnesses:
            literal(site, "r1", off, FLASH+p)
    need(cursor == 0x207260, "last terminator")
    for address, offset, p, end, text in (
        (0x208762, 0x025A40, 0x1A1EE8, 0x1A1F01, b"ENN: %s, state = 0x%0x!\n"),
        (0x2089D2, 0x025B2C, 0x1A1F28, 0x1A1F47, b"ENN: %s %s run_state is reset!"),
    ):
        literal(address, "r0", offset, FLASH + p)
        need(d[p:end] == text + b"\0", "local state diagnostic")

    # Wrapper counter versus graph state and counter.
    run(0x205A6C, "bl #0x2082e4; cmp r0, #1")
    run(0x2082E4, "mov r3, r0; ldr r0, [r0, #4]; ands r0, r0, #1; bne #0x2082f0; bx lr; "
                  "ldr r2, [r3, #8]; adds r2, #1; add.w r0, r3, #0x10; str r2, [r3, #8]; "
                  "b.w #0x208754")
    run(0x208754, "ldr r2, [r0, #4]; cmp r2, #1; push.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}; "
                  "mov r4, r0; bls #0x208774")
    run(0x208764, "bl #0x2b2a70; ldr r0, [r4, #4]")
    run(0x20876A, "ldr r3, [r4, #8]; adds r3, #1; str r3, [r4, #8]; "
                  "pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}; "
                  "ldr r3, [r0, #0x30]; movs r2, #2; str r2, [r0, #4]; cmp r3, #0; beq #0x208870")

    # Iteration, optional skip, and optional history move before the same callback.
    run(0x208870, "ldr r2, [r4, #0x2c]; cmp r2, #0; beq #0x2088e2; movs r6, #0; mov r8, r6; "
                  "movs r7, #1; b #0x208894; ldr r3, [r5, #0x44]; mov r0, r5; blx r3; "
                  "cbnz r0, #0x2088dc; ldr r2, [r4, #0x2c]; add.w r8, r8, #1; cmp r2, r8; "
                  "add.w r6, r6, #0x48; bls #0x2088e2; ldr r5, [r4, #0x48]; add r5, r6; "
                  "ldrh r3, [r5, #0x10]; cmp r3, #1; bne #0x2088a4; ldr r3, [r5, #8]; "
                  "cmp r3, #0; bne #0x208888")
    run(0x2088A4, "ldrh r3, [r5, #0x12]; ldr r1, [r5, #0x18]; str r7, [r5, #8]; "
                  "add.w r3, r3, r3, lsl #2; lsls r3, r3, #2; subs r3, #0x14; "
                  "adds r2, r1, r3; ldr r2, [r2, #8]; cmp r2, #0; beq #0x20887e; "
                  "ldr r0, [r1, r3]; ldrh r3, [r0, #0xc]; ldrd r0, r1, [r0, #4]; "
                  "lsrs r3, r3, #8; subs r1, r1, r2; mla r1, r3, r1, r0; mul r2, r3, r2; "
                  "bl #0x2b3018; ldr r3, [r5, #0x44]; mov r0, r5; blx r3; cmp r0, #0; "
                  "beq #0x208886; str r0, [r4, #4]; pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}; "
                  "movs r0, #1; str r0, [r4, #4]; b #0x20876a")
    tail = ins(0x002B3018, 0x002B0200 - 0x0020B0)
    need((tail.mnemonic, tail.op_str) == ("b.w", "#0x2bcdec"), "RAM1 overlap move")

    # Separate clear helper: 24-byte descriptor rows, 72-byte live rows.
    run(0x208254, "adds r0, #0x10; b.w #0x208964")
    run(0x208964, "ldr r2, [r0, #0x30]; cmp r2, r1; push.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}; "
                  "mov r6, r1; bls #0x2089f2")
    run(0x208970, "mov fp, r0; ldrd r7, r0, [r0, #0x28]; ldr.w r8, [r7, #0x34]; "
                  "cbz r0, #0x2089ec; mov.w sb, #0; mov r5, r7; ldr r2, [r5, #0x2c]; "
                  "add.w r1, sb, sb, lsl #1; add.w r2, r2, r1, lsl #3; add r5, r2; "
                  "ldrh r1, [r5, #0xe]; cmp r1, #1; beq #0x2089be; add.w sl, sb, sb, lsl #3; "
                  "lsl.w sl, sl, #3")
    run(0x2089AC, "ldrsh.w r2, [r2, r8]; cmp r2, r6; beq #0x2089cc")
    run(0x2089CC, "ldr.w r2, [fp, #0x48]")
    run(0x2089D4, "add r2, sl; movs r3, #0; str r3, [r2, #8]; ldr r2, [r2, #4]; bl #0x2b2a70")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0: layer marker, history move, two run sites, clear helper and 13 labels verified")
