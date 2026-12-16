#!/usr/bin/env python3
"""Check the ordinary CP0 CONV1 activation handoff and companion name pools."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP = 0x00200000 - 0x01D128
FLASH = 0x2C018000
# Each row pins a branch-local label, format, and (except for the resolver) status.
LABELS = (
    (0x208EF2, 0x026028, 0x207118, b"afun_softmax", 0x1A1C80),
    (0x208F94, 0x0260C8, 0x207128, b"afun_qcvt", 0x1A1CB4),
    (0x208FC4, 0x0260F8, 0x207134, b"afun_relu", 0x1A1CCC),
    (0x209010, 0x026144, 0x207140, b"afun_prelu", 0x1A1CE8),
    (0x209034, 0x026194, 0x20714C, b"afun_tanh", 0x1A1CE8),
    (0x209084, 0x0261E4, 0x207158, b"afun_sigm", 0x1A1CE8),
    (0x2090E2, 0x026234, 0x207164, b"enn_get_afun", 0x1A1D00),
)
# Selector -> return site, pointer word and normalized entry.
METHODS = {
    1: (0x209102, 0x026250, 0x208F0C),
    4: (0x2090EE, 0x02623C, 0x209078),
    5: (0x2090F2, 0x026240, 0x209028),
    6: (0x2090F6, 0x026244, 0x208FAC),
    7: (0x2090FA, 0x026248, 0x208FDC),
    8: (0x2090FE, 0x02624C, 0x208EEC),
    9: (0x2090DC, 0x026230, 0x208EF0),
}


def need(test, message):
    if not test:
        raise ValueError(f"Mismatch: {message}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def ins(a):
        i = next(md.disasm(d[a-CP:a-CP+4], a, count=1), None)
        need(i is not None, f"decode {a:#x}")
        return i

    def run(a, expected):
        for op in expected.split("; "):
            i = ins(a)
            need(f"{i.mnemonic} {i.op_str}" == op, f"{a:#x}: {op}")
            a += i.size

    def word(a, reg, p, value):
        i = ins(a)
        operand = i.operands[1]
        need(i.mnemonic == "ldr" and i.reg_name(i.operands[0].reg) == reg
             and operand.type == ARM_OP_MEM and operand.mem.base == ARM_REG_PC, f"load {a:#x}")
        need(((a+4) & ~3) + operand.mem.disp - CP == p, f"literal offset {p:#x}")
        need(unpack_from("<I", d, p)[0] == value, f"literal value {p:#x}")

    # The upper halfword of a stored word becomes the selector at instance+0xe.
    run(0x208536, "ldr r0, [r1, #8]")
    run(0x208544, "strd r0, r6, [r5, #0xc]")
    for i in md.disasm(d[0x208538-CP:0x20856E-CP], 0x208538):
        need("r0" not in [i.reg_name(r) for r in i.regs_access()[1]], "selector preserved")
    run(0x20856E, "lsrs r0, r0, #0x10; bl #0x2090c8; mov r1, r5; str r0, [r5, #0x40]")
    run(0x2090CA, "cmp r0, #9; bhi #0x2090e0; tbb [pc, r0]")
    table = 0x2090D2 - CP
    for selector, (leaf, offset, target) in METHODS.items():
        need(0x2090D2 + 2*d[table + selector] == leaf, f"selector {selector}")
        word(leaf, "r0", offset, target | 1)
        run(leaf + 2, "pop {r3, pc}")
    need([0x2090D2 + 2*d[table+k] for k in (0, 2, 3)] == [0x2090EA, 0x2090E0, 0x2090E0],
         "three non-method entries")
    run(0x2090EA, "movs r0, #0; pop {r3, pc}")

    cursor = 0x207118
    for site, pool, p, name, fmt in LABELS:
        need(p == (cursor+3) & ~3 and not any(d[cursor:p]), "interior alignment")
        cursor = p + len(name) + 1
        need(d[p:cursor] == name + b"\0", f"label {p:#x}")
        word(site, "r1", pool, FLASH+p)
        word(site+2, "r0", pool+4, FLASH+fmt)
        run(site+4, "bl #0x2b2a70")
        if site != 0x2090E2:
            word(site+8, "r0", pool+8, 0x80000010)
    need(cursor == 0x207171, "last terminator")

    # Three ordinary post-convolution routes, each returning its own zero.
    run(0x208D20, "mov r4, r0")
    run(0x208DCE, "bl #0x2015f0; ldrh r1, [r4, #0xe]; cbz r1, #0x208e2e")
    run(0x208DE4, "movw r0, #0x403; str r0, [sp, #0x2c]")
    run(0x208E08, "ldr r3, [r4, #0x28]; str r3, [sp, #0x24]; mul r5, r6, r5")
    run(0x208E14, "str r5, [sp, #0x28]; cmp r1, #7; str r5, [sp, #0x34]; "
                  "strh.w r3, [sp, #0x3a]; ldr r5, [r4, #0x40]; beq #0x208e9c; "
                  "cmp r1, #9; beq #0x208eca; movs r2, #0; add r1, sp, #0x30; "
                  "add r0, sp, #0x24; blx r5; movs r0, #0")
    run(0x208E9C, "ldr r3, [r4, #0x1c]; strh.w r6, [sp, #0x3c]; ldrh.w r1, [r3, #0x4c]; "
                  "ldrh.w r2, [r3, #0x50]; ldr r3, [r3, #0x44]; str r3, [sp, #0x44]; "
                  "strh.w r1, [sp, #0x3e]; strh.w r2, [sp, #0x40]; add r1, sp, #0x30; "
                  "add r2, sp, #0x3c; add r0, sp, #0x24; blx r5; movs r0, #0")
    run(0x208ECA, "ldr r3, [r7, #0x1c]; ldrh r1, [r3]; strh.w r1, [sp, #0x3c]; "
                  "ldrh r3, [r3, #2]; strh.w r3, [sp, #0x3e]; add r2, sp, #0x3c; "
                  "add r1, sp, #0x30; add r0, sp, #0x24; blx r5; movs r0, #0")
    run(0x208FAC, "ldrh r2, [r0, #8]; push {r3, lr}; movw r3, #0x403; cmp r2, r3; "
                  "beq #0x208fc0; ldrh r3, [r1, #8]; cmp.w r3, #0x200; "
                  "bne #0x208fc4; movs r0, #0; pop {r3, pc}")
    run(0x208EEC, "movs r0, #0; bx lr")
    run(0x208EF0, "push {r3, lr}")
    run(0x208EFC, "pop {r3, pc}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("CP0: seven method pointers, three CONV1 call sites and 181 literal/name bytes verified")
