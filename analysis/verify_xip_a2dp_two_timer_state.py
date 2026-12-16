#!/usr/bin/env python3
"""Check independent 10000-tick audio counter and playback holdoff timers."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_cp0_tail as terminal
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C1010B0, 0x0C1010C6),
    (0x0C101928, 0x0C10193C),
    (0x0C101E72, 0x0C101E8A),
    (0x0C101F38, 0x0C101F54),
    (0x0C101F98, 0x0C101FA6),
    (0x0C10276C, 0x0C1027B6),
    (0x0C102BCC, 0x0C102C0C),
    (0x0C1ACCD8, 0x0C1ACCE6),
]
EXPECTED = """
0c1010b0 vldr d7, [pc, #0x14]
0c1010b4 ldr r2, [pc, #0x18]
0c1010b6 ldr r3, [pc, #0x1c]
0c1010b8 movw r1, #0x2710
0c1010bc ldr r0, [r2]
0c1010be vstr d7, [r3]
0c1010c2 b.w #0xc1ad398
0c101928 ldr r2, [pc, #0x154]
0c10192a ldr.w sl, [pc, #0x164]
0c10192e ldr r3, [r2]
0c101930 adds r3, r3, r6
0c101932 str r3, [r2]
0c101934 ldr r3, [r2, #4]
0c101936 adc r3, r3, #0
0c10193a str r3, [r2, #4]
0c101e72 ldr r3, [pc, #0xb4]
0c101e74 ldr r4, [pc, #0xb4]
0c101e76 ldr r0, [r3]
0c101e78 bl #0xc1ad3bc
0c101e7c vldr d7, [pc, #0xa0]
0c101e80 ldr r3, [pc, #0xac]
0c101e82 ldr.w r0, [r4, #0xbc]
0c101e86 vstr d7, [r3]
0c101f38 push {r4, lr}
0c101f3a ldr r4, [pc, #0x74]
0c101f3c ldr r0, [r4]
0c101f3e cbz r0, #0xc101f98
0c101f40 vldr d7, [pc, #0x64]
0c101f44 ldr r3, [pc, #0x6c]
0c101f46 ldr r4, [pc, #0x70]
0c101f48 movw r1, #0x2710
0c101f4c vstr d7, [r3]
0c101f50 bl #0xc1ad398
0c101f98 mov r2, r0
0c101f9a mov r1, r0
0c101f9c ldr r0, [pc, #0x1c]
0c101f9e bl #0xc1accd8
0c101fa2 str r0, [r4]
0c101fa4 b #0xc101f40
0c10276c movs r1, #0
0c10276e mov.w ip, #0x3f800000
0c102772 push {r3, lr}
0c102774 ldr r3, [pc, #0x40]
0c102776 ldr r2, [pc, #0x44]
0c102778 ldrh.w lr, [r3, #0x1c]
0c10277c ldr r0, [pc, #0x40]
0c10277e strh.w lr, [r3, #0x1a]
0c102782 str.w ip, [r0]
0c102786 strb r1, [r2]
0c102788 bl #0xc1b5b30
0c10278c cbnz r0, #0xc102790
0c10278e pop {r3, pc}
0c102790 ldr r3, [pc, #0x30]
0c102792 ldrb r2, [r3]
0c102794 cmp r2, #3
0c102796 beq #0xc1027a0
0c102798 movs r2, #3
0c10279a strb r2, [r3]
0c10279c bl #0xc1025d0
0c1027a0 ldr r3, [pc, #0x24]
0c1027a2 ldrb r2, [r3]
0c1027a4 cbz r2, #0xc1027ae
0c1027a6 movs r2, #0
0c1027a8 strb r2, [r3]
0c1027aa bl #0xc1025d0
0c1027ae pop.w {r3, lr}
0c1027b2 b.w #0xc10262c
0c102bcc push {r4, lr}
0c102bce ldr r4, [pc, #0x3c]
0c102bd0 ldr r2, [r4]
0c102bd2 cbz r2, #0xc102bf8
0c102bd4 movs r0, #1
0c102bd6 ldr r3, [pc, #0x38]
0c102bd8 ldr r1, [pc, #0x38]
0c102bda ldrb r2, [r3]
0c102bdc strb r0, [r1]
0c102bde cmp r2, #2
0c102be0 beq #0xc102bea
0c102be2 movs r2, #2
0c102be4 strb r2, [r3]
0c102be6 bl #0xc1025d0
0c102bea ldr r0, [r4]
0c102bec movw r1, #0x2710
0c102bf0 pop.w {r4, lr}
0c102bf4 b.w #0xc1ad398
0c102bf8 mov r1, r2
0c102bfa ldr r0, [pc, #0x1c]
0c102bfc bl #0xc1accd8
0c102c00 str r0, [r4]
0c102c02 cmp r0, #0
0c102c04 bne #0xc102bd4
0c102c06 ldr r0, [pc, #0x14]
0c102c08 bl #0xc1b60c0
0c1accd8 mov r3, r0
0c1accda cbz r0, #0xc1acce4
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
0c1acce4 bx lr
"""
POOLS = [
    (
        0x0E90C8,
        (
            0x00000000,
            0x00000000,
            0x20100400,
            0x20100248,
        ),
    ),
    (0x0E9A80, (0x20100248,)),
    (
        0x0E9F20,
        (
            0x00000000,
            0x00000000,
            0x20100400,
            0x201002D8,
            0x20100248,
        ),
    ),
    (
        0x0E9FA8,
        (
            0x00000000,
            0x00000000,
            0x20100400,
            0x20100248,
            0x201002D8,
            0x2C21E5AC,
        ),
    ),
    (
        0x0EA7B8,
        (
            0x201002D8,
            0x20100250,
            0x200CC398,
            0x200CC39E,
            0x200CC39D,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def accumulate(lo, hi, amount):
    next_low = lo + amount
    return next_low & 0xFFFFFFFF, (hi + (next_low >> 32)) & 0xFFFFFFFF


def restore(saved, gate, state, extra):
    result = [saved, 0x3F800000, 0]
    calls = 0
    if gate:
        if state != 3:
            state = 3
            calls += 1
        if extra:
            extra = 0
            calls += 1
    return (*result, state, extra, calls, bool(gate))


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    actual = []
    words = {}
    for lo, hi in BLOCKS:
        pc = lo
        for item in md.disasm(d[lo - BASE : hi - BASE], lo):
            need(item.address == pc, "linear witness")
            pc += item.size
            actual.append(f"{item.address:08x} {item.mnemonic} {item.op_str}".rstrip())
            for op in item.operands:
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and item.mnemonic != "tbb":
                    offset = ((item.address + 4) & ~3) + op.mem.disp - BASE
                    words[offset] = unpack_from("<I", d, offset)[0]
                    if item.mnemonic == "vldr" and item.op_str.startswith("d7,"):
                        words[offset + 4] = unpack_from("<I", d, offset + 4)[0]
        need(pc == hi, f"last instruction of {lo:#x}")
    need(
        actual == EXPECTED.strip().splitlines(),
        "timer constructors, counter reset, carry and holdoff restore",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    earlier = {
        0xEAC0C: 0x20100404,
        0xEAC10: 0x200CC39E,
        0xEAC14: 0x20100250,
        0xEAC18: 0x2C21E598,
        0xEAC1C: 0x2C1C0D58,
    }
    need(
        words == wanted | earlier | {0xE9A90: 0x201002B4} and len(wanted) == 21,
        "twenty-one newly annotated words, five prior and a separate adjacent load",
    )
    need(
        d[0x19E0C0:0x19E0CA] == bytes.fromhex("01b4 0248 8446 01bc 6047")
        and unpack_from("<I", d, 0x19E0CC)[0] == 0x002B4A49,
        "terminal veneer",
    )
    terminal.verify(d)
    need(
        words[0xEAC18] == FLASH + 0x206598 and words[0xE9FBC] == FLASH + 0x2065AC,
        "distinct descriptor pointers",
    )
    for record, entry, off, name in (
        (0x206598, 0xC10276D, 0x1A1B68, b"APP_POST_CHOPPING_TIMER"),
        (0x2065AC, 0xC1010B1, 0x1A1B80, b"A2DP_AUDIO_THROUGHPUT_CHECKER"),
    ):
        need(unpack_from("<5I", d, record) == (entry, FLASH + off, 0, 0, 0), "timer descriptor")
        need(d[off : off + len(name) + 1] == name + b"\0", "timer name")
    need(
        words[0xE90D0] == words[0xE9F28] == words[0xE9FB0] == 0x20100400
        and words[0xEAC0C] == 0x20100404,
        "separate handles",
    )
    need(
        words[0xE90D4] == words[0xE9A80] == words[0xE9F30] == words[0xE9FB4] == 0x20100248,
        "common two-word counter",
    )
    need(
        all(words[base] == words[base + 4] == 0 for base in (0xE90C8, 0xE9F20, 0xE9FA8)),
        "three whole double-register resets",
    )
    need(
        words[0xEA7BC] == words[0xEAC14] == words[0xE90D4] + 8,
        "holdoff marker is not a counter byte",
    )
    need(words[0xEA7B8] == words[0xE9F2C] == words[0xE9FB8] == 0x201002D8, "shared context")
    need(
        words[0xEA7C4] == words[0xEAC10] == 0x200CC39E and words[0xEA7C8] == 0x200CC39D,
        "state and adjacent flag",
    )
    need(
        accumulate(0xFFFFFFFE, 2, 5) == (3, 3) and accumulate(17, 2, 5) == (22, 2),
        "low-word carry only",
    )
    for gate in (0, 1):
        for state in (2, 3):
            for extra in (0, 1):
                row = restore(77, gate, state, extra)
                need(row[:3] == (77, 0x3F800000, 0), "unconditional copy, unity and marker clear")
                if not gate:
                    need(row[3:] == (state, extra, 0, False), "optional work skipped")
                else:
                    need(
                        row[3:] == (3, 0, int(state != 3) + extra, True),
                        "up to two local update calls",
                    )
    print(
        "Distinct audio timers: 10000 ticks each, 64-bit counter reset versus playback holdoff, eight restore combinations"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
