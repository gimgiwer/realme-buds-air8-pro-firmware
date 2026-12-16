#!/usr/bin/env python3
"""Check local MCPP mutex slots and the separate command setup."""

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
    (0x0C10FA98, 0x0C10FAB6),
    (0x0C11021C, 0x0C11025E),
    (0x0C110444, 0x0C110470),
    (0x0C110480, 0x0C11048E),
    (0x0C110490, 0x0C1104BE),
    (0x0C1ACCE8, 0x0C1ACCFE),
    (0x0C1B60C0, 0x0C1B60CA),
    (0x0C0FD7B6, 0x0C0FD7BA),
    (0x0C0FD97A, 0x0C0FD97E),
    (0x0C10FBA4, 0x0C10FBA8),
]
EXPECTED = """
0c10fa98 push {r4, lr}
0c10fa9a ldr r4, [pc, #0x1c]
0c10fa9c ldr r3, [r4]
0c10fa9e cbz r3, #0xc10faa2
0c10faa0 pop {r4, pc}
0c10faa2 ldr r0, [pc, #0x18]
0c10faa4 bl #0xc1acae0
0c10faa8 str r0, [r4]
0c10faaa cmp r0, #0
0c10faac bne #0xc10faa0
0c10faae ldr r1, [pc, #0x10]
0c10fab0 ldr r0, [pc, #0x10]
0c10fab2 bl #0xc1b60c0
0c11021c push {r4, lr}
0c11021e ldr r4, [pc, #0x40]
0c110220 ldr r1, [r4]
0c110222 cbz r1, #0xc110238
0c110224 ldr r4, [pc, #0x3c]
0c110226 ldr r3, [r4]
0c110228 cbz r3, #0xc11024a
0c11022a ldr r3, [pc, #0x3c]
0c11022c ldr r2, [pc, #0x3c]
0c11022e str r2, [r3]
0c110230 bl #0xc10f9cc
0c110234 movs r0, #0
0c110236 pop {r4, pc}
0c110238 ldr r0, [pc, #0x34]
0c11023a bl #0xc1accf0
0c11023e str r0, [r4]
0c110240 cmp r0, #0
0c110242 bne #0xc110224
0c110244 ldr r0, [pc, #0x2c]
0c110246 bl #0xc1b60c0
0c11024a ldr r0, [pc, #0x2c]
0c11024c bl #0xc1acae0
0c110250 str r0, [r4]
0c110252 cmp r0, #0
0c110254 bne #0xc11022a
0c110256 ldr r1, [pc, #0x24]
0c110258 ldr r0, [pc, #0x24]
0c11025a bl #0xc1b60c0
0c110444 push {r4, r5, r6, lr}
0c110446 ldr r4, [pc, #0x28]
0c110448 ldr r6, [pc, #0x28]
0c11044a add.w r5, r4, #0x14
0c11044e ldr r3, [r4], #4
0c110452 cbz r3, #0xc11045a
0c110454 cmp r4, r5
0c110456 bne #0xc11044e
0c110458 pop {r4, r5, r6, pc}
0c11045a mov r0, r6
0c11045c bl #0xc1acae0
0c110460 str r0, [r4, #-0x4]
0c110464 cmp r0, #0
0c110466 bne #0xc110454
0c110468 ldr r1, [pc, #0xc]
0c11046a ldr r0, [pc, #0x10]
0c11046c bl #0xc1b60c0
0c110480 push {r3, lr}
0c110482 bl #0xc110444
0c110486 pop.w {r3, lr}
0c11048a b.w #0xc10fa98
0c110490 push.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c110494 cmp r0, #4
0c110496 mov r4, r0
0c110498 sub sp, #8
0c11049a bhi.w #0xc110612
0c11049e ldr.w sb, [pc, #0x18c]
0c1104a2 ldr r7, [pc, #0x178]
0c1104a4 rsb r5, r4, r4, lsl #3
0c1104a8 mov sl, r1
0c1104aa ldr.w r0, [sb, r0, lsl #2]
0c1104ae mov.w r1, #-1
0c1104b2 bl #0xc1acb04
0c1104b6 lsls r3, r5, #4
0c1104b8 ldrb.w r8, [r7, r3]
0c1104bc lsls r6, r4, #3
0c1acce8 cbz r0, #0xc1accee
0c1accea b.w #0xc1acae0
0c1accee bx lr
0c1accf0 mov r2, r0
0c1accf2 cbz r0, #0xc1accfc
0c1accf4 movw r0, #0xffff
0c1accf8 b.w #0xc1af548
0c1accfc bx lr
0c1b60c0 push {r0}
0c1b60c2 ldr r0, [pc, #8]
0c1b60c4 mov ip, r0
0c1b60c6 pop {r0}
0c1b60c8 bx ip
0c0fd7b6 bl #0xc110480
0c0fd97a bl #0xc110480
0c10fba4 bl #0xc11021c
"""
POOLS = [
    (
        0x0F7AB8,
        (
            0x201039C8,
            0x2C21F534,
            0x2C1B7110,
            0x2C1C1A4C,
        ),
    ),
    (
        0x0F8260,
        (
            0x20103A04,
            0x20103A00,
            0x20103A08,
            0x0C10FFBD,
            0x2C21F554,
            0x2C1C1BC8,
            0x2C21F544,
            0x2C1B7234,
            0x2C1C1A4C,
        ),
    ),
    (
        0x0F8470,
        (
            0x20103A0C,
            0x2C21F564,
            0x2C1B7270,
            0x2C1C1A4C,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def initialize(mask, addresses):
    """Model successful creation for empty handle slots only."""
    slots = [100 + i if mask & (1 << i) else 0 for i in range(len(addresses))]
    calls = []
    for i, addr in enumerate(addresses):
        if not slots[i]:
            calls.append(addr)
            slots[i] = 200 + i
    return tuple(slots), tuple(calls)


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
        need(pc == hi, f"last instruction of {lo:#x}")
    need(
        actual == EXPECTED.strip().splitlines(),
        "mutex setup, attr references and audio-user indexing",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    earlier = {0xF861C: 0x20103A20, 0xF862C: 0x20103A0C, 0x19E0CC: 0x002B4A49}
    need(
        words == wanted | earlier and len(wanted) == 17,
        "seventeen literals and three earlier references",
    )
    need(
        {int(row.split()[0], 16) for row in actual if row.endswith(" bl #0xc1b60c0")}
        == {0xC10FAB2, 0xC110246, 0xC11025A, 0xC11046C},
        "four specific terminal exits",
    )
    terminal.verify(d)
    for ptr, rec, offset, label in (
        (0xF7ABC, 0x207534, 0x1A29A8, b"MCPP_CLIENT_MUTEX"),
        (0xF8278, 0x207544, 0x1A29F8, b"MCPP_CMD_MUTEX"),
        (0xF8474, 0x207564, 0x1A2A08, b"APP_MCPP_MUTEX"),
    ):
        need(
            words[ptr] == FLASH + rec and unpack_from("<4I", d, rec) == (FLASH + offset, 11, 0, 0),
            "mutex descriptor",
        )
        need(d[offset : offset + len(label) + 1] == label + b"\0", "exact mutex name")
    need(
        words[0xF8270] == FLASH + 0x207554 and unpack_from("<4I", d, 0x207554) == (0,) * 4,
        "independently referenced semaphore attributes",
    )
    need(
        tuple(words[x] for x in (0xF7AB8, 0xF8260, 0xF8264, 0xF8268))
        == (0x201039C8, 0x20103A04, 0x20103A00, 0x20103A08),
        "separate handle and registration destinations",
    )
    base = words[0xF8470]
    need(
        base == earlier[0xF862C] and base + 20 == earlier[0xF861C],
        "five handles before audio slots",
    )
    app = tuple(range(base, base + 20, 4))
    need(
        app[2] == 0x20103A14 and base + 20 + 112 * 2 == 0x20103B00,
        "handle and local record of user 2",
    )
    first = (*app, words[0xF7AB8])
    second = (words[0xF8260], words[0xF8264])
    need(len(set(first + second)) == 8, "distinct destinations")
    for addresses in (first, second):
        for mask in range(1 << len(addresses)):
            after, calls = initialize(mask, addresses)
            need(len(calls) == len(addresses) - mask.bit_count(), "no duplicate create")
            for i, ptr in enumerate(addresses):
                saved = bool(mask & (1 << i))
                need(
                    after[i] == (100 if saved else 200) + i and (ptr in calls) != saved,
                    "reuse or populate",
                )
    need(initialize(0, first)[1] == app + (0x201039C8,), "five application slots before client")
    need(initialize(0, second)[1] == (0x20103A04, 0x20103A00), "semaphore before command mutex")
    print(
        "MCPP: five application handles and one client mutex; separate semaphore and command mutex; 68 local occupancy masks, 180 data bytes"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
