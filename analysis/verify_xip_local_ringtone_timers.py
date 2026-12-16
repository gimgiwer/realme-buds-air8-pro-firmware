#!/usr/bin/env python3
"""Check three local ring-tone records, eligibility, renewal and cancellation."""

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
    (0x0C14BF40, 0x0C14BF44),
    (0x0C14BF4C, 0x0C14BF58),
    (0x0C14BFB4, 0x0C14BFC0),
    (0x0C14BFD4, 0x0C14BFEA),
    (0x0C14C00C, 0x0C14C014),
    (0x0C14C040, 0x0C14C056),
    (0x0C14C07C, 0x0C14C082),
    (0x0C14C0A8, 0x0C14C0BE),
    (0x0C14C0E0, 0x0C14C0E6),
    (0x0C1A0DD4, 0x0C1A0E9E),
    (0x0C1A2386, 0x0C1A238A),
    (0x0C1A1840, 0x0C1A1844),
    (0x0C1ACCD8, 0x0C1ACCE6),
    (0x0C0B3C3E, 0x0C0B3C42),
    (0x0C0B3E96, 0x0C0B3E9A),
    (0x0C19F1B6, 0x0C19F1BA),
    (0x0C19F1BC, 0x0C19F1C0),
    (0x0C1B60C0, 0x0C1B60CA),
]
EXPECTED = """
0c14bf40 movs r7, #1
0c14bf42 movs r5, #0
0c14bf4c ldr.w r8, [pc, #0x220]
0c14bf50 mov r0, r5
0c14bf52 bl #0xc14e750
0c14bf56 mov r4, r0
0c14bfb4 mov r2, r4
0c14bfb6 cbz r5, #0xc14c02a
0c14bfb8 cmp r5, #1
0c14bfba mov.w r1, #0
0c14bfbe beq #0xc14c094
0c14bfd4 mov r2, r4
0c14bfd6 movs r1, #0
0c14bfd8 str.w r0, [r4, #0xb0]
0c14bfdc mov r0, r8
0c14bfde bl #0xc1accd8
0c14bfe2 mov r2, r4
0c14bfe4 movs r1, #0
0c14bfe6 str.w r0, [r4, #0x144]
0c14c00c cmp r7, #3
0c14c00e str.w r0, [r4, #0x160]
0c14c012 bne #0xc14c07c
0c14c040 mov r2, r4
0c14c042 mov r1, r5
0c14c044 str.w r0, [r4, #0xb0]
0c14c048 ldr r0, [pc, #0xec]
0c14c04a bl #0xc1accd8
0c14c04e mov r2, r4
0c14c050 mov r1, r5
0c14c052 str.w r0, [r4, #0x144]
0c14c07c adds r5, #1
0c14c07e adds r7, #1
0c14c080 b #0xc14bf50
0c14c0a8 mov r2, r4
0c14c0aa movs r1, #0
0c14c0ac str.w r0, [r4, #0xb0]
0c14c0b0 ldr r0, [pc, #0x9c]
0c14c0b2 bl #0xc1accd8
0c14c0b6 mov r2, r4
0c14c0b8 movs r1, #0
0c14c0ba str.w r0, [r4, #0x144]
0c14c0e0 str.w r0, [r4, #0x160]
0c14c0e4 b #0xc14c07c
0c1a0dd4 cbz r0, #0xc1a0dfe
0c1a0dd6 push {r4, lr}
0c1a0dd8 ldrb.w r3, [r0, #0x140]
0c1a0ddc mov r4, r0
0c1a0dde cbnz r3, #0xc1a0de2
0c1a0de0 pop {r4, pc}
0c1a0de2 bl #0xc19fde0
0c1a0de6 ldr.w r0, [r4, #0x144]
0c1a0dea bl #0xc1ad3bc
0c1a0dee ldr.w r0, [r4, #0x144]
0c1a0df2 movw r1, #0x1388
0c1a0df6 pop.w {r4, lr}
0c1a0dfa b.w #0xc1ad398
0c1a0dfe bx lr
0c1a0e00 push {r4, r5, r6, lr}
0c1a0e02 ldrb.w r3, [r0, #0x140]
0c1a0e06 mov r5, r0
0c1a0e08 mov r4, r1
0c1a0e0a cbnz r3, #0xc1a0e2e
0c1a0e0c cbz r4, #0xc1a0e2c
0c1a0e0e movs r4, #0
0c1a0e10 mov r6, r4
0c1a0e12 ldrb r3, [r5, #0xa]
0c1a0e14 cmp r3, r4
0c1a0e16 beq #0xc1a0e26
0c1a0e18 mov r0, r4
0c1a0e1a bl #0xc14e750
0c1a0e1e ldrb.w r2, [r0, #0x140]
0c1a0e22 mov r3, r0
0c1a0e24 cbnz r2, #0xc1a0e4c
0c1a0e26 adds r4, #1
0c1a0e28 cmp r4, #3
0c1a0e2a bne #0xc1a0e12
0c1a0e2c pop {r4, r5, r6, pc}
0c1a0e2e movs r3, #0
0c1a0e30 ldr.w r0, [r0, #0x144]
0c1a0e34 strb.w r3, [r5, #0x140]
0c1a0e38 bl #0xc1ad3bc
0c1a0e3c movs r2, #6
0c1a0e3e movs r1, #5
0c1a0e40 ldrb r0, [r5, #0xa]
0c1a0e42 bl #0xc19ec9c
0c1a0e46 bl #0xc1ac054
0c1a0e4a b #0xc1a0e0c
0c1a0e4c ldr.w r0, [r0, #0x144]
0c1a0e50 strb.w r6, [r3, #0x140]
0c1a0e54 bl #0xc1ad3bc
0c1a0e58 movs r2, #6
0c1a0e5a movs r1, #5
0c1a0e5c ldrb r0, [r5, #0xa]
0c1a0e5e bl #0xc19ec9c
0c1a0e62 bl #0xc1ac054
0c1a0e66 b #0xc1a0e26
0c1a0e68 cbz r0, #0xc1a0e7c
0c1a0e6a push {r4, lr}
0c1a0e6c ldr.w r3, [r0, #0xe8]
0c1a0e70 mov r4, r0
0c1a0e72 and r3, r3, #0xff00ff
0c1a0e76 cmp r3, #1
0c1a0e78 beq #0xc1a0e7e
0c1a0e7a pop {r4, pc}
0c1a0e7c bx lr
0c1a0e7e strb.w r3, [r0, #0x140]
0c1a0e82 bl #0xc19fde0
0c1a0e86 ldr.w r0, [r4, #0x144]
0c1a0e8a bl #0xc1ad3bc
0c1a0e8e ldr.w r0, [r4, #0x144]
0c1a0e92 movw r1, #0x1388
0c1a0e96 pop.w {r4, lr}
0c1a0e9a b.w #0xc1ad398
0c1a2386 bl #0xc1a0e68
0c1a1840 bl #0xc1a0e00
0c1accd8 mov r3, r0
0c1accda cbz r0, #0xc1acce4
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
0c1acce4 bx lr
0c0b3c3e bl #0xc1b60c0
0c0b3e96 bl #0xc1b60c0
0c19f1b6 bl #0xc1b60c0
0c19f1bc bl #0xc1b60c0
0c1b60c0 push {r0}
0c1b60c2 ldr r0, [pc, #8]
0c1b60c4 mov ip, r0
0c1b60c6 pop {r0}
0c1b60c8 bx ip
"""
POOLS = [
    (0x134138, (0x2C221C5C,)),
    (0x134150, (0x2C221C70,)),
    (0x134170, (0x2C221C84,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def actions(event, active, status):
    if event == "start":
        if status & 0x00FF00FF != 1:
            return active, ()
        active = 1
    if not active:
        return active, ()
    return active, ("request", "stop", 5000)


def cancel(mask, own, all_slots):
    stops = []
    for j in [own] + ([i for i in range(3) if i != own] if all_slots else []):
        if mask & (1 << j):
            mask &= ~(1 << j)
            stops.append((j, own))
    return mask, stops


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
        "three constructor sites, timer callback and local controls",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(
        words == wanted | {0x19E0CC: 0x002B4A49} and len(wanted) == 3,
        "three direct descriptor references",
    )
    need(
        {int(row.split()[0], 16) for row in actual if row.endswith(" bl #0xc1b60c0")}
        == {0xC0B3C3E, 0xC0B3E96, 0xC19F1B6, 0xC19F1BC},
        "four specific terminal exits",
    )
    terminal.verify(d)
    pointers = (0x134138, 0x134150, 0x134170)
    names = (0x1A469C, 0x1A45F8, 0x1A4578)
    for i, offset in enumerate(pointers):
        record = words[offset] - FLASH
        need(record == 0x209C5C + 20 * i, "slot and descriptor")
        need(
            unpack_from("<5I", d, record) == (0xC1A0DD5, FLASH + names[i], 0, 0, 0),
            "callback and name",
        )
        name = f"APP_SELF_RING_TONE_PLAY_TIMER{i}".encode("ascii") + b"\0"
        need(len(name) == 31 and d[names[i] : names[i] + 31] == name, "NUL-terminated timer name")
    for test in range(65536):
        field = (test & 255) | ((test >> 8) << 16)
        expected = test == 1
        for outside in (0, 0xFF00FF00):
            for flag in (0, 1):
                active, ops = actions("start", flag, field | outside)
                need(
                    active == (1 if expected else flag) and bool(ops) == expected,
                    "two status bytes",
                )
    need(actions("expire", 0, 1) == (0, ()), "inactive expiry")
    need(
        actions("expire", 1, 0) == (1, ("request", "stop", 5000)),
        "expiry does not repeat the admission check",
    )
    for mask in range(8):
        for own in range(3):
            for all_slots in (False, True):
                remaining, stops = cancel(mask, own, all_slots)
                need(remaining == (0 if all_slots else mask & ~(1 << own)), "clear selected flags")
                need(
                    len(stops) == (mask ^ remaining).bit_count(),
                    "one stop per selected active slot",
                )
                need(all(v == own for _, v in stops), "separate follow-up slot argument")
    need(cancel(7, 1, True) == (0, [(1, 1), (0, 1), (2, 1)]), "current slot before other slots")
    print(
        "Three ring timers: shared callback, 5000 requested ticks, 65536 status pairs and 48 stop combinations"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
