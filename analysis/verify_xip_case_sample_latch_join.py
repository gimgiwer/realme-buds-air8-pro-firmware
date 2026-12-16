#!/usr/bin/env python3
"""Check the case sampling timer, accepted edges and shared event latch."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_xip_app_timer_queue as queue
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C07F538, 0x0C07F57C),
    (0x0C07F584, 0x0C07F66C),
    (0x0C07F6D0, 0x0C07F6DE),
    (0x0C07AFBC, 0x0C07AFC2),
    (0x0C080EF8, 0x0C080F38),
    (0x0C080F40, 0x0C080F80),
    (0x0C07FE40, 0x0C07FE48),
    (0x0C081228, 0x0C081246),
    (0x0C080140, 0x0C08014A),
    (0x0C08145A, 0x0C081462),
    (0x0C07F6E4, 0x0C07F734),
    (0x0C13F4EC, 0x0C13F4F0),
]
EXPECTED = """
0c07f538 movs r2, #0
0c07f53a push {r4, lr}
0c07f53c sub sp, #8
0c07f53e ldrh.w r3, [sp]
0c07f542 ldr r4, [pc, #0x38]
0c07f544 and r3, r3, #0xfc
0c07f548 movs r0, #0x51
0c07f54a mov r1, sp
0c07f54c strb.w r2, [sp, #2]
0c07f550 str r2, [sp, #4]
0c07f552 strh.w r3, [sp]
0c07f556 bl #0xc0973a0
0c07f55a ldr r2, [r4]
0c07f55c cbz r2, #0xc07f568
0c07f55e add sp, #8
0c07f560 pop.w {r4, lr}
0c07f564 b.w #0xc081228
0c07f568 mov r1, r2
0c07f56a ldr r0, [pc, #0x14]
0c07f56c bl #0xc1accd8
0c07f570 str r0, [r4]
0c07f572 add sp, #8
0c07f574 pop.w {r4, lr}
0c07f578 b.w #0xc081228
0c07f584 push.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c07f588 ldr r7, [pc, #0xe0]
0c07f58a movs r0, #0x51
0c07f58c ldrb r3, [r7]
0c07f58e sub sp, #8
0c07f590 cmp r3, #0
0c07f592 itete eq
0c07f594 moveq.w sb, #0xf
0c07f598 movne.w sb, #0x14
0c07f59c moveq.w r8, #0xa
0c07f5a0 movne.w r8, #0x1e
0c07f5a4 bl #0xc097348
0c07f5a8 cmp r0, #1
0c07f5aa beq #0xc07f5d0
0c07f5ac movs r3, #0
0c07f5ae ldr r5, [pc, #0xc0]
0c07f5b0 ldr r6, [pc, #0xc0]
0c07f5b2 strb r3, [r6]
0c07f5b4 ldrb r3, [r5]
0c07f5b6 adds r3, #1
0c07f5b8 uxtb r3, r3
0c07f5ba cmp r3, r8
0c07f5bc strb r3, [r5]
0c07f5be bhs #0xc07f612
0c07f5c0 mov r1, sb
0c07f5c2 ldr r3, [pc, #0xb4]
0c07f5c4 ldr r0, [r3]
0c07f5c6 add sp, #8
0c07f5c8 pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c07f5cc b.w #0xc1ad398
0c07f5d0 mov.w sl, #0
0c07f5d4 ldr r6, [pc, #0x9c]
0c07f5d6 ldr r5, [pc, #0x98]
0c07f5d8 ldrb r3, [r6]
0c07f5da strb.w sl, [r5]
0c07f5de adds r3, #1
0c07f5e0 uxtb r3, r3
0c07f5e2 cmp r3, r8
0c07f5e4 strb r3, [r6]
0c07f5e6 blo #0xc07f5c0
0c07f5e8 mov r4, r0
0c07f5ea bl #0xc13f850
0c07f5ee bl #0xc07afbc
0c07f5f2 mov r8, r0
0c07f5f4 cbnz r0, #0xc07f650
0c07f5f6 ldrb r3, [r7]
0c07f5f8 cbnz r3, #0xc07f624
0c07f5fa strb r4, [r7]
0c07f5fc bl #0xc081178
0c07f600 bl #0xc080ef8
0c07f604 movs r0, #2
0c07f606 bl #0xc077b00
0c07f60a movs r0, #2
0c07f60c bl #0xc07fdfc
0c07f610 b #0xc07f624
0c07f612 bl #0xc13f7f0
0c07f616 bl #0xc07afbc
0c07f61a cbnz r0, #0xc07f620
0c07f61c ldrb r3, [r7]
0c07f61e cbnz r3, #0xc07f654
0c07f620 mov.w r8, #1
0c07f624 movs r2, #0
0c07f626 ldrh.w r3, [sp]
0c07f62a ldr r1, [pc, #0x50]
0c07f62c and r3, r3, #0xfc
0c07f630 orr r3, r3, #3
0c07f634 str r1, [sp, #4]
0c07f636 movs r0, #0x51
0c07f638 mov r1, sp
0c07f63a strb.w r8, [sp, #2]
0c07f63e strh.w r3, [sp]
0c07f642 strb r2, [r6]
0c07f644 strb r2, [r5]
0c07f646 bl #0xc0973a0
0c07f64a add sp, #8
0c07f64c pop.w {r4, r5, r6, r7, r8, sb, sl, pc}
0c07f650 mov r8, sl
0c07f652 b #0xc07f624
0c07f654 strb r0, [r7]
0c07f656 bl #0xc080f40
0c07f65a movs r0, #3
0c07f65c bl #0xc077b00
0c07f660 movs r0, #2
0c07f662 bl #0xc07fdfc
0c07f666 mov.w r8, #1
0c07f66a b #0xc07f624
0c07f6d0 ldr r3, [pc, #0xc]
0c07f6d2 ldr r0, [r3]
0c07f6d4 cbz r0, #0xc07f6dc
0c07f6d6 movs r1, #0x14
0c07f6d8 b.w #0xc1ad398
0c07f6dc bx lr
0c07afbc ldr r3, [pc, #4]
0c07afbe ldrb r0, [r3]
0c07afc0 bx lr
0c080ef8 ldr r0, [pc, #0x3c]
0c080efa ldrb r3, [r0]
0c080efc cmp r3, #1
0c080efe beq #0xc080f36
0c080f00 mov.w ip, #1
0c080f04 movs r1, #0
0c080f06 push {lr}
0c080f08 sub sp, #0x34
0c080f0a str r1, [sp]
0c080f0c ldr r3, [pc, #0x2c]
0c080f0e strb.w ip, [r0]
0c080f12 movw r2, #0x1770
0c080f16 mov r0, r1
0c080f18 bl #0xc07b6dc
0c080f1c movs r2, #0x28
0c080f1e movs r1, #0
0c080f20 add r0, sp, #8
0c080f22 bl #0xc1b5ce0
0c080f26 movs r3, #0xb
0c080f28 add r0, sp, #8
0c080f2a str r3, [sp, #0x14]
0c080f2c bl #0xc07f7f8
0c080f30 add sp, #0x34
0c080f32 ldr pc, [sp], #4
0c080f36 bx lr
0c080f40 ldr r0, [pc, #0x3c]
0c080f42 ldrb r3, [r0]
0c080f44 cmp r3, #2
0c080f46 beq #0xc080f7e
0c080f48 mov.w ip, #2
0c080f4c movs r1, #0
0c080f4e push {lr}
0c080f50 sub sp, #0x34
0c080f52 str r1, [sp]
0c080f54 ldr r3, [pc, #0x2c]
0c080f56 strb.w ip, [r0]
0c080f5a movw r2, #0x1770
0c080f5e mov r0, r1
0c080f60 bl #0xc07b6dc
0c080f64 movs r2, #0x28
0c080f66 movs r1, #0
0c080f68 add r0, sp, #8
0c080f6a bl #0xc1b5ce0
0c080f6e movs r3, #0xa
0c080f70 add r0, sp, #8
0c080f72 str r3, [sp, #0x14]
0c080f74 bl #0xc07f7f8
0c080f78 add sp, #0x34
0c080f7a ldr pc, [sp], #4
0c080f7e bx lr
0c07fe40 movs r2, #0
0c07fe42 ldr r3, [pc, #4]
0c07fe44 strb r2, [r3]
0c07fe46 bx lr
0c081228 push {lr}
0c08122a sub sp, #0x2c
0c08122c movs r2, #0x28
0c08122e movs r1, #0
0c081230 mov r0, sp
0c081232 bl #0xc1b5ce0
0c081236 movs r3, #0x15
0c081238 mov r0, sp
0c08123a str r3, [sp, #0xc]
0c08123c bl #0xc07f7f8
0c081240 add sp, #0x2c
0c081242 ldr pc, [sp], #4
0c080140 push {r3, lr}
0c080142 bl #0xc07f6d0
0c080146 movs r0, #0
0c080148 pop {r3, pc}
0c08145a ldr r1, [pc, #0x104]
0c08145c movs r0, #0x15
0c08145e bl #0xc07f8d4
0c07f6e4 push {r4, r5, lr}
0c07f6e6 ldr r2, [pc, #0x4c]
0c07f6e8 sub sp, #0xc
0c07f6ea ldrh.w r3, [sp]
0c07f6ee ldrb r2, [r2]
0c07f6f0 ldr r5, [pc, #0x44]
0c07f6f2 ldr r4, [pc, #0x48]
0c07f6f4 and r3, r3, #0xfc
0c07f6f8 eor r2, r2, #1
0c07f6fc orr r3, r3, #3
0c07f700 movs r0, #0x51
0c07f702 mov r1, sp
0c07f704 strb.w r2, [sp, #2]
0c07f708 strh.w r3, [sp]
0c07f70c str r5, [sp, #4]
0c07f70e bl #0xc0973a0
0c07f712 ldr r2, [r4]
0c07f714 cbz r2, #0xc07f720
0c07f716 add sp, #0xc
0c07f718 pop.w {r4, r5, lr}
0c07f71c b.w #0xc081228
0c07f720 mov r1, r2
0c07f722 ldr r0, [pc, #0x1c]
0c07f724 bl #0xc1accd8
0c07f728 str r0, [r4]
0c07f72a add sp, #0xc
0c07f72c pop.w {r4, r5, lr}
0c07f730 b.w #0xc081228
0c13f4ec bl #0xc07f6e4
"""
POOLS = [
    (0x062FC4, (0x200CE810,)),
    (
        0x06757C,
        (
            0x200D21D0,
            0x2C1D8324,
        ),
    ),
    (
        0x06766C,
        (
            0x200C81C3,
            0x200D21D5,
            0x200D21D4,
            0x200D21D0,
            0x0C07F539,
        ),
    ),
    (0x0676E0, (0x200D21D0,)),
    (0x067E48, (0x200D2E95,)),
    (
        0x068F38,
        (
            0x200D2E95,
            0x0C07FE41,
        ),
    ),
    (
        0x068F80,
        (
            0x200D2E95,
            0x0C07FE41,
        ),
    ),
    (
        0x067734,
        (
            0x200C81C3,
            0x0C07F539,
            0x200D21D0,
            0x2C1D8324,
        ),
    ),
    (0x069560, (0x0C080141,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def visit(saved, runs, level, blocked, latch):
    """Single timer visit; levels 0/1, stable gate and latch on the chosen branch."""
    threshold, delay = (30, 20) if saved else (10, 15)
    counts = [0, 0]
    counts[level] = runs[level] + 1
    if counts[level] < threshold:
        return saved, tuple(counts), latch, None, delay, None
    event = None
    if not blocked and saved != level:
        saved = level
        code = 2 - level
        if latch != code:
            latch = code
            event = 10 + level
    return saved, (0, 0), latch, event, None, 1 - level


def sequence(saved, levels):
    counts = (0, 0)
    elapsed = 20
    for level in levels:
        saved, counts, _latch, event, delay, polarity = visit(saved, counts, level, False, 0)
        if delay is None:
            return elapsed, saved, event, polarity
        elapsed += delay
    return None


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
        "arm, polling counters, retry, transition, event and latch reset",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(wanted) == 19, "case-sample and event literal references")
    queue.verify(d)
    need(
        words[0x67580] == words[0x67740] == FLASH + 0x1C0324
        and unpack_from("<5I", d, 0x1C0324) == (0xC07F585, FLASH + 0x1A0E04, 0, 0, 0),
        "sample timer record",
    )
    need(d[0x1A0E04:0x1A0E10] == b"APP_BOX_DET\0", "sample timer name")
    need(
        words[0x6757C] == words[0x67678] == words[0x676E0] == words[0x6773C] == 0x200D21D0,
        "common handle pointer",
    )
    need(
        words[0x6766C] == words[0x67734] == 0x200C81C3 and words[0x62FC4] == 0x200CE810,
        "saved state and transition gate",
    )
    need((words[0x67670], words[0x67674]) == (0x200D21D5, 0x200D21D4), "low and high counts")
    need(
        words[0x6767C] == words[0x67738] == 0xC07F539 and words[0x69560] == 0xC080141,
        "GPIO and event callbacks",
    )
    need(words[0x67E48] == words[0x68F38] == words[0x68F80] == 0x200D2E95, "same latch")
    key = words[0x68F3C]
    need(key == words[0x68F84] == 0xC07FE41, "same app timer callback")
    need(
        sequence(0, [1] * 10) == (155, 1, 11, 0) and sequence(1, [0] * 30) == (600, 0, 10, 1),
        "nominal first delay and repeat delays",
    )
    need(
        sequence(0, [1] * 9 + [0] + [1] * 9) is None
        and sequence(0, [1] * 9 + [0] + [1] * 10) == (305, 1, 11, 0),
        "a reversal breaks the run",
    )
    counts = [0, 0, 0]
    for saved in (0, 1):
        for level in (0, 1):
            for blocked in (False, True):
                for latch in (0, 1, 2):
                    runs = [0, 0]
                    runs[level] = 29 if saved else 9
                    state, r, l, e, delay, pol = visit(saved, runs, level, blocked, latch)
                    need(
                        (r, delay, pol) == ((0, 0), None, 1 - level),
                        "threshold always resets both counts and rearms",
                    )
                    if blocked or saved == level:
                        need((state, l, e) == (saved, latch, None), "no state change")
                        counts[0] += 1
                    elif latch == 2 - level:
                        need(
                            (state, l, e) == (level, latch, None), "state accepted, duplicate latch"
                        )
                        counts[1] += 1
                    else:
                        need(
                            (state, l, e) == (level, 2 - level, 10 + level), "post a distinct event"
                        )
                        counts[2] += 1
    need(counts == [18, 2, 4], "all 24 finite threshold states")
    rows = [None] * 30
    f = unpack_from("<I", d, 0xB59C)[0]
    for now in (0, 1000):
        index = queue.first_slot(rows, 0, key)
        need(index == 0, "reuse pending latch clear")
        rows[index] = (0, (now + 6000) * f // 1000, key, 0)
    need(
        rows[0][1] == 112000 and rows.count(None) == 29,
        "last distinct edge replaces the first deadline",
    )
    print(
        "Case timer: 155, 600, and 305 ticks; threshold states:", counts, "; one shared latch clear"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
