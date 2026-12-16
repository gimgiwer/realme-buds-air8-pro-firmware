#!/usr/bin/env python3
"""Check the local bud-event debounce table, pending transitions and expiry."""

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
    (0x0C110960, 0x0C1109AA),
    (0x0C1109BC, 0x0C1109D6),
    (0x0C1109E4, 0x0C110B7E),
    (0x0C110BD8, 0x0C110C18),
    (0x0C11AF1E, 0x0C11AF22),
    (0x0C1435C4, 0x0C1435F2),
    (0x0C1B60C0, 0x0C1B60CA),
    (0x0C1ACCD8, 0x0C1ACCE6),
    (0x0C11B588, 0x0C11B5C0),
    (0x0C11B5CC, 0x0C11B5DA),
    (0x0C11D06E, 0x0C11D074),
    (0x0C11D0C4, 0x0C11D0D0),
]
EXPECTED = """
0c110960 push {r4, lr}
0c110962 ldr r4, [pc, #0x48]
0c110964 mov.w r1, #-1
0c110968 ldr r0, [r4, #4]
0c11096a bl #0xc1acb04
0c11096e ldrh r0, [r4, #8]
0c110970 cmp r0, #0x10
0c110972 beq #0xc110996
0c110974 lsls r3, r0, #0x1b
0c110976 bpl #0xc1109a0
0c110978 ldr r3, [pc, #0x34]
0c11097a sub.w r2, r0, #0x10
0c11097e ldrh.w r3, [r3, r2, lsl #1]
0c110982 strh r3, [r4, #0xa]
0c110984 bl #0xc11d13c
0c110988 movs r3, #0x10
0c11098a ldr r0, [r4, #4]
0c11098c strh r3, [r4, #8]
0c11098e pop.w {r4, lr}
0c110992 b.w #0xc1acb28
0c110996 ldr r0, [r4, #4]
0c110998 pop.w {r4, lr}
0c11099c b.w #0xc1acb28
0c1109a0 mov r2, r0
0c1109a2 ldr r1, [pc, #0x10]
0c1109a4 ldr r0, [pc, #0x10]
0c1109a6 bl #0xc1435c4
0c1109bc push {r3, lr}
0c1109be lsls r3, r0, #0x1b
0c1109c0 bpl #0xc1109cc
0c1109c2 ldr r3, [pc, #0x14]
0c1109c4 subs r0, #0x10
0c1109c6 ldrh.w r0, [r3, r0, lsl #1]
0c1109ca pop {r3, pc}
0c1109cc mov r2, r0
0c1109ce ldr r1, [pc, #0xc]
0c1109d0 ldr r0, [pc, #0xc]
0c1109d2 bl #0xc1435c4
0c1109e4 push.w {r4, r5, r6, r7, r8, lr}
0c1109e8 ldr r4, [pc, #0x194]
0c1109ea mov r5, r0
0c1109ec mov.w r1, #-1
0c1109f0 ldr r0, [r4, #4]
0c1109f2 sub sp, #0x10
0c1109f4 bl #0xc1acb04
0c1109f8 ldrh r2, [r4, #8]
0c1109fa cmp r2, #0x10
0c1109fc beq #0xc110aae
0c1109fe lsls r1, r2, #0x1b
0c110a00 bpl.w #0xc110b6c
0c110a04 ldr r3, [pc, #0x17c]
0c110a06 subs r2, #0x10
0c110a08 ldrh.w r6, [r3, r2, lsl #1]
0c110a0c sub.w r8, r5, #0x10
0c110a10 ldr r2, [pc, #0x174]
0c110a12 rsb r3, r6, r6, lsl #3
0c110a16 add r3, r8
0c110a18 ldrh.w r7, [r2, r3, lsl #1]
0c110a1c mov r0, r7
0c110a1e bl #0xc11b5cc
0c110a22 mov r2, r0
0c110a24 ldrh r0, [r4, #0xa]
0c110a26 str r2, [sp, #0xc]
0c110a28 bl #0xc11b5cc
0c110a2c mov r3, r0
0c110a2e mov r0, r6
0c110a30 str r3, [sp, #8]
0c110a32 bl #0xc11b5cc
0c110a36 ldr r2, [sp, #0xc]
0c110a38 str r0, [sp]
0c110a3a ldr r3, [sp, #8]
0c110a3c ldr r1, [pc, #0x14c]
0c110a3e ldr r0, [pc, #0x150]
0c110a40 bl #0xc1435a8
0c110a44 cbz r7, #0xc110a9a
0c110a46 cmp r7, r6
0c110a48 beq #0xc110a9a
0c110a4a ldr r0, [r4]
0c110a4c bl #0xc1ad3bc
0c110a50 ldrh r3, [r4, #0xa]
0c110a52 cmp r3, r7
0c110a54 beq #0xc110b36
0c110a56 ldrh r0, [r4, #8]
0c110a58 strh r6, [r4, #0xa]
0c110a5a bl #0xc11d13c
0c110a5e movs r3, #0x10
0c110a60 strh r3, [r4, #8]
0c110a62 lsls r3, r5, #0x1b
0c110a64 bpl.w #0xc110b74
0c110a68 ldr r3, [pc, #0x128]
0c110a6a mov r0, r5
0c110a6c ldr.w r6, [r3, r8, lsl #2]
0c110a70 bl #0xc11b590
0c110a74 mov r3, r6
0c110a76 mov r2, r0
0c110a78 ldr r1, [pc, #0x11c]
0c110a7a ldr r0, [pc, #0x120]
0c110a7c bl #0xc1435a8
0c110a80 cmp r6, #0
0c110a82 beq #0xc110b0e
0c110a84 mov r1, r6
0c110a86 ldr r0, [r4]
0c110a88 strh r5, [r4, #8]
0c110a8a bl #0xc1ad398
0c110a8e ldr r0, [r4, #4]
0c110a90 add sp, #0x10
0c110a92 pop.w {r4, r5, r6, r7, r8, lr}
0c110a96 b.w #0xc1acb28
0c110a9a ldr r0, [pc, #0x104]
0c110a9c ldr r1, [pc, #0x104]
0c110a9e bl #0xc1435a8
0c110aa2 ldr r0, [r4, #4]
0c110aa4 add sp, #0x10
0c110aa6 pop.w {r4, r5, r6, r7, r8, lr}
0c110aaa b.w #0xc1acb28
0c110aae ldrh r7, [r4, #0xa]
0c110ab0 ldr r2, [pc, #0xd4]
0c110ab2 sub.w r8, r5, #0x10
0c110ab6 rsb r3, r7, r7, lsl #3
0c110aba add r3, r8
0c110abc ldrh.w r6, [r2, r3, lsl #1]
0c110ac0 mov r0, r6
0c110ac2 bl #0xc11b5cc
0c110ac6 mov r2, r0
0c110ac8 ldrh r0, [r4, #0xa]
0c110aca str r2, [sp, #8]
0c110acc bl #0xc11b5cc
0c110ad0 ldr r2, [sp, #8]
0c110ad2 mov r3, r0
0c110ad4 ldr r1, [pc, #0xd0]
0c110ad6 ldr r0, [pc, #0xd4]
0c110ad8 bl #0xc1435a8
0c110adc cbz r6, #0xc110b22
0c110ade cmp r7, r6
0c110ae0 beq #0xc110b22
0c110ae2 lsls r0, r5, #0x1b
0c110ae4 bpl #0xc110b74
0c110ae6 ldr r3, [pc, #0xac]
0c110ae8 mov r0, r5
0c110aea ldr.w r7, [r3, r8, lsl #2]
0c110aee bl #0xc11b590
0c110af2 mov r3, r7
0c110af4 mov r2, r0
0c110af6 ldr r1, [pc, #0xb8]
0c110af8 ldr r0, [pc, #0xb8]
0c110afa bl #0xc1435a8
0c110afe cmp r7, #0
0c110b00 beq #0xc110b62
0c110b02 mov r1, r7
0c110b04 ldr r0, [r4]
0c110b06 strh r5, [r4, #8]
0c110b08 bl #0xc1ad398
0c110b0c b #0xc110aa2
0c110b0e mov r0, r5
0c110b10 strh r7, [r4, #0xa]
0c110b12 bl #0xc11d13c
0c110b16 ldr r0, [r4, #4]
0c110b18 add sp, #0x10
0c110b1a pop.w {r4, r5, r6, r7, r8, lr}
0c110b1e b.w #0xc1acb28
0c110b22 ldr r0, [pc, #0x94]
0c110b24 ldr r1, [pc, #0x94]
0c110b26 bl #0xc1435a8
0c110b2a ldr r0, [r4, #4]
0c110b2c add sp, #0x10
0c110b2e pop.w {r4, r5, r6, r7, r8, lr}
0c110b32 b.w #0xc1acb28
0c110b36 ldrh r0, [r4, #8]
0c110b38 bl #0xc11b590
0c110b3c mov r2, r0
0c110b3e mov r0, r5
0c110b40 str r2, [sp, #8]
0c110b42 bl #0xc11b590
0c110b46 ldr r2, [sp, #8]
0c110b48 mov r3, r0
0c110b4a ldr r1, [pc, #0x74]
0c110b4c ldr r0, [pc, #0x74]
0c110b4e bl #0xc1435a8
0c110b52 movs r3, #0x10
0c110b54 ldr r0, [r4, #4]
0c110b56 strh r3, [r4, #8]
0c110b58 add sp, #0x10
0c110b5a pop.w {r4, r5, r6, r7, r8, lr}
0c110b5e b.w #0xc1acb28
0c110b62 mov r0, r5
0c110b64 strh r6, [r4, #0xa]
0c110b66 bl #0xc11d13c
0c110b6a b #0xc110aa2
0c110b6c ldr r1, [pc, #0x58]
0c110b6e ldr r0, [pc, #0x5c]
0c110b70 bl #0xc1435c4
0c110b74 mov r2, r5
0c110b76 ldr r1, [pc, #0x58]
0c110b78 ldr r0, [pc, #0x58]
0c110b7a bl #0xc1435c4
0c110bd8 push {r4, lr}
0c110bda ldr r4, [pc, #0x3c]
0c110bdc ldr r3, [r4, #4]
0c110bde cbz r3, #0xc110bea
0c110be0 ldr r2, [r4]
0c110be2 cbz r2, #0xc110c00
0c110be4 ldr r3, [pc, #0x34]
0c110be6 str r3, [r4, #8]
0c110be8 pop {r4, pc}
0c110bea ldr r0, [pc, #0x34]
0c110bec bl #0xc1acce8
0c110bf0 str r0, [r4, #4]
0c110bf2 cmp r0, #0
0c110bf4 bne #0xc110be0
0c110bf6 ldr r2, [pc, #0x2c]
0c110bf8 ldr r1, [pc, #0x2c]
0c110bfa ldr r0, [pc, #0x30]
0c110bfc bl #0xc1435c4
0c110c00 mov r1, r2
0c110c02 ldr r0, [pc, #0x2c]
0c110c04 bl #0xc1accd8
0c110c08 str r0, [r4]
0c110c0a cmp r0, #0
0c110c0c bne #0xc110be4
0c110c0e ldr r2, [pc, #0x14]
0c110c10 ldr r1, [pc, #0x20]
0c110c12 ldr r0, [pc, #0x24]
0c110c14 bl #0xc1435c4
0c11af1e bl #0xc110bd8
0c1435c4 mov r4, r0
0c1435c6 mov r5, lr
0c1435c8 push {r1, r2, r3}
0c1435ca push {lr}
0c1435cc sub sp, #0x10
0c1435ce add r2, sp, #0x14
0c1435d0 ldr r1, [r2], #4
0c1435d4 str r2, [sp, #0xc]
0c1435d6 bl #0xc14354c
0c1435da ldr r3, [pc, #0x18]
0c1435dc and r1, r4, #0x7f
0c1435e0 ldr.w r1, [r3, r1, lsl #2]
0c1435e4 ldr r2, [pc, #0x10]
0c1435e6 ldr r0, [pc, #0x14]
0c1435e8 str r5, [sp]
0c1435ea ubfx r3, r4, #0xa, #0xe
0c1435ee bl #0xc1b60c0
0c1b60c0 push {r0}
0c1b60c2 ldr r0, [pc, #8]
0c1b60c4 mov ip, r0
0c1b60c6 pop {r0}
0c1b60c8 bx ip
0c1accd8 mov r3, r0
0c1accda cbz r0, #0xc1acce4
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
0c1acce4 bx lr
0c11b588 ldrh r0, [r0]
0c11b58a ldrh r3, [r1]
0c11b58c subs r0, r0, r3
0c11b58e bx lr
0c11b590 movs r3, #8
0c11b592 push {r4, lr}
0c11b594 mov ip, r0
0c11b596 movs r4, #0
0c11b598 ldr r2, [pc, #0x24]
0c11b59a sub sp, #0x10
0c11b59c str r2, [sp]
0c11b59e ldr r1, [pc, #0x24]
0c11b5a0 movs r2, #0x3f
0c11b5a2 add.w r0, sp, r3
0c11b5a6 strd r4, r4, [sp, #8]
0c11b5aa strh.w ip, [sp, #8]
0c11b5ae bl #0xc1b58f0
0c11b5b2 cbz r0, #0xc11b5ba
0c11b5b4 ldr r0, [r0, #4]
0c11b5b6 add sp, #0x10
0c11b5b8 pop {r4, pc}
0c11b5ba ldr r0, [pc, #0xc]
0c11b5bc add sp, #0x10
0c11b5be pop {r4, pc}
0c11b5cc cmp r0, #4
0c11b5ce itte ls
0c11b5d0 ldrls r3, [pc, #8]
0c11b5d2 ldrls.w r0, [r3, r0, lsl #2]
0c11b5d6 ldrhi r0, [pc, #8]
0c11b5d8 bx lr
0c11d06e ands r5, r4, #0x10
0c11d072 bne #0xc11d0c4
0c11d0c4 mov r0, r4
0c11d0c6 add sp, #0x34
0c11d0c8 pop.w {r4, r5, lr}
0c11d0cc b.w #0xc1109e4
"""
POOLS = [
    (
        0x0F89AC,
        (
            0x20103C50,
            0x2C21F5A8,
            0xFFC0049C,
            0x01012E82,
        ),
    ),
    (
        0x0F89D8,
        (
            0x2C21F5A8,
            0xFFC0049C,
            0x01012E82,
        ),
    ),
    (
        0x0F8B80,
        (
            0x20103C50,
            0x2C21F5A8,
            0x2C21F5B8,
            0xFFC003B0,
            0x0001D902,
            0x2C21F600,
            0xFFC0041C,
            0x00022D02,
            0x0001ED02,
            0xFFC003E0,
            0xFFC004C0,
            0x00017502,
            0xFFC0038C,
            0x0001A502,
            0x00018902,
            0xFFC004E0,
            0xFFC003F8,
            0x00020D02,
            0xFFC0049C,
            0x01012E82,
            0xFFC00478,
            0x0100F682,
        ),
    ),
    (
        0x0F8C18,
        (
            0x20103C50,
            0x00010010,
            0x2C21F584,
            0x2C1C1C48,
            0xFFC00440,
            0x01027682,
            0x2C21F594,
            0xFFC0045C,
            0x01028A82,
        ),
    ),
    (
        0x1035C0,
        (
            0x0C11B589,
            0x2C21F7E8,
            0x2C1C1F38,
        ),
    ),
    (
        0x1035DC,
        (
            0x2C21F7D4,
            0x2C1C1F44,
        ),
    ),
    (
        0x12B5F4,
        (
            0x200CDF30,
            0x2C1B73F4,
            0x2C1C3C70,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000
NONE = 0x10


def step(state, pending, event, table, project, wait):
    """Return state, pending event, forwarded raw events and timer operations."""
    prior = state if pending == NONE else project[pending - NONE]
    col = event - NONE
    target = table[prior][col]
    if not target or target == prior:
        return state, pending, (), ()
    sent = ()
    actions = ()
    if pending != NONE:
        actions = ("stop",)
        if target == state:
            return state, NONE, (), actions
        state = prior
        sent = (pending,)
    if wait[col]:
        return state, event, sent, actions + (wait[col],)
    return target, NONE, sent + (event,), actions


def fire(state, pending, project):
    if pending == NONE:
        return state, NONE, ()
    return project[pending - NONE], NONE, (pending,)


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
        "setup, indexed loads, comparison, stores and diagnostic paths",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(
        words == wanted | {0x19E0CC: 0x002B4A49} and len(wanted) == 46,
        "46 literal loads and existing terminal veneer",
    )
    need(
        {int(x.split()[0], 16) for x in actual if x.endswith(" bl #0xc1435c4")}
        == {0xC1109A6, 0xC1109D2, 0xC110B70, 0xC110B7A, 0xC110BFC, 0xC110C14},
        "six scoped diagnostic exits",
    )
    terminal.verify(d)
    need(
        words[0xF8C18] == words[0xF8B80] == words[0xF89AC] == 0x20103C50
        and words[0xF8C1C] == 0x00010010,
        "common timer block, initial state and event",
    )
    need(
        words[0xF8C20] - FLASH == 0x207584 and words[0xF8C30] - FLASH == 0x207594,
        "constructor records",
    )
    need(
        unpack_from("<4I", d, 0x207584) == (FLASH + 0x207574, 11, 0, 0)
        and d[0x207574:0x207582] == b"BUD_EVT_MUTEX\0",
        "mutex name and attributes",
    )
    need(
        unpack_from("<5I", d, 0x207594) == (0xC110961, FLASH + 0x1A2A18, 0, 0, 0)
        and d[0x1A2A18:0x1A2A2A] == b"BUD_DEBOUCE_TIMER\0",
        "stock spelling and callback",
    )
    need(
        words[0xF8B84] == words[0xF89D8] == words[0xF89B0] == FLASH + 0x2075A8,
        "same projection used three ways",
    )
    need(
        words[0xF8B88] == FLASH + 0x2075B8 and words[0xF8B94] == FLASH + 0x207600,
        "row and duration bases",
    )
    project = unpack_from("<7H", d, 0x2075A8)
    wait = unpack_from("<7I", d, 0x207600)
    table = tuple(unpack_from("<7H", d, 0x2075B8 + 14 * i) for i in range(5))
    need(project == (0, 2, 1, 2, 3, 4, 3) and wait == (0, 0, 900, 50, 50, 50, 50), "event columns")
    expected = {(1, 17): 2, (2, 18): 1, (2, 20): 3, (3, 19): 2, (3, 21): 4, (4, 22): 3}
    need(
        {(i, j + NONE): v for i, row in enumerate(table) for j, v in enumerate(row) if v}
        == expected | {(2, 17): 2},
        "six changes among 35 local cells",
    )
    need(
        words[0x1035C0] == 0xC11B589
        and words[0x1035C4] == FLASH + 0x2077E8
        and words[0x1035DC] == FLASH + 0x2077D4,
        "local label references",
    )

    def label(address, name):
        b = name.encode("ascii") + b"\0"
        need(d[address - FLASH : address - FLASH + len(b)] == b, "label " + name)

    states = ("BOX_UNKNOWN", "IN_BOX_CLOSED", "IN_BOX_OPEN", "OUT_BOX", "OUT_BOX_WEARED")
    for addr, name in zip(unpack_from("<5I", d, 0x2077D4), states, strict=True):
        label(addr, name)
    events = ("NONE", "CASE_OPEN", "CASE_CLOSE", "DOCK", "UNDOCK", "WEAR_UP", "WEAR_DOWN")
    for j, name in enumerate(events):
        key, addr = unpack_from("<2I", d, 0x2077E8 + j * 8)
        need(key == NONE + j, "sequential local event label")
        label(addr, name)
    pending = set()
    for i in range(5):
        for j in range(16, 23):
            s, p, f, a = step(i, NONE, j, table, project, wait)
            if (i, j) not in expected:
                need((s, p, f, a) == (i, NONE, (), ()), "unchanged idle cell")
            else:
                need(
                    project[j - NONE] == expected[i, j]
                    and fire(s, p, project) == (expected[i, j], NONE, () if j == 17 else (j,)),
                    "idle then expiry",
                )
                if p != NONE:
                    pending.add((s, p))
                else:
                    need((f, a) == ((17,), ()), "immediate open")
    need(len(pending) == 5, "five pending states after an idle input")
    counts = [0, 0, 0]
    for i, p in pending:
        for j in range(16, 23):
            s, q, f, a = step(i, p, j, table, project, wait)
            next_state = expected.get((project[p - NONE], j))
            if next_state is None:
                need((s, q, f, a) == (i, p, (), ()), "leave pending timer running")
                counts[0] += 1
            elif next_state == i:
                need((s, q, f, a) == (i, NONE, (), ("stop",)), "cancel return")
                counts[1] += 1
            else:
                need(
                    (s, q, f, a) == (project[p - NONE], j, (p,), ("stop", wait[j - NONE])),
                    "forward then rearm",
                )
                counts[2] += 1
    need(counts == [27, 5, 3], "all pending outcomes")
    print("BUD debounce: 35 idle cells, 35 pending cases (keep, cancel, forward):", counts)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
