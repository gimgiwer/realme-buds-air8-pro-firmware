#!/usr/bin/env python3
"""Check audio trigger timeout, exact-mask completion and last-contribution delivery."""

from argparse import ArgumentParser
from hashlib import sha256
from itertools import permutations
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C103978, 0x0C1039BE),
    (0x0C1039C0, 0x0C103A1E),
    (0x0C103A30, 0x0C103A3A),
    (0x0C103A40, 0x0C103A62),
    (0x0C103A74, 0x0C103AAA),
    (0x0C101C14, 0x0C101C1A),
    (0x0C103848, 0x0C103876),
    (0x0C1ACCD8, 0x0C1ACCE6),
    (0x0C1AA5FC, 0x0C1AA606),
    (0x0C1A786C, 0x0C1A7872),
    (0x0C1A7954, 0x0C1A795C),
    (0x0C1A7EDE, 0x0C1A7EE6),
    (0x0C1A997E, 0x0C1A9986),
    (0x0C1A8B08, 0x0C1A8B0C),
    (0x0C1A9700, 0x0C1A9704),
    (0x0C1AA594, 0x0C1AA5A4),
]
EXPECTED = """
0c103978 push {r4, lr}
0c10397a movs r0, #0
0c10397c bl #0xc103848
0c103980 movs r1, #0
0c103982 movs r0, #0x17
0c103984 bl #0xc0fee38
0c103988 movs r0, #8
0c10398a bl #0xc1aa594
0c10398e cbz r0, #0xc1039a2
0c103990 movs r0, #7
0c103992 movs r1, #0
0c103994 bl #0xc131134
0c103998 pop.w {r4, lr}
0c10399c movs r0, #4
0c10399e b.w #0xc1aa63c
0c1039a2 mov r4, r0
0c1039a4 movs r0, #1
0c1039a6 bl #0xc1aa594
0c1039aa cbnz r0, #0xc1039ae
0c1039ac pop {r4, pc}
0c1039ae mov r3, r4
0c1039b0 mov r2, r4
0c1039b2 pop.w {r4, lr}
0c1039b6 movs r1, #3
0c1039b8 movs r0, #1
0c1039ba b.w #0xc0ff6c0
0c1039c0 push {r4, r5, r6, lr}
0c1039c2 ldr r5, [pc, #0x5c]
0c1039c4 ldrb r3, [r5]
0c1039c6 cbnz r3, #0xc1039cc
0c1039c8 movs r0, #0
0c1039ca pop {r4, r5, r6, pc}
0c1039cc mov r4, r0
0c1039ce ldr r6, [pc, #0x54]
0c1039d0 movs r0, #8
0c1039d2 ldr r3, [r6]
0c1039d4 orrs r3, r4
0c1039d6 str r3, [r6]
0c1039d8 bl #0xc1aa594
0c1039dc cbz r0, #0xc103a08
0c1039de ldr r3, [r6]
0c1039e0 cmp r3, #1
0c1039e2 bne #0xc1039c8
0c1039e4 movs r0, #0
0c1039e6 bl #0xc103848
0c1039ea ldr r3, [pc, #0x3c]
0c1039ec ldr r3, [r3]
0c1039ee cbz r3, #0xc1039f4
0c1039f0 mov r0, r4
0c1039f2 blx r3
0c1039f4 bl #0xc12be6c
0c1039f8 movs r3, #0
0c1039fa ldr r2, [pc, #0x30]
0c1039fc strb r3, [r5]
0c1039fe ldr r0, [r2]
0c103a00 str r3, [r6]
0c103a02 bl #0xc1ad3bc
0c103a06 b #0xc1039c8
0c103a08 movs r0, #1
0c103a0a bl #0xc1aa594
0c103a0e cmp r0, #0
0c103a10 beq #0xc1039c8
0c103a12 ldr r3, [r6]
0c103a14 cmp r3, #0x1e
0c103a16 bne #0xc1039c8
0c103a18 bl #0xc1a90e8
0c103a1c b #0xc1039ea
0c103a30 mov r2, r0
0c103a32 ldr r3, [pc, #8]
0c103a34 movs r0, #0
0c103a36 str r2, [r3]
0c103a38 bx lr
0c103a40 push {r4, lr}
0c103a42 ldr r4, [pc, #0x20]
0c103a44 ldr r2, [r4]
0c103a46 cbz r2, #0xc103a4c
0c103a48 movs r0, #0
0c103a4a pop {r4, pc}
0c103a4c ldr r1, [pc, #0x18]
0c103a4e ldr r3, [pc, #0x1c]
0c103a50 strb r2, [r1]
0c103a52 ldr r0, [pc, #0x1c]
0c103a54 mov r1, r2
0c103a56 str r2, [r3]
0c103a58 bl #0xc1accd8
0c103a5c str r0, [r4]
0c103a5e movs r0, #0
0c103a60 pop {r4, pc}
0c103a74 push {r3, lr}
0c103a76 bl #0xc12be44
0c103a7a movs r0, #0
0c103a7c movs r2, #1
0c103a7e ldr r3, [pc, #0x2c]
0c103a80 ldr r1, [pc, #0x2c]
0c103a82 strb r2, [r3]
0c103a84 str r0, [r1]
0c103a86 bl #0xc101c14
0c103a8a ldr r3, [pc, #0x28]
0c103a8c cbz r0, #0xc103a9c
0c103a8e movw r1, #0x992
0c103a92 ldr r0, [r3]
0c103a94 bl #0xc1ad398
0c103a98 movs r0, #0
0c103a9a pop {r3, pc}
0c103a9c mov.w r1, #0x7d0
0c103aa0 ldr r0, [r3]
0c103aa2 bl #0xc1ad398
0c103aa6 movs r0, #0
0c103aa8 pop {r3, pc}
0c101c14 ldr r3, [pc, #4]
0c101c16 ldrb r0, [r3]
0c101c18 bx lr
0c103848 push {r3, r4, r5, lr}
0c10384a ldr r5, [pc, #0x2c]
0c10384c mov r4, r0
0c10384e ldr.w r3, [r5, #0xbc]
0c103852 cbz r3, #0xc103870
0c103854 mov.w r1, #-1
0c103858 mov r0, r3
0c10385a bl #0xc1acb04
0c10385e ldr.w r0, [r5, #0xbc]
0c103862 strb.w r4, [r5, #0xa9]
0c103866 cbz r0, #0xc103874
0c103868 pop.w {r3, r4, r5, lr}
0c10386c b.w #0xc1acb28
0c103870 strb.w r0, [r5, #0xa9]
0c103874 pop {r3, r4, r5, pc}
0c1accd8 mov r3, r0
0c1accda cbz r0, #0xc1acce4
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
0c1acce4 bx lr
0c1aa5fc bl #0xc103a40
0c1aa600 ldr r0, [pc, #0x10]
0c1aa602 bl #0xc103a30
0c1a786c movs r0, #2
0c1a786e bl #0xc1039c0
0c1a7954 movs r0, #0x10
0c1a7956 str r1, [sp, #0x14]
0c1a7958 bl #0xc1039c0
0c1a7ede movs r0, #8
0c1a7ee0 mov r5, r1
0c1a7ee2 bl #0xc1039c0
0c1a997e movs r0, #4
0c1a9980 mov r4, r1
0c1a9982 bl #0xc1039c0
0c1a8b08 bl #0xc103a74
0c1a9700 bl #0xc103a74
0c1aa594 ldr r3, [pc, #0xc]
0c1aa596 ldrh r3, [r3]
0c1aa598 bics.w r3, r0, r3
0c1aa59c ite eq
0c1aa59e moveq r0, #1
0c1aa5a0 movne r0, #0
0c1aa5a2 bx lr
"""
POOLS = [
    (0x0E9C1C, (0x20100240,)),
    (0x0EB878, (0x201002D8,)),
    (
        0x0EBA20,
        (
            0x20101642,
            0x20101644,
            0x20101648,
            0x2010164C,
        ),
    ),
    (0x0EBA3C, (0x20101648,)),
    (
        0x0EBA64,
        (
            0x2010164C,
            0x20101642,
            0x20101644,
            0x2C21E5C0,
        ),
    ),
    (
        0x0EBAAC,
        (
            0x20101642,
            0x20101644,
            0x2010164C,
        ),
    ),
    (0x192614, (0x0C1A8521,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def progress(active, mask, incoming, flags, hook=True):
    """Return post-call enable, mask, successful route and optional callback input."""
    if not active:
        return active, mask, None, None
    mask |= incoming
    if flags & 8:
        route = 8 if mask == 1 else None
    elif flags & 1:
        route = 1 if mask == 30 else None
    else:
        route = None
    if route is None:
        return active, mask, None, None
    return False, 0, route, incoming if hook else None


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
        "arm, flag query, contributions, timeout and handoff",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(
        words == wanted | {0x1925A4: 0x2013BF96} and len(wanted) == 15,
        "15 literal loads and existing flag reference",
    )
    need(
        words[0xEBA70] - FLASH == 0x2065C0
        and unpack_from("<5I", d, 0x2065C0) == (0xC103979, FLASH + 0x1A1BA0, 0, 0, 0),
        "timer descriptor",
    )
    need(d[0x1A1BA0:0x1A1BBE] == b"APP_BT_STREAM_TRIGGER_TIMEOUT\0", "timer label")
    need(words[0xEBA20] == words[0xEBA68] == words[0xEBAAC] == 0x20101642, "enabled byte")
    need(words[0xEBA24] == words[0xEBA6C] == words[0xEBAB0] == 0x20101644, "accumulated mask")
    need(
        words[0xEBA28] == words[0xEBA3C] == 0x20101648 and words[0x192614] == 0xC1A8521,
        "optional callback slot and registration",
    )
    need(words[0xEBA2C] == words[0xEBA64] == words[0xEBAB4] == 0x2010164C, "timer handle")
    need(
        words[0xE9C1C] == 0x20100240 and words[0xEB878] + 0xA9 == 0x20100381,
        "period selector and distinct byte cleared on expiry",
    )
    need(
        {int(x.split()[0], 16) for x in actual if x.endswith(" bl #0xc1039c0")}
        == {0xC1A786E, 0xC1A7958, 0xC1A7EE2, 0xC1A9982},
        "four direct contributions",
    )
    need(
        {int(x.split()[0], 16) for x in actual if x.endswith(" bl #0xc103a74")}
        == {0xC1A8B08, 0xC1A9700},
        "two start sites",
    )
    counts = {}
    for flags in (0, 1, 8, 9):
        final = set()
        for value in range(32):
            need(progress(False, 0, value, flags) == (False, 0, None, None), "inactive state")
            a, m, r, h = progress(True, 0, value, flags)
            if r is not None:
                need((a, m, h) == (False, 0, value), "completion")
                final.add((value, r))
            else:
                need((a, m, h) == (True, value, None), "no completion")
        counts[flags] = final
    need(
        counts == {0: set(), 1: {(30, 1)}, 8: {(1, 8)}, 9: {(1, 8)}},
        "first test wins; exact equality only",
    )
    histogram = {k: 0 for k in (2, 4, 8, 16)}
    for seq in permutations(histogram):
        state = True, 0
        for bit in seq[:-1]:
            a, m, r, h = progress(*state, bit, 1)
            need((a, m, r, h) == (True, state[1] + bit, None, None), "all proper subsets")
            need(progress(a, m, bit, 1) == (a, m, r, h), "duplicate bit")
            state = a, m
        last = seq[-1]
        need(progress(*state, last, 1) == (False, 0, 1, last), "last contribution only")
        need(progress(*state, last, 1, False) == (False, 0, 1, None), "optional callback")
        histogram[last] += 1
    need(set(histogram.values()) == {6}, "all 24 orders")
    print(
        "Audio trigger: 2000 / 2450 ticks; 128 mask/flag checks; completion argument frequencies:",
        histogram,
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
