#!/usr/bin/env python3
"""Check local ANC route choices and thread-delay operands for all 14-by-14 row pairs."""

from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack_from

import verify_xip_anc_mailbox_dispatch as mailbox
import verify_xip_anc_mode_records as modes
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_xip_anc_fade_and_slot_reset import writes

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C07465C, 0x0C0746B2),
    (0x0C0746B4, 0x0C0746BC),
    (0x0C0746F0, 0x0C0746F6),
    (0x0C0F843C, 0x0C0F844C),
    (0x0C0F8450, 0x0C0F8464),
    (0x0C1ACFF0, 0x0C1AD024),
    (0x0C0F83E0, 0x0C0F843A),
    (0x0C1AE50C, 0x0C1AE5BC),
    (0x0C1AE5C4, 0x0C1AE5D8),
]
EXPECTED = """
0c07465c subs r2, r0, #1
0c07465e cmp r2, #9
0c074660 bhi #0xc07467a
0c074662 movs r3, #1
0c074664 movw ip, #0x25f
0c074668 lsl.w r2, r3, r2
0c07466c tst.w r2, ip
0c074670 beq #0xc07467a
0c074672 cmp r1, #9
0c074674 bhi #0xc074686
0c074676 cmp r1, #7
0c074678 bhi #0xc07468e
0c07467a cmp r0, #9
0c07467c bhi #0xc074692
0c07467e cmp r0, #7
0c074680 bhi #0xc074698
0c074682 movs r0, #0
0c074684 bx lr
0c074686 sub.w r2, r1, #0xb
0c07468a cmp r2, #1
0c07468c bhi #0xc07467a
0c07468e mov r0, r3
0c074690 bx lr
0c074692 subs r0, #0xb
0c074694 cmp r0, #1
0c074696 bhi #0xc074682
0c074698 subs r1, #1
0c07469a cmp r1, #9
0c07469c bhi #0xc074682
0c07469e movs r3, #1
0c0746a0 movw r2, #0x25f
0c0746a4 lsl.w r1, r3, r1
0c0746a8 tst r1, r2
0c0746aa ite ne
0c0746ac movne r0, r3
0c0746ae moveq r0, #0
0c0746b0 bx lr
0c0746b4 push {r4, lr}
0c0746b6 ldr r4, [pc, #0x34]
0c0746b8 sub sp, #0x30
0c0746ba strb r0, [r4]
0c0746f0 ldr r3, [pc, #4]
0c0746f2 ldrb r0, [r3]
0c0746f4 bx lr
0c0f843c ldr r3, [pc, #0xc]
0c0f843e ldrb r0, [r3]
0c0f8440 sub.w r0, r0, #1
0c0f8444 clz r0, r0
0c0f8448 lsrs r0, r0, #5
0c0f844a bx lr
0c0f8450 ldr r3, [pc, #4]
0c0f8452 ldrb r0, [r3]
0c0f8454 b.w #0xc0f99c8
0c0f8458 ldr r2, [r0, #0x54]
0c0f845a movs r0, #0xf
0c0f845c movs r0, #0xc8
0c0f845e bx lr
0c0f8460 movs r0, #0xc8
0c0f8462 bx lr
0c1acff0 cbnz r0, #0xc1acff6
0c1acff2 movs r0, #0
0c1acff4 bx lr
0c1acff6 push {r3, lr}
0c1acff8 mov r1, r0
0c1acffa movs r0, #0x13
0c1acffc bl #0xc1ae5c4
0c1ad000 movs r0, #0
0c1ad002 pop {r3, pc}
0c1ad004 mrs r3, ipsr
0c1ad008 cbnz r3, #0xc1ad01e
0c1ad00a mrs r3, primask
0c1ad00e cbnz r3, #0xc1ad01e
0c1ad010 mrs r3, basepri
0c1ad014 cbnz r3, #0xc1ad01e
0c1ad016 ldr.w ip, [pc, #0xc]
0c1ad01a svc #0
0c1ad01c bx lr
0c1ad01e mvn r0, #5
0c1ad022 bx lr
0c0f83e0 push {lr}
0c0f83e2 sub sp, #0x24
0c0f83e4 mov r1, r0
0c0f83e6 add r0, sp, #4
0c0f83e8 bl #0xc0f9988
0c0f83ec ldr r3, [sp, #4]
0c0f83ee cmp r3, #0xff
0c0f83f0 beq #0xc0f83fe
0c0f83f2 movs r0, #1
0c0f83f4 bl #0xc0b1c30
0c0f83f8 movs r0, #1
0c0f83fa bl #0xc1a5fbc
0c0f83fe ldr r3, [sp, #0x14]
0c0f8400 cmp r3, #0xff
0c0f8402 beq #0xc0f8410
0c0f8404 movs r0, #4
0c0f8406 bl #0xc0b1c30
0c0f840a movs r0, #4
0c0f840c bl #0xc1a5fbc
0c0f8410 ldr r3, [sp, #8]
0c0f8412 cmp r3, #0xff
0c0f8414 bne #0xc0f841c
0c0f8416 add sp, #0x24
0c0f8418 ldr pc, [sp], #4
0c0f841c movs r0, #2
0c0f841e bl #0xc0b1c30
0c0f8422 movs r0, #2
0c0f8424 bl #0xc1a5fbc
0c0f8428 movs r0, #8
0c0f842a bl #0xc0f8f08
0c0f842e movs r0, #8
0c0f8430 add sp, #0x24
0c0f8432 ldr lr, [sp], #4
0c0f8436 b.w #0xc0b1c30
0c1ae50c push {r4, r5, r6, lr}
0c1ae50e ldr r5, [pc, #0xac]
0c1ae510 adds r3, r1, #1
0c1ae512 ldr r6, [r5, #0x14]
0c1ae514 strb r0, [r6, #1]
0c1ae516 beq #0xc1ae540
0c1ae518 ldr r3, [r5, #0x2c]
0c1ae51a movs r4, #0
0c1ae51c cbnz r3, #0xc1ae52c
0c1ae51e b #0xc1ae5b2
0c1ae520 ldr r0, [r3, #0x10]
0c1ae522 mov r4, r3
0c1ae524 subs r1, r1, r2
0c1ae526 cmp r0, #0
0c1ae528 beq #0xc1ae592
0c1ae52a mov r3, r0
0c1ae52c ldr r2, [r3, #0x1c]
0c1ae52e cmp r2, r1
0c1ae530 bls #0xc1ae520
0c1ae532 strd r3, r4, [r6, #0x10]
0c1ae536 str r1, [r6, #0x1c]
0c1ae538 cmp r4, #0
0c1ae53a beq #0xc1ae59c
0c1ae53c str r6, [r4, #0x10]
0c1ae53e b #0xc1ae59e
0c1ae540 ldr r3, [r5, #0x30]
0c1ae542 cmp r3, #0
0c1ae544 beq #0xc1ae5a8
0c1ae546 mov r2, r3
0c1ae548 ldr r3, [r3, #0x10]
0c1ae54a cmp r3, #0
0c1ae54c bne #0xc1ae546
0c1ae54e mov.w r1, #-1
0c1ae552 strd r3, r2, [r6, #0x10]
0c1ae556 str r1, [r6, #0x1c]
0c1ae558 str r6, [r2, #0x10]
0c1ae55a ldr r4, [r5, #0x24]
0c1ae55c ldr r3, [r4, #8]
0c1ae55e str r3, [r5, #0x24]
0c1ae560 cbz r3, #0xc1ae566
0c1ae562 ldr r2, [pc, #0x5c]
0c1ae564 str r2, [r3, #0xc]
0c1ae566 movs r2, #0
0c1ae568 movs r3, #2
0c1ae56a str r2, [r4, #0xc]
0c1ae56c strb r3, [r4, #1]
0c1ae56e ldr r6, [r5, #0x14]
0c1ae570 str r4, [r5, #0x18]
0c1ae572 cmp r4, r6
0c1ae574 beq #0xc1ae584
0c1ae576 cbz r6, #0xc1ae57e
0c1ae578 bl #0xc1b6290
0c1ae57c str r0, [r6, #0x48]
0c1ae57e bl #0xc1b6290
0c1ae582 str r0, [r4, #0x44]
0c1ae584 bl #0xc1ae4b0
0c1ae588 mov r0, r4
0c1ae58a bl #0xc1ae3ec
0c1ae58e movs r0, #1
0c1ae590 pop {r4, r5, r6, pc}
0c1ae592 strd r0, r3, [r6, #0x10]
0c1ae596 str r1, [r6, #0x1c]
0c1ae598 str r6, [r3, #0x10]
0c1ae59a b #0xc1ae55a
0c1ae59c str r6, [r5, #0x2c]
0c1ae59e ldr r2, [r3, #0x1c]
0c1ae5a0 str r6, [r3, #0x14]
0c1ae5a2 subs r1, r2, r1
0c1ae5a4 str r1, [r3, #0x1c]
0c1ae5a6 b #0xc1ae55a
0c1ae5a8 strd r3, r3, [r6, #0x10]
0c1ae5ac str r1, [r6, #0x1c]
0c1ae5ae str r6, [r5, #0x30]
0c1ae5b0 b #0xc1ae55a
0c1ae5b2 strd r3, r3, [r6, #0x10]
0c1ae5b6 str r1, [r6, #0x1c]
0c1ae5b8 str r6, [r5, #0x2c]
0c1ae5ba b #0xc1ae55a
0c1ae5c4 ldr r3, [pc, #0x10]
0c1ae5c6 ldrb r2, [r3, #8]
0c1ae5c8 cmp r2, #2
0c1ae5ca bne #0xc1ae5d4
0c1ae5cc ldr r3, [r3, #0x24]
0c1ae5ce cbz r3, #0xc1ae5d4
0c1ae5d0 b.w #0xc1ae50c
0c1ae5d4 movs r0, #0
0c1ae5d6 bx lr
"""
POOLS = [
    (0x05C6EC, (0x200CE569,)),
    (0x05C6F8, (0x200CE569,)),
    (0x0E044C, (0x200F6D41,)),
    (0x0E0458, (0x200F6D42,)),
    (0x195024, (0x0C1ACFF1,)),
    (
        0x1965BC,
        (
            0x200CE1DC,
            0x200CE1F8,
        ),
    ),
    (0x1965D8, (0x200CE1DC,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


def in_first(i):
    j = (i - 1) & 0xFFFFFFFF
    return j <= 9 and bool((1 << j) & 0x25F)


def in_second(i):
    return 7 < i <= 9 or ((i - 11) & 0xFFFFFFFF) <= 1


def route(a, b):
    if a == b:
        return "="
    if a == 0:
        return "U"
    if b == 0:
        return "D"
    if (in_first(a) and in_second(b)) or (in_second(a) and in_first(b)):
        return "R"
    return "I"


def insert(deltas, ticks):
    # Finite relative wait list projection, without thread identities.
    out = []
    for i, delta in enumerate(deltas):
        if delta > ticks:
            return out + [ticks, delta - ticks] + deltas[i + 1 :]
        out.append(delta)
        ticks -= delta
    return out + [ticks]


def verify(d, matrix=False):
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
            actual.append(f"{item.address:08x} {item.mnemonic} {item.op_str}")
            for op in item.operands:
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    offset = ((item.address + 4) & ~3) + op.mem.disp - BASE
                    words[offset] = unpack_from("<I", d, offset)[0]
        need(pc == hi, f"last instruction of {lo:#x}")
    need(
        actual == EXPECTED.strip().splitlines(),
        "ordered transition selector, getters, and delay service",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(words) == 8, "eight directly addressed words")
    modes.verify(d)
    mailbox.verify(d)
    need(words[0x5C6EC] == words[0x5C6F8] == 0x200CE569, "same optional pre-wait byte")
    need(words[0xE044C] == 0x200F6D41 and words[0xE0458] == 0x200F6D42, "saved and current bytes")
    need(
        words[0x195024] == 0xC1ACFF1 and words[0x1965BC] == words[0x1965D8] == 0x200CE1DC,
        "thread-delay service and kernel base",
    )
    need(words[0x1965C0] == 0x200CE1F8, "ready-list sentinel")
    need(insert([100, 120, 400], 220) == [100, 120, 0, 400], "equal deadline")
    need(insert([100, 120, 400], 600) == [100, 120, 380, 20], "before end")
    need(insert([100, 120], 350) == [100, 120, 130], "append")
    first = {1, 2, 3, 4, 5, 7, 10}
    second = {8, 9, 11, 12}
    full = {(x, y) for x, y in product(first, second)} | {(y, x) for x, y in product(first, second)}
    rows = [unpack_from("<7I", d, modes.BASE - modes.FLASH + 28 * i) for i in range(14)]
    grid = [[route(i, j) for j in range(14)] for i in range(14)]
    dist = Counter()
    for i, j in product(range(14), repeat=2):
        k = grid[i][j]
        need(grid[j][i] == {"U": "D", "D": "U"}.get(k, k), "symmetric nonzero choice")
        need((k == "R") == ((i, j) in full), "membership sets")
        resets = writes(rows[i], rows[j], True) if k == "I" else ()
        dist[k, resets] += 1
    need(
        dist
        == {
            ("=", ()): 14,
            ("U", ()): 13,
            ("D", ()): 13,
            ("R", ()): 56,
            ("I", ()): 84,
            ("I", (1,)): 8,
            ("I", (-1,)): 8,
        },
        "row-pair outcomes",
    )
    need(
        route(6, 8) == "I" and route(7, 8) == "R" and route(10, 11) == "R" and route(13, 11) == "I",
        "class alone does not choose",
    )
    if matrix:
        print("   " + " ".join(f"{n:X}" for n in range(14)))
        for i, line in enumerate(grid):
            print(f"{i:2X} " + " ".join(line))
    print("196 pairs: 14 unchanged, 13 up, 13 down, 56 down/up, 100 incremental; 32 literal bytes")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    parser.add_argument(
        "--matrix", action="store_true", help="show old rows by new columns, numbered in hex"
    )
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes(), args.matrix)
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
