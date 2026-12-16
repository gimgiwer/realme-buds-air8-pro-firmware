#!/usr/bin/env python3
"""Check RTX timer service records, relative deadlines and deferred callback pairs."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C1ADC7A, 0x0C1ADC7E),
    (0x0C1AEDDC, 0x0C1AEE0C),
    (0x0C1AD27C, 0x0C1AD352),
    (0x0C1AD028, 0x0C1AD06E),
    (0x0C1AD090, 0x0C1AD0EE),
    (0x0C1AD980, 0x0C1AD986),
    (0x0C1AD71C, 0x0C1AD7AC),
    (0x0C1AF6BC, 0x0C1AF6F4),
    (0x0C1AE9FC, 0x0C1AEA56),
]
EXPECTED = """
0c1adc7a bl #0xc1aeddc
0c1aeddc push {r3, r4, r5, lr}
0c1aedde ldr r4, [pc, #0x2c]
0c1aede0 movs r1, #0
0c1aede2 ldr r2, [r4, #0x58]
0c1aede4 ldr r0, [pc, #0x28]
0c1aede6 bl #0xc1ae9f0
0c1aedea ldr r5, [pc, #0x28]
0c1aedec ldr r3, [r4, #0x64]
0c1aedee str r0, [r5, #0x28]
0c1aedf0 cbnz r3, #0xc1aedf6
0c1aedf2 movs r0, #1
0c1aedf4 pop {r3, r4, r5, pc}
0c1aedf6 movs r1, #0
0c1aedf8 ldr r2, [r4, #0x5c]
0c1aedfa ldr r0, [pc, #0x1c]
0c1aedfc bl #0xc1ae9f0
0c1aee00 mov r3, r0
0c1aee02 subs r0, #0
0c1aee04 it ne
0c1aee06 movne r0, #1
0c1aee08 str r3, [r5, #0x48]
0c1aee0a pop {r3, r4, r5, pc}
0c1ad27c push {r7, lr}
0c1ad27e ldr r3, [pc, #0xd4]
0c1ad280 movs r1, #8
0c1ad282 ldrd r2, r0, [r3, #0x60]
0c1ad286 sub sp, #0x10
0c1ad288 bl #0xc1ad95c
0c1ad28c ldr r4, [pc, #0xc8]
0c1ad28e ldr r3, [pc, #0xcc]
0c1ad290 ldr r7, [pc, #0xcc]
0c1ad292 ldr r5, [pc, #0xd0]
0c1ad294 ldr r6, [pc, #0xd0]
0c1ad296 str r3, [r4, #0x50]
0c1ad298 str r0, [r4, #0x4c]
0c1ad29a b #0xc1ad29e
0c1ad29c ldr r0, [r4, #0x4c]
0c1ad29e mov.w r3, #-1
0c1ad2a2 movs r2, #0
0c1ad2a4 add r1, sp, #8
0c1ad2a6 bl #0xc1ada0c
0c1ad2aa cmp r0, #0
0c1ad2ac bne #0xc1ad29c
0c1ad2ae ldr r3, [r4, #0x44]
0c1ad2b0 cbz r3, #0xc1ad306
0c1ad2b2 ldrd r1, r0, [sp, #8]
0c1ad2b6 b #0xc1ad2bc
0c1ad2b8 ldr r3, [r3, #0xc]
0c1ad2ba cbz r3, #0xc1ad306
0c1ad2bc ldr r2, [r3, #0x18]
0c1ad2be cmp r2, r1
0c1ad2c0 bne #0xc1ad2b8
0c1ad2c2 ldr r2, [r3, #0x1c]
0c1ad2c4 cmp r2, r0
0c1ad2c6 bne #0xc1ad2b8
0c1ad2c8 ldr.w r8, [r3, #4]
0c1ad2cc bl #0xc1b6290
0c1ad2d0 mov sb, r0
0c1ad2d2 ldrd r3, r0, [sp, #8]
0c1ad2d6 blx r3
0c1ad2d8 bl #0xc1b6290
0c1ad2dc sub.w r0, r0, sb
0c1ad2e0 bl #0xc1b63b0
0c1ad2e4 cmp.w r0, #0x7d0
0c1ad2e8 mov r3, r0
0c1ad2ea blo #0xc1ad33e
0c1ad2ec cmp.w r8, #0
0c1ad2f0 it eq
0c1ad2f2 moveq r8, r6
0c1ad2f4 ldr r2, [sp, #8]
0c1ad2f6 mov r1, r5
0c1ad2f8 ldr r0, [sp, #0xc]
0c1ad2fa strd r8, r0, [sp]
0c1ad2fe movs r0, #0x35
0c1ad300 bl #0xc1b5e10
0c1ad304 b #0xc1ad29c
0c1ad306 bl #0xc1b6290
0c1ad30a mov r8, r0
0c1ad30c ldrd r3, r0, [sp, #8]
0c1ad310 blx r3
0c1ad312 bl #0xc1b6290
0c1ad316 sub.w r0, r0, r8
0c1ad31a bl #0xc1b63b0
0c1ad31e cmp.w r0, #0x7d0
0c1ad322 mov r3, r0
0c1ad324 bhs #0xc1ad336
0c1ad326 cmp.w r3, #0x3e8
0c1ad32a blo #0xc1ad29c
0c1ad32c mov r1, r7
0c1ad32e ldr r2, [sp, #8]
0c1ad330 ldr.w r8, [pc, #0x34]
0c1ad334 b #0xc1ad2f8
0c1ad336 ldr r2, [sp, #8]
0c1ad338 ldr.w r8, [pc, #0x2c]
0c1ad33c b #0xc1ad2f6
0c1ad33e cmp.w r0, #0x3e8
0c1ad342 blo #0xc1ad29c
0c1ad344 cmp.w r8, #0
0c1ad348 it eq
0c1ad34a moveq r8, r6
0c1ad34c mov r1, r7
0c1ad34e ldr r2, [sp, #8]
0c1ad350 b #0xc1ad2f8
0c1ad028 push {r4, r5, r6}
0c1ad02a ldr r6, [pc, #0x44]
0c1ad02c movs r5, #0
0c1ad02e ldr r3, [r6, #0x44]
0c1ad030 cbnz r3, #0xc1ad03e
0c1ad032 b #0xc1ad05a
0c1ad034 ldr r4, [r3, #0xc]
0c1ad036 mov r5, r3
0c1ad038 subs r1, r1, r2
0c1ad03a cbz r4, #0xc1ad066
0c1ad03c mov r3, r4
0c1ad03e ldr r2, [r3, #0x10]
0c1ad040 cmp r2, r1
0c1ad042 bls #0xc1ad034
0c1ad044 strd r5, r3, [r0, #8]
0c1ad048 str r1, [r0, #0x10]
0c1ad04a ldr r2, [r3, #0x10]
0c1ad04c str r0, [r3, #8]
0c1ad04e subs r1, r2, r1
0c1ad050 str r1, [r3, #0x10]
0c1ad052 cbz r5, #0xc1ad060
0c1ad054 str r0, [r5, #0xc]
0c1ad056 pop {r4, r5, r6}
0c1ad058 bx lr
0c1ad05a strd r3, r3, [r0, #8]
0c1ad05e str r1, [r0, #0x10]
0c1ad060 str r0, [r6, #0x44]
0c1ad062 pop {r4, r5, r6}
0c1ad064 bx lr
0c1ad066 strd r3, r4, [r0, #8]
0c1ad06a str r1, [r0, #0x10]
0c1ad06c b #0xc1ad054
0c1ad090 push {r4, r5, r6, lr}
0c1ad092 ldr r5, [pc, #0x5c]
0c1ad094 ldr r4, [r5, #0x44]
0c1ad096 cbz r4, #0xc1ad0ec
0c1ad098 ldr r3, [r4, #0x10]
0c1ad09a movs r6, #1
0c1ad09c subs r3, #1
0c1ad09e str r3, [r4, #0x10]
0c1ad0a0 b #0xc1ad0b0
0c1ad0a2 ldrb r3, [r4, #3]
0c1ad0a4 cmp r3, #1
0c1ad0a6 beq #0xc1ad0de
0c1ad0a8 strb r6, [r4, #1]
0c1ad0aa ldr r4, [r5, #0x44]
0c1ad0ac cbz r4, #0xc1ad0ec
0c1ad0ae ldr r3, [r4, #0x10]
0c1ad0b0 add.w r1, r4, #0x18
0c1ad0b4 cbnz r3, #0xc1ad0ec
0c1ad0b6 ldr r2, [r4, #0xc]
0c1ad0b8 movs r3, #0
0c1ad0ba cbz r2, #0xc1ad0c2
0c1ad0bc ldr r0, [r4, #8]
0c1ad0be str r0, [r2, #8]
0c1ad0c0 ldr r2, [r4, #0xc]
0c1ad0c2 str r2, [r5, #0x44]
0c1ad0c4 ldr r0, [r5, #0x4c]
0c1ad0c6 mov r2, r3
0c1ad0c8 bl #0xc1ad994
0c1ad0cc cmp r0, #0
0c1ad0ce beq #0xc1ad0a2
0c1ad0d0 mov r1, r4
0c1ad0d2 movs r0, #3
0c1ad0d4 bl #0xc1ac6b8
0c1ad0d8 ldrb r3, [r4, #3]
0c1ad0da cmp r3, #1
0c1ad0dc bne #0xc1ad0a8
0c1ad0de mov r0, r4
0c1ad0e0 ldr r1, [r4, #0x14]
0c1ad0e2 bl #0xc1ad028
0c1ad0e6 ldr r4, [r5, #0x44]
0c1ad0e8 cmp r4, #0
0c1ad0ea bne #0xc1ad0ae
0c1ad0ec pop {r4, r5, r6, pc}
0c1ad980 ldr.w ip, [pc, #0xc]
0c1ad984 svc #0
0c1ad71c push.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c1ad720 cmp r0, #0
0c1ad722 beq #0xc1ad7b2
0c1ad724 mov r8, r1
0c1ad726 cmp r1, #0
0c1ad728 beq #0xc1ad7b2
0c1ad72a mov r4, r2
0c1ad72c adds r2, r1, #3
0c1ad72e bic r2, r2, #3
0c1ad732 adds.w r7, r2, #0xc
0c1ad736 mov r5, r0
0c1ad738 clz r3, r0
0c1ad73c beq #0xc1ad748
0c1ad73e clz r2, r7
0c1ad742 add r3, r2
0c1ad744 cmp r3, #0x1f
0c1ad746 ble #0xc1ad7b2
0c1ad748 mul sl, r7, r5
0c1ad74c cmp r4, #0
0c1ad74e beq #0xc1ad7ba
0c1ad750 ldr r6, [r4, #8]
0c1ad752 cbz r6, #0xc1ad7ac
0c1ad754 lsls r3, r6, #0x1e
0c1ad756 bne #0xc1ad7b2
0c1ad758 ldr r3, [r4, #0xc]
0c1ad75a cmp r3, #0x33
0c1ad75c bls #0xc1ad7b2
0c1ad75e ldr r3, [r4, #0x10]
0c1ad760 ldr.w fp, [r4]
0c1ad764 ldr r2, [r4, #0x14]
0c1ad766 cmp r3, #0
0c1ad768 beq #0xc1ad7d8
0c1ad76a ands r4, r3, #3
0c1ad76e bne #0xc1ad7b2
0c1ad770 cmp sl, r2
0c1ad772 bhi #0xc1ad7b2
0c1ad774 cmp r6, #0
0c1ad776 beq #0xc1ad814
0c1ad778 ldr.w sb, [pc, #0xd4]
0c1ad77c movs r0, #0
0c1ad77e strb r4, [r6, #2]
0c1ad780 movs r4, #0xfa
0c1ad782 strd r0, r0, [r6, #0x28]
0c1ad786 str r0, [r6, #8]
0c1ad788 str r0, [r6, #0x30]
0c1ad78a mov r2, r7
0c1ad78c mov r1, r5
0c1ad78e str.w fp, [r6, #4]
0c1ad792 str.w r8, [r6, #0x24]
0c1ad796 strb r4, [r6]
0c1ad798 add.w r0, r6, #0xc
0c1ad79c bl #0xc1af6b4
0c1ad7a0 ldr r3, [pc, #0xa8]
0c1ad7a2 mov r0, r6
0c1ad7a4 str.w r3, [sb, #0x70]
0c1ad7a8 pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c1af6bc push {r4, r5, lr}
0c1af6be movs r4, #0
0c1af6c0 mul lr, r2, r1
0c1af6c4 str r1, [r0]
0c1af6c6 add.w r5, r3, lr
0c1af6ca subs r1, #1
0c1af6cc strd r2, r3, [r0, #8]
0c1af6d0 str r3, [r0, #0x14]
0c1af6d2 str r5, [r0, #0x10]
0c1af6d4 str r4, [r0, #4]
0c1af6d6 beq #0xc1af6ec
0c1af6d8 mov r4, r3
0c1af6da mov ip, r4
0c1af6dc subs r1, #1
0c1af6de add r4, r2
0c1af6e0 str.w r4, [ip]
0c1af6e4 bne #0xc1af6da
0c1af6e6 sub.w r0, lr, r2
0c1af6ea add r3, r0
0c1af6ec movs r2, #0
0c1af6ee movs r0, #1
0c1af6f0 str r2, [r3]
0c1af6f2 pop {r4, r5, pc}
0c1ae9fc mov r7, r0
0c1ae9fe mov r8, r1
0c1aea00 mov r5, r2
0c1aea02 cmp r2, #0
0c1aea04 beq.w #0xc1aeb1c
0c1aea08 ldr r4, [r2, #8]
0c1aea0a cmp r4, #0
0c1aea0c beq.w #0xc1aeb4a
0c1aea10 lsls r6, r4, #0x1e
0c1aea12 bne.w #0xc1aeb40
0c1aea16 ldr r3, [r2, #0xc]
0c1aea18 cmp r3, #0x5b
0c1aea1a bls.w #0xc1aeb40
0c1aea1e ldrd r2, r6, [r5, #0x10]
0c1aea22 ldr.w sl, [r5, #0x18]
0c1aea26 cmp r2, #0
0c1aea28 beq.w #0xc1aeb5e
0c1aea2c lsls r0, r2, #0x1d
0c1aea2e bne.w #0xc1aeb40
0c1aea32 cmp r6, #0
0c1aea34 beq.w #0xc1aeb40
0c1aea38 cmp.w sl, #0
0c1aea3c beq.w #0xc1aeb74
0c1aea40 add.w r3, sl, #-1
0c1aea44 cmp r3, #0x37
0c1aea46 bhi #0xc1aeb40
0c1aea48 lsls r1, r6, #0x1d
0c1aea4a bne #0xc1aeb40
0c1aea4c cmp r6, #0x47
0c1aea4e bls #0xc1aeb40
0c1aea50 ldrd fp, r3, [r5]
0c1aea54 mov r5, r2
"""
POOLS = [
    (0x195070, (0x200CE1DC,)),
    (0x1950F0, (0x200CE1DC,)),
    (
        0x195354,
        (
            0x2C24CA14,
            0x200CE1DC,
            0x0C1AD091,
            0xFFC10F90,
            0xFFC10F5C,
            0x2C1C0B94,
        ),
    ),
    (
        0x19584C,
        (
            0x0C1AD4F9,
            0x200CE1DC,
        ),
    ),
    (0x195990, (0x0C1AD71D,)),
    (
        0x196E0C,
        (
            0x2C24CA14,
            0x0C1AC5DD,
            0x200CE1DC,
            0x0C1AD27D,
        ),
    ),
    (
        0x234A6C,
        (
            0x2C24CA94,
            0x2C24CAD0,
            0x2C24CAB8,
            0x00000010,
        ),
    ),
    (
        0x234A94,
        (
            0x2C1C2AB0,
            0x00000000,
            0x20149EFC,
            0x0000005C,
            0x2014AF58,
            0x00000400,
            0x00000001,
        ),
    ),
    (0x234AB8, (0x2C1BDA50,)),
    (
        0x234AC0,
        (
            0x20149D2C,
            0x00000034,
            0x20149D60,
            0x00000140,
        ),
    ),
    (
        0x234AD0,
        (
            0x2C1C54E0,
            0x00000000,
            0x20149EA0,
            0x0000005C,
            0x20149F58,
            0x00001000,
            0x00000028,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


def insert(rows, delay, name, period):
    # Traverse equal deadlines before insertion, matching the unsigned BLS.
    i = 0
    while i < len(rows) and rows[i][0] <= delay:
        delay -= rows[i][0]
        i += 1
    if i < len(rows):
        rows[i][0] -= delay
    rows.insert(i, [delay, name, period])


def tick(rows):
    if not rows:
        return []
    rows[0][0] -= 1
    due = []
    while rows and rows[0][0] == 0:
        _, name, period = rows.pop(0)
        due.append(name)
        if period:
            insert(rows, period, name, period)
    return due


def synthetic():
    rows = []
    for n, name, period in [(3, "A", 0), (5, "B", 0), (3, "C", 3), (7, "D", 0)]:
        insert(rows, n, name, period)
    need(rows == [[3, "A", 0], [0, "C", 3], [2, "B", 0], [2, "D", 0]], "ordered deltas")
    events = [tick(rows) for _ in range(9)]
    need(
        events == [[], [], ["A", "C"], [], ["B"], ["C"], ["D"], [], ["C"]],
        "same-tick drain and reinsertion",
    )
    print("Synthetic expiries at ticks 3: A,C; 5: B; 6: C; 7: D; 9: C.")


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
            actual.append(f"{item.address:08x} {item.mnemonic} {item.op_str}")
            for op in item.operands:
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    offset = ((item.address + 4) & ~3) + op.mem.disp - BASE
                    words[offset] = unpack_from("<I", d, offset)[0]
        need(pc == hi, f"last instruction of {lo:#x}")
    need(actual == EXPECTED.strip().splitlines(), "ordered creation, timer and callback paths")
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(
        words == {k: v for k, v in wanted.items() if k < 0x1A0000} and len(words) == 15,
        "15 literal words",
    )
    vbase = 0x2C018000
    cfg = words[0x195354] - vbase
    need(cfg == words[0x196E0C] - vbase == 0x234A14, "kernel config")
    idle, timer, queue, count = unpack_from("<4I", d, cfg + 0x58)
    need(
        (idle - vbase, timer - vbase, queue - vbase, count) == (0x234A94, 0x234AD0, 0x234AB8, 16),
        "queue and thread bindings",
    )
    for offset, value in wanted.items():
        need(unpack_from("<I", d, offset)[0] == value, "addressed object word")
    for addr, name in [(idle, b"idle"), (timer, b"timer"), (queue, b"systimer")]:
        need(d.startswith(name + b"\0", wanted[addr - vbase] - vbase), "object name")
    need(
        {words[k] for k in (0x195070, 0x1950F0, 0x195358, 0x195850, 0x196E14)} == {0x200CE1DC},
        "kernel state aliases",
    )
    need((words[0x19535C], words[0x195990]) == (0x0C1AD091, 0x0C1AD71D), "stored routine addresses")
    cb, cb_bytes, backing, total = unpack_from("<4I", d, queue - vbase + 8)
    stride = ((8 + 3) & ~3) + 12
    need(
        cb_bytes == 52 and cb + cb_bytes == backing and total == count * stride == 320,
        "queue backing sizes",
    )
    icb, ilen, ibase, isize, ip = unpack_from("<5I", d, idle - vbase + 8)
    tcb, tlen, tbase, tsize, tp = unpack_from("<5I", d, timer - vbase + 8)
    need(
        backing + total == tcb and tcb + tlen == icb and icb + ilen == tbase,
        "contiguous backing and control blocks",
    )
    need(tbase + tsize == ibase and ibase + isize == 0x2014B358, "adjacent timer and idle stacks")
    need((ip, tp) == (1, 40), "priorities")
    synthetic()
    print(
        "systimer: 16 slots x 20 bytes (8-byte callback pair + 12 bytes), separate 52-byte control block."
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
