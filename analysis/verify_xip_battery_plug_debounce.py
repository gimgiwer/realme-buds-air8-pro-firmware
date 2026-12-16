#!/usr/bin/env python3
"""Check battery plug-event qualification under stable and changing readings."""

from argparse import ArgumentParser
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C0FC388, 0x0C0FC4DA),
    (0x0C0FC4F8, 0x0C0FC522),
    (0x0C0FC840, 0x0C0FC848),
    (0x0C0FC850, 0x0C0FC854),
    (0x0C0FC874, 0x0C0FC87A),
    (0x0C0FC8B0, 0x0C0FC8E8),
    (0x0C0FCADA, 0x0C0FCAEE),
    (0x0C0FCB30, 0x0C0FCB40),
    (0x0C1ACCD8, 0x0C1ACCE6),
    (0x0C0A1960, 0x0C0A1982),
    (0x0C0A1900, 0x0C0A190A),
]
EXPECTED = """
0c0fc388 push {r4, r5, r6, lr}
0c0fc38a sub sp, #0x30
0c0fc38c bl #0xc0a1960
0c0fc390 ldr r3, [pc, #0x148]
0c0fc392 ldr r2, [r3]
0c0fc394 cmp r0, #0
0c0fc396 bne #0xc0fc40e
0c0fc398 cmp r2, #1
0c0fc39a beq #0xc0fc3c4
0c0fc39c movs r6, #1
0c0fc39e ldr r5, [pc, #0x140]
0c0fc3a0 mov r4, r0
0c0fc3a2 str r0, [r5]
0c0fc3a4 str r6, [r3]
0c0fc3a6 bl #0xc07f6c4
0c0fc3aa cmp r0, #0
0c0fc3ac bne #0xc0fc482
0c0fc3ae ldr r3, [r5]
0c0fc3b0 cmp r3, #2
0c0fc3b2 bhi #0xc0fc3d0
0c0fc3b4 movs r1, #0x96
0c0fc3b6 ldr r3, [pc, #0x12c]
0c0fc3b8 ldr r0, [r3]
0c0fc3ba add sp, #0x30
0c0fc3bc pop.w {r4, r5, r6, lr}
0c0fc3c0 b.w #0xc1ad398
0c0fc3c4 ldr r2, [pc, #0x118]
0c0fc3c6 ldr r3, [r2]
0c0fc3c8 adds r3, #1
0c0fc3ca cmp r3, #2
0c0fc3cc str r3, [r2]
0c0fc3ce bls #0xc0fc3b4
0c0fc3d0 ldr r3, [pc, #0x114]
0c0fc3d2 ldrb r3, [r3]
0c0fc3d4 cmp r3, #0x50
0c0fc3d6 bne #0xc0fc428
0c0fc3d8 bl #0xc1b6290
0c0fc3dc ldr r3, [pc, #0x10c]
0c0fc3de str r0, [r3]
0c0fc3e0 bl #0xc07f6c4
0c0fc3e4 cbnz r0, #0xc0fc436
0c0fc3e6 mov.w r1, #0x10001
0c0fc3ea movs r2, #2
0c0fc3ec movs r3, #0
0c0fc3ee mov r0, sp
0c0fc3f0 str r3, [sp, #0x18]
0c0fc3f2 str r1, [sp, #0x14]
0c0fc3f4 str r2, [sp, #0xc]
0c0fc3f6 bl #0xc0ff21c
0c0fc3fa ldr r0, [pc, #0xf4]
0c0fc3fc bl #0xc0a1900
0c0fc400 ldr r3, [pc, #0xe0]
0c0fc402 ldr r0, [r3]
0c0fc404 add sp, #0x30
0c0fc406 pop.w {r4, r5, r6, lr}
0c0fc40a b.w #0xc1ad3bc
0c0fc40e cbz r2, #0xc0fc440
0c0fc410 movs r2, #0
0c0fc412 ldr r1, [pc, #0xcc]
0c0fc414 str r2, [r3]
0c0fc416 str r2, [r1]
0c0fc418 movs r1, #0x32
0c0fc41a ldr r3, [pc, #0xc8]
0c0fc41c ldr r0, [r3]
0c0fc41e add sp, #0x30
0c0fc420 pop.w {r4, r5, r6, lr}
0c0fc424 b.w #0xc1ad398
0c0fc428 ldr r3, [pc, #0xc8]
0c0fc42a movs r2, #0
0c0fc42c movs r1, #1
0c0fc42e ldrb r0, [r3]
0c0fc430 bl #0xc0972cc
0c0fc434 b #0xc0fc3d8
0c0fc436 bl #0xc13f7f0
0c0fc43a mov.w r1, #0x10001
0c0fc43e b #0xc0fc3ea
0c0fc440 ldr r2, [pc, #0x9c]
0c0fc442 ldr r3, [r2]
0c0fc444 adds r3, #1
0c0fc446 cmp r3, #2
0c0fc448 str r3, [r2]
0c0fc44a bls #0xc0fc418
0c0fc44c bl #0xc07f6c4
0c0fc450 cbnz r0, #0xc0fc476
0c0fc452 ldr r3, [pc, #0x94]
0c0fc454 ldrb r3, [r3]
0c0fc456 cmp r3, #0x50
0c0fc458 beq #0xc0fc470
0c0fc45a movs r2, #1
0c0fc45c ldr r3, [pc, #0x94]
0c0fc45e mov r1, r2
0c0fc460 ldrb r0, [r3]
0c0fc462 bl #0xc0972cc
0c0fc466 bl #0xc0881d4
0c0fc46a mov.w r1, #0x10000
0c0fc46e b #0xc0fc3ea
0c0fc470 mov.w r1, #0x10000
0c0fc474 b #0xc0fc3ea
0c0fc476 movs r0, #1
0c0fc478 bl #0xc076930
0c0fc47c bl #0xc13f850
0c0fc480 b #0xc0fc452
0c0fc482 bl #0xc07b9a8
0c0fc486 bl #0xc07afbc
0c0fc48a cbz r0, #0xc0fc4b8
0c0fc48c movw r3, #0xea6
0c0fc490 ldr r6, [pc, #0x58]
0c0fc492 ldrh r2, [r6, #6]
0c0fc494 cmp r2, r3
0c0fc496 bls #0xc0fc4b0
0c0fc498 bl #0xc07b9a8
0c0fc49c cmp r0, #0x31
0c0fc49e bls #0xc0fc4b0
0c0fc4a0 movw r3, #0xf6d
0c0fc4a4 ldrh r2, [r6, #6]
0c0fc4a6 cmp r2, r3
0c0fc4a8 bhi #0xc0fc4ca
0c0fc4aa bl #0xc13f850
0c0fc4ae b #0xc0fc3ae
0c0fc4b0 movs r0, #1
0c0fc4b2 bl #0xc076930
0c0fc4b6 b #0xc0fc4aa
0c0fc4b8 mov r0, r6
0c0fc4ba bl #0xc076930
0c0fc4be bl #0xc13f850
0c0fc4c2 ldr r3, [r5]
0c0fc4c4 cmp r3, #2
0c0fc4c6 bhi #0xc0fc3d0
0c0fc4c8 b #0xc0fc3b4
0c0fc4ca bl #0xc07b9a8
0c0fc4ce cmp r0, #0x31
0c0fc4d0 bls #0xc0fc4aa
0c0fc4d2 mov r0, r4
0c0fc4d4 bl #0xc076930
0c0fc4d8 b #0xc0fc4aa
0c0fc4f8 push {r4, lr}
0c0fc4fa mov r4, r0
0c0fc4fc sub sp, #0x30
0c0fc4fe movs r0, #0
0c0fc500 bl #0xc0a1900
0c0fc504 clz r3, r4
0c0fc508 movs r1, #2
0c0fc50a movs r2, #0
0c0fc50c lsrs r3, r3, #5
0c0fc50e orr r3, r3, #0x50000
0c0fc512 mov r0, sp
0c0fc514 str r1, [sp, #0xc]
0c0fc516 str r2, [sp, #0x18]
0c0fc518 str r3, [sp, #0x14]
0c0fc51a bl #0xc0ff21c
0c0fc51e add sp, #0x30
0c0fc520 pop {r4, pc}
0c0fc840 push.w {r4, r5, r6, r7, r8, sb, lr}
0c0fc844 sub sp, #0xc
0c0fc846 ldr r7, [r0]
0c0fc850 ubfx r8, r7, #0x10, #8
0c0fc874 cmp.w r8, #5
0c0fc878 beq #0xc0fc8b0
0c0fc8b0 bl #0xc0a1960
0c0fc8b4 cbnz r0, #0xc0fc8ce
0c0fc8b6 movs r3, #1
0c0fc8b8 ldr r1, [pc, #0x34]
0c0fc8ba ldr r2, [pc, #0x38]
0c0fc8bc ldr r0, [r1]
0c0fc8be ldr r1, [pc, #0x38]
0c0fc8c0 str r3, [r2]
0c0fc8c2 str r3, [r1]
0c0fc8c4 movs r1, #0x96
0c0fc8c6 bl #0xc1ad398
0c0fc8ca ldr r4, [pc, #0x20]
0c0fc8cc b #0xc0fc884
0c0fc8ce movs r1, #0
0c0fc8d0 movs r2, #1
0c0fc8d2 ldr r3, [pc, #0x20]
0c0fc8d4 ldr r0, [pc, #0x18]
0c0fc8d6 str r1, [r3]
0c0fc8d8 ldr r3, [pc, #0x1c]
0c0fc8da movs r1, #0x32
0c0fc8dc ldr r0, [r0]
0c0fc8de str r2, [r3]
0c0fc8e0 ldr r4, [pc, #8]
0c0fc8e2 bl #0xc1ad398
0c0fc8e6 b #0xc0fc884
0c0fcada ldr r4, [pc, #0x18]
0c0fcadc ldr r1, [r4]
0c0fcade cmp r1, #0
0c0fcae0 bne #0xc0fca2e
0c0fcae2 ldr r2, [pc, #0x30]
0c0fcae4 ldr r0, [pc, #0x30]
0c0fcae6 bl #0xc1accd8
0c0fcaea str r0, [r4]
0c0fcaec b #0xc0fca2e
0c0fcb30 ldr r3, [pc, #0xc]
0c0fcb32 ldrb r3, [r3, #4]
0c0fcb34 cmp r3, #1
0c0fcb36 beq #0xc0fcb3e
0c0fcb38 movs r2, #0
0c0fcb3a ldr r3, [pc, #8]
0c0fcb3c str r2, [r3]
0c0fcb3e bx lr
0c1accd8 mov r3, r0
0c1accda cbz r0, #0xc1acce4
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
0c1acce4 bx lr
0c0a1960 push {lr}
0c0a1962 sub sp, #0xc
0c0a1964 add.w r1, sp, #6
0c0a1968 movw r0, #0x305e
0c0a196c bl #0xc09fa14
0c0a1970 ldrh.w r0, [sp, #6]
0c0a1974 eor r0, r0, #4
0c0a1978 ubfx r0, r0, #2, #1
0c0a197c add sp, #0xc
0c0a197e ldr pc, [sp], #4
0c0a1900 push {r4, r5, lr}
0c0a1902 ldr r3, [pc, #0x54]
0c0a1904 mov r4, r0
0c0a1906 sub sp, #0xc
0c0a1908 str r0, [r3]
"""
POOLS = [
    (0x089958, (0x200D8D34,)),
    (
        0x0E44DC,
        (
            0x200F8100,
            0x200F80FC,
            0x200F8104,
            0x2C253268,
            0x200F80AC,
            0x0C0FC4F9,
            0x2C253264,
        ),
    ),
    (
        0x0E48EC,
        (
            0x200F80AC,
            0x200F8104,
            0x200F8100,
            0x200F80FC,
        ),
    ),
    (0x0E4AF4, (0x200F8104,)),
    (
        0x0E4B14,
        (
            0x200F8100,
            0x2C21DE8C,
        ),
    ),
    (
        0x0E4B40,
        (
            0x200F80AC,
            0x200F80FC,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def local_sample(value):
    """Project only the single bit used by the local reader."""
    helper = ((value ^ 4) >> 2) & 1
    return int(helper == 0)


def visit(was, count, now):
    if was != now:
        count = 0
    else:
        count += 1
    if count > 2:
        return now, count, None, 0x10000 | now
    return now, count, 150 if now else 50, None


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
        "debounce input, direction, retries, counter stores and message fields",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(wanted) == 17, "seventeen literal words")
    need(
        words[0xE4B18] == FLASH + 0x205E8C
        and words[0xE4AF4] == words[0xE48F0] == words[0xE44E4] == 0x200F8104,
        "descriptor and timer handle",
    )
    need(words[0xE4B14] == words[0xE48F4] == words[0xE44DC] == 0x200F8100, "candidate slot")
    need(words[0xE44E0] == words[0xE48F8] == words[0xE4B44] == 0x200F80FC, "counter slot")
    need(
        words[0xE48EC] == words[0xE44EC] == words[0xE4B40] == 0x200F80AC,
        "driver state and other count writer",
    )
    need(words[0x89958] == 0x200D8D34 and words[0xE44F0] == 0xC0FC4F9, "callback and callback slot")
    need(
        unpack_from("<5I", d, 0x205E8C) == (0xC0FC389, FLASH + 0x1A19C0, 0, 0, 0),
        "timer attributes and callback",
    )
    need(d[0x1A19C0:0x1A19DF] == b"APP_BATTERY_PLUGINOUT_DEBOUNCE\0", "timer name")
    need(all(local_sample(w) == (w >> 2) & 1 for w in range(65536)), "one-bit projection")
    outcomes = [0, 0, 0, 0, 0, 0, 0]
    for series in product((0, 1), repeat=7):
        candidate = series[0]
        count = 1
        delay = 150 if candidate else 50
        elapsed = 0
        run = 1
        for n, now in enumerate(series[1:], 1):
            elapsed += delay
            candidate, count, delay, event = visit(candidate, count, now)
            run = run + 1 if now == series[n - 1] else 1
            first = now == series[0] and run == n + 1
            expected = run if first else run - 1
            need(count == expected, "run length less the change visit after reversal")
            if expected >= 3:
                need(event == 0x10000 + now and delay is None, "confirmed event and timer stop")
                if n == 2:
                    need(elapsed == (300 if now else 100), "unchanged initial reading")
                outcomes[n - 1] += 1
                break
            need(
                event is None and delay == (150 if now else 50),
                "retry period follows current reading",
            )
        else:
            outcomes[-1] += 1
    need(outcomes == [0, 32, 0, 8, 8, 6, 74], "first confirmation histogram")
    print(
        "Battery plug debounce: all 128 seven-reading histories, first confirmations at visits 1..6 and unsettled:",
        outcomes,
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
