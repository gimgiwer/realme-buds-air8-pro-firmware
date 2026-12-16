#!/usr/bin/env python3
"""Check the boot clock request and ordinary active-owner arbitration."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C0FD040, 0x0C0FD048),
    (0x0C0FD79C, 0x0C0FD7A0),
    (0x0C0FD7EE, 0x0C0FD808),
    (0x0C0FDAAE, 0x0C0FDABE),
    (0x0C0FEE38, 0x0C0FEE4C),
    (0x0C0FEE80, 0x0C0FEE88),
    (0x0C09AA44, 0x0C09AB3E),
    (0x0C1ACCD8, 0x0C1ACCE6),
]
EXPECTED = """
0c0fd040 movs r1, #0
0c0fd042 movs r0, #0x1b
0c0fd044 b.w #0xc0fee38
0c0fd79c ldr.w fp, [pc, #0x144]
0c0fd7ee ldr.w r0, [fp]
0c0fd7f2 cmp r0, #0
0c0fd7f4 beq.w #0xc0fdaae
0c0fd7f8 movw r1, #0x2710
0c0fd7fc bl #0xc1ad398
0c0fd800 movs r1, #0xb
0c0fd802 movs r0, #0x1b
0c0fd804 bl #0xc0fee38
0c0fdaae mov r2, r0
0c0fdab0 mov r1, r0
0c0fdab2 ldr r0, [pc, #0x10c]
0c0fdab4 bl #0xc1accd8
0c0fdab8 str.w r0, [fp]
0c0fdabc b #0xc0fd7f8
0c0fee38 push {r3, r4, r5, r6, r7, lr}
0c0fee3a movs r3, #1
0c0fee3c ldr r4, [pc, #0x178]
0c0fee3e lsls r3, r0
0c0fee40 ands r4, r3
0c0fee42 asrs r3, r3, #0x1f
0c0fee44 and r3, r3, #0x80
0c0fee48 orrs r3, r4
0c0fee4a beq #0xc0fee80
0c0fee80 pop.w {r3, r4, r5, r6, r7, lr}
0c0fee84 b.w #0xc09aa44
0c09aa44 cmp r0, #0x2f
0c09aa46 bhi #0xc09aa86
0c09aa48 cmp r1, #0xb
0c09aa4a push {r3, r4, r5, r6, r7, lr}
0c09aa4c mov r7, r1
0c09aa4e bhi #0xc09aa82
0c09aa50 mov r4, r0
0c09aa52 mrs r6, basepri
0c09aa56 movs r3, #0x40
0c09aa58 msr basepri, r3
0c09aa5c ldr r5, [pc, #0xe0]
0c09aa5e ldrb r2, [r5]
0c09aa60 cmp r2, #0x2f
0c09aa62 bhi #0xc09aacc
0c09aa64 ldr r3, [pc, #0xdc]
0c09aa66 ldrb r0, [r3, r2]
0c09aa68 cmp r7, r0
0c09aa6a strb r7, [r3, r4]
0c09aa6c beq #0xc09aac8
0c09aa6e bhi #0xc09aa8a
0c09aa70 ldrb r2, [r5]
0c09aa72 cmp r2, r4
0c09aa74 beq #0xc09ab12
0c09aa76 cmp r2, #0x30
0c09aa78 beq #0xc09aad4
0c09aa7a msr basepri, r6
0c09aa7e movs r0, #0
0c09aa80 pop {r3, r4, r5, r6, r7, pc}
0c09aa82 movs r0, #2
0c09aa84 pop {r3, r4, r5, r6, r7, pc}
0c09aa86 movs r0, #1
0c09aa88 bx lr
0c09aa8a cmp r7, #0
0c09aa8c it eq
0c09aa8e moveq r7, #3
0c09aa90 ldr r3, [pc, #0xb4]
0c09aa92 mov r1, r7
0c09aa94 ldrb r3, [r3]
0c09aa96 strb r4, [r5]
0c09aa98 cmp r7, r3
0c09aa9a it lo
0c09aa9c movlo r1, r3
0c09aa9e cmp r0, #0
0c09aaa0 it eq
0c09aaa2 moveq r0, #3
0c09aaa4 cmp r0, r3
0c09aaa6 it lo
0c09aaa8 movlo r0, r3
0c09aaaa uxtb r5, r1
0c09aaac uxtb r4, r0
0c09aaae cmp r4, r5
0c09aab0 beq #0xc09aa7a
0c09aab2 mov r0, r5
0c09aab4 bl #0xc1b5460
0c09aab8 mov r0, r4
0c09aaba mov r1, r5
0c09aabc bl #0xc09b6e8
0c09aac0 mov r0, r5
0c09aac2 bl #0xc09b30c
0c09aac6 b #0xc09aa7a
0c09aac8 strb r4, [r5]
0c09aaca b #0xc09aa7a
0c09aacc bl #0xc1b62d0
0c09aad0 ldr r3, [pc, #0x70]
0c09aad2 b #0xc09aa68
0c09aad4 strb r4, [r5]
0c09aad6 cmp r7, #0
0c09aad8 it eq
0c09aada moveq r7, #3
0c09aadc ldr r3, [pc, #0x68]
0c09aade mov r1, r7
0c09aae0 ldrb r3, [r3]
0c09aae2 cmp r7, r3
0c09aae4 it lo
0c09aae6 movlo r1, r3
0c09aae8 cmp r0, #0
0c09aaea it eq
0c09aaec moveq r0, #3
0c09aaee cmp r0, r3
0c09aaf0 it lo
0c09aaf2 movlo r0, r3
0c09aaf4 uxtb r5, r1
0c09aaf6 uxtb r4, r0
0c09aaf8 cmp r4, r5
0c09aafa beq #0xc09aa7a
0c09aafc mov r0, r5
0c09aafe bl #0xc09b30c
0c09ab02 mov r0, r4
0c09ab04 mov r1, r5
0c09ab06 bl #0xc09b6d0
0c09ab0a mov r0, r5
0c09ab0c bl #0xc1b5460
0c09ab10 b #0xc09aa7a
0c09ab12 ldrb r7, [r3]
0c09ab14 mov.w ip, #0
0c09ab18 movs r3, #1
0c09ab1a ldr r4, [pc, #0x28]
0c09ab1c ldrb r2, [r4, #1]!
0c09ab20 cmp r2, r7
0c09ab22 it hi
0c09ab24 uxtbhi.w ip, r3
0c09ab28 add.w r3, r3, #1
0c09ab2c it hi
0c09ab2e movhi r7, r2
0c09ab30 cmp r3, #0x30
0c09ab32 bne #0xc09ab1c
0c09ab34 cmp r7, r0
0c09ab36 strb.w ip, [r5]
0c09ab3a beq #0xc09aa7a
0c09ab3c b #0xc09aad6
0c1accd8 mov r3, r0
0c1accda cbz r0, #0xc1acce4
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
0c1acce4 bx lr
"""
POOLS = [
    (
        0x082B40,
        (
            0x200B96F0,
            0x200B9AC8,
            0x200B96F1,
        ),
    ),
    (0x0E58E4, (0x200F8120,)),
    (0x0E5BC0, (0x2C21DF24,)),
    (0x0E6FB8, (0x30468000,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def effective(request, floor):
    return max(3 if request == 0 else request, floor)


def request(values, owner, slot, level, floor):
    """Ordinary path with an existing valid owner of a maximum request."""
    old = values[owner]
    new = list(values)
    new[slot] = level
    if level >= old:
        owner = slot
    elif slot == owner:
        owner = 0
        for i in range(1, 48):
            if new[i] > new[owner]:
                owner = i
    return new, owner, effective(old, floor), effective(new[owner], floor)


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
        "timer descriptor, request arguments and vote comparisons",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(words) == 6, "six loaded words")
    need(
        words[0xE58E4] == 0x200F8120 and words[0xE5BC0] == FLASH + 0x205F24,
        "timer handle and descriptor",
    )
    need(
        unpack_from("<5I", d, 0x205F24) == (0xC0FD041, FLASH + 0x1A19E0, 0, 0, 0),
        "timer and callback",
    )
    need(
        d[0x1A19E0:0x1A1A18] == b"APP_STAYING_AT_HIGHEST_FREQ_AFTER_BOOT_UP_TIMEOUT_TIMER\0",
        "timer name",
    )
    need(words[0xE6FB8] == 0x30468000 and (words[0xE6FB8] & (1 << 27)) == 0, "slot 27 direct route")
    need(
        words[0x82B40] == 0x200B96F0
        and words[0x82B48] == 0x200B96F1
        and words[0x82B44] == 0x200B9AC8,
        "owner, floor and array",
    )
    need(
        words[0x82B40] - 0x200B0200 + 0x20B0 == 0xB5A0 and d[0xB5A0:0xB5A2] == bytes((48, 0)),
        "stored sentinel and floor, not necessarily runtime values",
    )
    cases = 0
    for other in range(48):
        if other == 27:
            continue
        for competitor in range(12):
            values = [0] * 48
            values[other] = competitor
            for floor in range(12):
                raised, owner, _, up = request(values, other, 27, 11, floor)
                need(owner == 27 and up == 11, "highest vote or tie")
                lowered, winner, _, down = request(raised, owner, 27, 0, floor)
                need(winner == lowered.index(max(lowered)), "first maximum on rescan")
                need(down == max(floor, competitor or 3), "apply floor after the zero substitution")
                cases += 1
    values = [0] * 48
    values[3] = values[27] = values[42] = 11
    need(request(values, 27, 27, 0, 0)[1:] == (3, 11, 11), "two equal competitors keep the level")
    need(request(values, 42, 27, 0, 0)[1:] == (42, 11, 11), "release by non-owner")
    need(request(values, 42, 27, 11, 0)[1:] == (27, 11, 11), "new equal vote replaces the owner")
    print(
        "Boot request 27: 11 after timer start, 0 at expiry;",
        cases,
        "single-competitor cases and separate tie controls",
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
