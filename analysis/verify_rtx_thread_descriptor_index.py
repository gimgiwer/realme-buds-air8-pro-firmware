#!/usr/bin/env python3
"""Check thread descriptor references, static stack totals and the two ANC setup pools."""

from argparse import ArgumentParser
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import unpack_from

import verify_cp0_tail as terminal
import verify_rtos_threads as threads
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C0F60B8, 0x0C0F6142),
    (0x0C0F8BFC, 0x0C0F8C9A),
    (0x0C1B60C0, 0x0C1B60CA),
]
EXPECTED = """
0c0f60b8 movs r2, #0
0c0f60ba movs r0, #1
0c0f60bc push {r3, r4, r5, lr}
0c0f60be ldr r3, [pc, #0x84]
0c0f60c0 ldr r1, [pc, #0x84]
0c0f60c2 ldr r4, [pc, #0x88]
0c0f60c4 ldr r5, [pc, #0x88]
0c0f60c6 strb r2, [r3]
0c0f60c8 ldr r3, [pc, #0x88]
0c0f60ca strb r0, [r1]
0c0f60cc str r2, [r5]
0c0f60ce strb r2, [r4]
0c0f60d0 add.w r1, r3, #0x80
0c0f60d4 str r2, [r3, #4]!
0c0f60d8 cmp r3, r1
0c0f60da bne #0xc0f60d4
0c0f60dc ldr r4, [pc, #0x78]
0c0f60de ldr r3, [r4]
0c0f60e0 cbz r3, #0xc0f611e
0c0f60e2 ldr r4, [pc, #0x78]
0c0f60e4 bl #0xc0f6864
0c0f60e8 ldr r0, [r4]
0c0f60ea cbz r0, #0xc0f60f4
0c0f60ec bl #0xc1acee0
0c0f60f0 movs r3, #0
0c0f60f2 str r3, [r4]
0c0f60f4 movs r1, #0
0c0f60f6 ldr r0, [pc, #0x68]
0c0f60f8 bl #0xc1acddc
0c0f60fc str r0, [r4]
0c0f60fe cbz r0, #0xc0f6128
0c0f6100 ldr r4, [pc, #0x60]
0c0f6102 ldr r0, [r4]
0c0f6104 cbz r0, #0xc0f610e
0c0f6106 bl #0xc1aef38
0c0f610a cbnz r0, #0xc0f6138
0c0f610c str r0, [r4]
0c0f610e movs r1, #0
0c0f6110 ldr r0, [pc, #0x54]
0c0f6112 bl #0xc1acc3c
0c0f6116 str r0, [r4]
0c0f6118 cbz r0, #0xc0f6130
0c0f611a movs r0, #0
0c0f611c pop {r3, r4, r5, pc}
0c0f611e ldr r0, [pc, #0x4c]
0c0f6120 bl #0xc1acce8
0c0f6124 str r0, [r4]
0c0f6126 b #0xc0f60e2
0c0f6128 ldr r1, [pc, #0x44]
0c0f612a ldr r0, [pc, #0x48]
0c0f612c bl #0xc1b60c0
0c0f6130 ldr r1, [pc, #0x3c]
0c0f6132 ldr r0, [pc, #0x44]
0c0f6134 bl #0xc1b60c0
0c0f6138 mov r2, r0
0c0f613a ldr r1, [pc, #0x34]
0c0f613c ldr r0, [pc, #0x3c]
0c0f613e bl #0xc1b60c0
0c0f8bfc mov.w ip, #0
0c0f8c00 movs r3, #1
0c0f8c02 push {r4, lr}
0c0f8c04 ldr r2, [pc, #0x94]
0c0f8c06 ldr r4, [pc, #0x98]
0c0f8c08 ldr r0, [pc, #0x98]
0c0f8c0a ldr r1, [pc, #0x9c]
0c0f8c0c strb.w ip, [r2]
0c0f8c10 ldr r2, [r4]
0c0f8c12 strb r3, [r0]
0c0f8c14 strb r3, [r1]
0c0f8c16 cmp r2, #0
0c0f8c18 beq #0xc0f8c88
0c0f8c1a movs r1, #0
0c0f8c1c ldr r0, [pc, #0x8c]
0c0f8c1e bl #0xc1acc3c
0c0f8c22 mov r2, r0
0c0f8c24 ldr r3, [pc, #0x88]
0c0f8c26 movs r1, #0
0c0f8c28 ldr r0, [pc, #0x88]
0c0f8c2a str r2, [r3]
0c0f8c2c bl #0xc1acddc
0c0f8c30 ldr r3, [pc, #0x84]
0c0f8c32 str r0, [r3]
0c0f8c34 cbz r0, #0xc0f8c94
0c0f8c36 movs r4, #0
0c0f8c38 ldr r3, [pc, #0x80]
0c0f8c3a strb r4, [r3]
0c0f8c3c bl #0xc0ad264
0c0f8c40 ldr r0, [pc, #0x7c]
0c0f8c42 bl #0xc0f8b4c
0c0f8c46 bl #0xc0f9938
0c0f8c4a bl #0xc0f8cec
0c0f8c4e bl #0xc0f9808
0c0f8c52 movs r0, #1
0c0f8c54 bl #0xc0b044c
0c0f8c58 movs r0, #0xc
0c0f8c5a bl #0xc0b0e9c
0c0f8c5e mov r0, r4
0c0f8c60 bl #0xc0f8464
0c0f8c64 mov r0, r4
0c0f8c66 bl #0xc0f87f4
0c0f8c6a movs r0, #0xc8
0c0f8c6c bl #0xc0f87f8
0c0f8c70 movs r0, #0xc8
0c0f8c72 bl #0xc0f87fc
0c0f8c76 ldr r0, [pc, #0x4c]
0c0f8c78 bl #0xc0b0eec
0c0f8c7c ldr r3, [pc, #0x48]
0c0f8c7e strb r4, [r3]
0c0f8c80 bl #0xc0f7fd4
0c0f8c84 mov r0, r4
0c0f8c86 pop {r4, pc}
0c0f8c88 movw r0, #0xbb80
0c0f8c8c bl #0xc09f2a8
0c0f8c90 str r0, [r4]
0c0f8c92 b #0xc0f8c1a
0c0f8c94 ldr r0, [pc, #0x34]
0c0f8c96 bl #0xc1b60c0
0c1b60c0 push {r0}
0c1b60c2 ldr r0, [pc, #8]
0c1b60c4 mov ip, r0
0c1b60c6 pop {r0}
0c1b60c8 bx ip
"""
POOLS = [
    (
        0x0DE144,
        (
            0x200E70E1,
            0x200CA838,
            0x200E70E2,
            0x200E7174,
            0x200E70F0,
            0x200E3884,
            0x200E3888,
            0x2C21D808,
            0x200E388C,
            0x2C21D854,
            0x2C21D844,
            0x2C1B6CC0,
            0x2C1C0598,
            0x2C1C05DC,
            0x2C1C05B4,
        ),
    ),
    (
        0x0E0C9C,
        (
            0x200F6D42,
            0x200F6D44,
            0x200F6D40,
            0x200CC2E0,
            0x2C21DA50,
            0x200F6D1C,
            0x2C21DA14,
            0x200F6D14,
            0x200F6D18,
            0x200CE300,
            0x2C21D9DC,
            0x200F6D41,
            0x2C1C0824,
        ),
    ),
    (0x19E0CC, (0x002B4A49,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


# Name, LDR site, literal, record, NUL-terminated label (all file offsets),
# reserved stack bytes, priority, raw tail word, newly classified R/L/N.
INDEX = [
    ("qc_thread", 0x0678AA, 0x0678CC, 0x1C0388, 0x1A0E10, 3072, 24, 1, "RLN"),
    ("core_bridge_rx_thread", 0x0DCEC8, 0x0DCF24, 0x205740, 0x1A18AC, 4608, 40, 1, "N"),
    ("core_bridge_tx_thread", 0x0DCED2, 0x0DCF28, 0x205768, 0x1A1894, 2560, 40, 1, "N"),
    ("app_anc_assist", 0x0DE110, 0x0DE168, 0x205854, 0x1A18D0, 2048, 40, 1, "RL"),
    ("app_anc", 0x0E0C1C, 0x0E0CAC, 0x205A50, 0x1A18E0, 2048, 24, 1, "RL"),
    ("BT_SYNC", 0x0E2B70, 0x0E2BAC, 0x205D6C, 0x1A1928, 2048, 48, 1, "RLN"),
    ("app_thread", 0x0E72A6, 0x0E72C4, 0x206008, 0x1A1AAC, 3072, 40, 1, "RL"),
    ("app_audio_thread", 0x0E9042, 0x0E9060, 0x206520, 0x1A1AB8, 3072, 40, 1, "RL"),
    ("capsensor_thread", 0x0F38EE, 0x0F38FC, 0x207444, 0x1A2994, 2048, 40, 1, "RL"),
    ("tws_ctrl", 0x1189E4, 0x118A1C, 0x20887C, 0x1A3D34, 4032, 40, 1, "RLN"),
    ("gfps_thread", 0x11DD7A, 0x11DDBC, 0x208A80, 0x1A3E14, 4096, 24, 1, "RLN"),
    ("ai_thread", 0x11EB32, 0x11EB70, 0x208C48, 0x1A3FAC, 4096, 32, 1, "RL"),
    ("ai_voice", 0x11F8CC, 0x11F900, 0x208D44, 0x1A3FD4, 14336, 32, 1, "RL"),
    ("voice_share", 0x1210C8, 0x1210E4, 0x208E1C, 0x1A4000, 3072, 32, 1, "RL"),
    ("ota_rx", 0x121B84, 0x121BB0, 0x208F68, 0x1A400C, 4096, 32, 2, "RLN"),
    ("communication_server", 0x1276D6, 0x127704, 0x209284, 0x1A4128, 2560, 24, 1, "RLN"),
    ("bes_bt_main", 0x13A75E, 0x13A798, 0x209F54, 0x1A4B60, 8704, 40, 1, "RLN"),
    ("hci_rx_thread", 0x13BAB2, 0x13BAF8, 0x209FE0, 0x1A4B6C, 2048, 40, 1, "RLN"),
    ("audio_flinger", 0x18CA2E, 0x18CAAC, 0x20BA64, 0x1A5858, 10240, 48, 1, ""),
    ("audio_flinger_cap", 0x18CA52, 0x18CAB4, 0x20BA3C, 0x1A5844, 10240, 40, 1, ""),
    ("app_prompt_handler", 0x194114, 0x19415C, 0x234974, 0x1A596C, 1536, 40, 1, "L"),
]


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
    need(actual == EXPECTED.strip().splitlines(), "ordered ANC startup sites and terminal veneer")
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(words) == 29, "28 ANC literals and one veneer pointer")
    need(words[0x19E0CC] == 0x002B4A49, "terminal destination")
    terminal.verify(d)
    need(len(INDEX) == len(threads.WRAPPED) == 21, "wrapped site count")
    rows = threads.verify(d)[: len(INDEX)]
    need(len(rows) == 21, "data references matched to call sites")
    by_priority = {}
    tails = {}
    reservations = []
    spans = []
    for row, spec in zip(rows, INDEX):
        name, call, attr, entry, _, stack, n, prio = row
        key, pc, lit, p, label, size, priority, tail, added = spec
        need((name, n, prio) == (key, size, priority), f"{key} stack and priority")
        need(
            threads.WRAPPED[pc] == name
            and call == pc + 2 + len(bytes.fromhex(threads.STORES.get(name, ""))),
            f"{key} site",
        )
        ins = unpack_from("<H", d, pc)[0]
        need(ins >> 8 == 0x48 and ((pc + 4) & ~3) + 4 * (ins & 255) == lit, f"{key} LDR r0")
        need(unpack_from("<I", d, lit)[0] == threads.FLASH + p == attr - 4, f"{key} record")
        fields = unpack_from("<10I", d, p)
        need(
            fields == (entry, threads.FLASH + label, 0, 0, 0, stack, n, prio, tail, 0),
            f"{key} ten words",
        )
        need(
            d[label : label + len(name) + 1] == name.encode("ascii") + b"\x00", f"{key} terminator"
        )
        count, total = by_priority.get(prio, (0, 0))
        by_priority[prio] = count + 1, total + n
        tails[tail] = tails.get(tail, 0) + 1
        reservations.append((stack, stack + n))
        for tag, start, width in (("R", p, 40), ("L", lit, 4), ("N", label, len(name) + 1)):
            if tag in added:
                spans.append((start, start + width, tag))
    need(
        by_priority == {24: (4, 11776), 32: (4, 25600), 40: (11, 43968), 48: (2, 12288)},
        "four priority groups",
    )
    need(tails == {1: 20, 2: 1}, "raw tail histogram")
    reservations.sort()
    need(all(a[1] <= b[0] for a, b in pairwise(reservations)), "disjoint stacks")
    need(sum(b - a for a, b in reservations) == 93632, "wrapped stack subtotal")
    more = [(0x0DE144, 0x0DE168), (0x0DE16C, 0x0DE180), (0x0E0C9C, 0x0E0CAC), (0x0E0CB0, 0x0E0CD0)]
    extra = {x for lo, hi in more for x in range(lo, hi, 4)}
    need(set(words) == extra | {0x0DE168, 0x0E0CAC, 0x19E0CC}, "two embedded descriptor literals")
    spans.extend((a, b, "P") for a, b in more)
    spans.sort()
    need(all(a[1] <= b[0] for a, b in pairwise(spans)), "disjoint file spans")
    groups = {t: [b - a for a, b, k in spans if k == t] for t in "RLNP"}
    need(
        [(len(v), sum(v)) for v in groups.values()] == [(16, 640), (17, 68), (10, 137), (4, 104)],
        "data subtotals",
    )
    print(
        "21 wrapped threads, 93632 reserved bytes; 28 ANC setup words (two descriptor references); 47 disjoint spans, 949 file bytes"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
