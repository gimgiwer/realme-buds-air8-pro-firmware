#!/usr/bin/env python3
"""Check the separate wear cooldown, timestamp test and delayed media callbacks."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_ram1_audio as ram1
import verify_xip_app_timer_queue as queue
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C081A18, 0x0C081A24),
    (0x0C081D0C, 0x0C081D48),
    (0x0C081D54, 0x0C081D60),
    (0x0C081D64, 0x0C081D6A),
    (0x0C081E44, 0x0C081E76),
    (0x0C081E7C, 0x0C081E86),
    (0x0C081EF0, 0x0C081F0E),
    (0x0C081C38, 0x0C081C64),
    (0x0C081C6C, 0x0C081C96),
    (0x0C0F9EE4, 0x0C0F9EF4),
    (0x0C14B66A, 0x0C14B674),
    (0x0C14B74E, 0x0C14B762),
    (0x0C1B6290, 0x0C1B629A),
    (0x0C1B63B0, 0x0C1B63BA),
    (0x0C08072C, 0x0C08073A),
    (0x0C081DF8, 0x0C081E16),
    (0x0C081ED6, 0x0C081EE0),
    (0x0C081F0E, 0x0C081F22),
]
EXPECTED = """
0c081a18 movs r3, #0
0c081a1a ldr r1, [pc, #8]
0c081a1c ldr r2, [pc, #8]
0c081a1e strb r3, [r1]
0c081a20 strb r3, [r2]
0c081a22 bx lr
0c081d0c push {lr}
0c081d0e sub sp, #0xc
0c081d10 cbz r0, #0xc081d3c
0c081d12 movs r0, #1
0c081d14 movs r2, #0
0c081d16 ldr r1, [pc, #0x30]
0c081d18 ldr r3, [pc, #0x30]
0c081d1a strb r0, [r1]
0c081d1c strb r2, [r3]
0c081d1e ldr r1, [pc, #0x30]
0c081d20 movs r0, #1
0c081d22 bl #0xc07b87c
0c081d26 movs r1, #0
0c081d28 movw r2, #0x5dc
0c081d2c mov r0, r1
0c081d2e ldr r3, [pc, #0x20]
0c081d30 str r1, [sp]
0c081d32 bl #0xc07b6dc
0c081d36 add sp, #0xc
0c081d38 ldr pc, [sp], #4
0c081d3c movs r2, #1
0c081d3e ldr r1, [pc, #8]
0c081d40 ldr r3, [pc, #8]
0c081d42 strb r0, [r1]
0c081d44 strb r2, [r3]
0c081d46 b #0xc081d1e
0c081d54 ldr r3, [pc, #8]
0c081d56 ldrb r0, [r3, r0]
0c081d58 subs r0, #0
0c081d5a it ne
0c081d5c movne r0, #1
0c081d5e bx lr
0c081d64 ldr r3, [pc, #4]
0c081d66 strb r1, [r3, r0]
0c081d68 bx lr
0c081e44 push {r4, r5, r6, lr}
0c081e46 mov r4, r0
0c081e48 bl #0xc1b6290
0c081e4c ldr r5, [pc, #0x28]
0c081e4e ldr.w r3, [r5, r4, lsl #2]
0c081e52 subs r0, r0, r3
0c081e54 bl #0xc1b63b0
0c081e58 mov r6, r0
0c081e5a bl #0xc1b6290
0c081e5e ldr.w r0, [r5, r4, lsl #2]
0c081e62 cbz r0, #0xc081e6e
0c081e64 cmp.w r6, #0x4b0
0c081e68 ite hi
0c081e6a movhi r0, #0
0c081e6c movls r0, #1
0c081e6e movs r3, #0
0c081e70 str.w r3, [r5, r4, lsl #2]
0c081e74 pop {r4, r5, r6, pc}
0c081e7c movs r2, #0
0c081e7e ldr r3, [pc, #8]
0c081e80 str.w r2, [r3, r0, lsl #2]
0c081e84 bx lr
0c081ef0 bl #0xc1b6290
0c081ef4 movs r2, #1
0c081ef6 mov r4, r0
0c081ef8 movs r0, #0x46
0c081efa ldr r1, [pc, #0x34]
0c081efc ldr r3, [pc, #0x34]
0c081efe str.w r4, [r1, r6, lsl #2]
0c081f02 strb r2, [r3, r6]
0c081f04 add sp, #8
0c081f06 pop.w {r4, r5, r6, lr}
0c081f0a b.w #0xc081bdc
0c081c38 push {r4, lr}
0c081c3a bl #0xc1a0a1c
0c081c3e mov r4, r0
0c081c40 bl #0xc14e750
0c081c44 movs r2, #0
0c081c46 ldr r3, [pc, #0x1c]
0c081c48 str.w r2, [r3, r4, lsl #2]
0c081c4c bl #0xc081aac
0c081c50 cbnz r0, #0xc081c58
0c081c52 ldr r3, [pc, #0x14]
0c081c54 ldrb r3, [r3]
0c081c56 cbz r3, #0xc081c5a
0c081c58 pop {r4, pc}
0c081c5a movs r0, #0x44
0c081c5c pop.w {r4, lr}
0c081c60 b.w #0xc081bdc
0c081c6c push {r4, lr}
0c081c6e bl #0xc1a0a1c
0c081c72 mov r4, r0
0c081c74 bl #0xc14e750
0c081c78 bl #0xc081a2c
0c081c7c cbz r0, #0xc081c84
0c081c7e ldr r3, [pc, #0x18]
0c081c80 ldrb r3, [r3]
0c081c82 cbz r3, #0xc081c86
0c081c84 pop {r4, pc}
0c081c86 movs r2, #1
0c081c88 ldr r3, [pc, #0x10]
0c081c8a movs r0, #0x46
0c081c8c strb r2, [r3, r4]
0c081c8e pop.w {r4, lr}
0c081c92 b.w #0xc081bdc
0c0f9ee4 subs.w r3, r5, #0x46
0c0f9ee8 it ne
0c0f9eea movne r3, #1
0c0f9eec mov r0, r3
0c0f9eee str r3, [sp, #4]
0c0f9ef0 bl #0xc081d0c
0c14b66a mov r0, r4
0c14b66c bl #0xc081e44
0c14b670 cmp r0, #0
0c14b672 bne #0xc14b74e
0c14b74e mov r0, r4
0c14b750 bl #0xc081d54
0c14b754 mov sb, r0
0c14b756 cmp r0, #0
0c14b758 bne #0xc14b674
0c14b75a mov r0, r4
0c14b75c movs r1, #1
0c14b75e bl #0xc081d64
0c1b6290 push {r0}
0c1b6292 ldr r0, [pc, #8]
0c1b6294 mov ip, r0
0c1b6296 pop {r0}
0c1b6298 bx ip
0c1b63b0 push {r0}
0c1b63b2 ldr r0, [pc, #8]
0c1b63b4 mov ip, r0
0c1b63b6 pop {r0}
0c1b63b8 bx ip
0c08072c movs r1, #0
0c08072e mov r0, r5
0c080730 bl #0xc081d64
0c080734 mov r0, r5
0c080736 bl #0xc081e7c
0c081df8 ldr r1, [pc, #0x3c]
0c081dfa movs r0, #1
0c081dfc bl #0xc07b87c
0c081e00 b #0xc081d8e
0c081e02 ldrb r1, [r3]
0c081e04 cmp r1, #0
0c081e06 bne #0xc081dd0
0c081e08 mov.w r2, #0x3e8
0c081e0c mov r0, r1
0c081e0e ldr r3, [pc, #0x2c]
0c081e10 str r1, [sp]
0c081e12 bl #0xc07b6dc
0c081ed6 ldr r1, [pc, #0x50]
0c081ed8 movs r0, #1
0c081eda bl #0xc07b87c
0c081ede b #0xc081eaa
0c081f0e ldrb r1, [r3]
0c081f10 cmp r1, #0
0c081f12 bne #0xc081ed2
0c081f14 mov.w r2, #0x3e8
0c081f18 ldr r3, [pc, #0x1c]
0c081f1a str r1, [sp]
0c081f1c bl #0xc07b6dc
0c081f20 b #0xc081ed2
"""
POOLS = [
    (
        0x069A24,
        (
            0x200D2E99,
            0x200D2E9A,
        ),
    ),
    (
        0x069C64,
        (
            0x200D2EBC,
            0x200D2E99,
        ),
    ),
    (
        0x069C98,
        (
            0x200D2E9A,
            0x200D2EB8,
        ),
    ),
    (
        0x069D48,
        (
            0x200D2E99,
            0x200D2E9A,
            0x0C081A19,
        ),
    ),
    (0x069D60, (0x200D2EB8,)),
    (0x069D6C, (0x200D2EB8,)),
    (0x069E78, (0x200D2EBC,)),
    (0x069E88, (0x200D2EBC,)),
    (
        0x069F30,
        (
            0x200D2EBC,
            0x200D2EB8,
        ),
    ),
    (0x19E29C, (0x002B6F95,)),
    (0x19E3BC, (0x002B7345,)),
    (
        0x069E38,
        (
            0x0C081C6D,
            0x0C081C39,
        ),
    ),
    (0x069F28, (0x0C081C39,)),
    (0x069F38, (0x0C081C6D,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def consume(now, stamp, marker, hz):
    """Stable single-slot case through the timestamp check and marker test."""
    delta = (now - stamp) & 0xFFFFFFFF
    accepted = stamp != 0 and queue.rounded_ms(delta, hz) <= 1200
    write = accepted and not marker
    return accepted, 0, 1 if write else marker, write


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
        "cooldown setup, delayed media workers, per-slot check and marker branch",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(
        words == wanted and len(wanted) == 21, "wear timers, marker, timestamp and timebase veneers"
    )
    ram1.verify(d)
    queue.verify(d)
    need(words[0x69D50] == 0xC081A19, "shared cooldown release")
    need(
        words[0x69E38] == words[0x69F38] == 0xC081C6D
        and words[0x69E3C] == words[0x69F28] == 0xC081C39,
        "opposite callback words",
    )
    need(words[0x69A24] == words[0x69C68] == words[0x69D48] == 0x200D2E99, "play cooldown")
    need(words[0x69A28] == words[0x69C98] == words[0x69D4C] == 0x200D2E9A, "pause cooldown")
    need(
        words[0x69F34] == words[0x69D60] == words[0x69D6C] == words[0x69C9C] == 0x200D2EB8,
        "per-slot byte",
    )
    need(
        words[0x69E78] == words[0x69E88] == words[0x69C64] == words[0x69F30] == 0x200D2EBC,
        "per-slot timestamp",
    )
    need(words[0x19E29C] == 0x2B6F95 and words[0x19E3BC] == 0x2B7345, "read and conversion")
    hz = unpack_from("<I", d, 0xB59C)[0]
    need(
        hz == 16000 and (1500 * hz + 999) // 1000 == 24000 and (1000 * hz + 999) // 1000 == 16000,
        "nominal requests",
    )
    need(
        [queue.rounded_ms(n, hz) for n in (19207, 19208)] == [1200, 1201], "delta rounding boundary"
    )
    for start in range(1, 17):
        for delta in (0, 16000, 19199, 19200, 19207, 19208, 24000):
            for marker in (0, 1):
                hit = delta <= 19207
                a, s, m, w = consume(start + delta, start, marker, hz)
                need(
                    (a, s, m, w) == (hit, 0, int(marker or hit), hit and not marker),
                    "stable timestamp branch",
                )
                need(consume(start + delta, s, m, hz) == (False, 0, m, False), "single consumption")
    need(
        queue.rounded_ms(1 + 19207, hz) - queue.rounded_ms(1, hz) == 1201,
        "absolute timestamps would disagree",
    )
    print(
        "Wear timing: 16000 and 24000 nominal ticks; 19207 accepted, 19208 rejected; 224 one-shot controls."
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
