#!/usr/bin/env python3
"""Check ANC ramp-down and whole-slot changes on local mode transitions."""

from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack_from

import verify_cp0_tail as terminal
import verify_xip_anc_mode_records as modes
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C0F85C0, 0x0C0F85CA),
    (0x0C0F863C, 0x0C0F8646),
    (0x0C0F897A, 0x0C0F8984),
    (0x0C0F98B0, 0x0C0F992E),
    (0x0C0F8E58, 0x0C0F8EFC),
    (0x0C0F8240, 0x0C0F83D8),
    (0x0C0F8F08, 0x0C0F8FAE),
]
EXPECTED = """
0c0f85c0 ldrb r0, [r6]
0c0f85c2 bl #0xc0f99c8
0c0f85c6 bl #0xc0f98b0
0c0f863c ldrb r0, [r6]
0c0f863e bl #0xc0f99c8
0c0f8642 bl #0xc0f98b0
0c0f897a ldrb r0, [r1]
0c0f897c bl #0xc0f99c8
0c0f8980 bl #0xc0f98b0
0c0f98b0 push {r3, r4, r5, r6, r7, lr}
0c0f98b2 mov.w r4, #0x200
0c0f98b6 vpush {d8}
0c0f98ba movs r7, #1
0c0f98bc vmov.f32 s16, #1.000000e+00
0c0f98c0 vldr s17, [pc, #0x6c]
0c0f98c4 uxtb r6, r0
0c0f98c6 b #0xc0f98d8
0c0f98c8 cmp r5, #8
0c0f98ca bne #0xc0f98de
0c0f98cc mov.w r0, #0x186
0c0f98d0 bl #0xc1b5c50
0c0f98d4 subs r4, #1
0c0f98d6 beq #0xc0f98fa
0c0f98d8 vsub.f32 s16, s16, s17
0c0f98dc movs r5, #0
0c0f98de lsl.w r1, r7, r5
0c0f98e2 ands r1, r6
0c0f98e4 add.w r5, r5, #1
0c0f98e8 beq #0xc0f98c8
0c0f98ea vmov.f32 s1, s16
0c0f98ee vmov.f32 s0, s16
0c0f98f2 movs r0, #1
0c0f98f4 bl #0xc0f8fbc
0c0f98f8 b #0xc0f98c8
0c0f98fa movs r5, #1
0c0f98fc vldr s16, [pc, #0x34]
0c0f9900 b #0xc0f9906
0c0f9902 cmp r4, #8
0c0f9904 beq #0xc0f9926
0c0f9906 lsl.w r3, r5, r4
0c0f990a ands.w r1, r6, r3
0c0f990e add.w r4, r4, #1
0c0f9912 beq #0xc0f9902
0c0f9914 vmov.f32 s1, s16
0c0f9918 vldr s0, [pc, #0x18]
0c0f991c movs r0, #1
0c0f991e bl #0xc0f8fbc
0c0f9922 cmp r4, #8
0c0f9924 bne #0xc0f9906
0c0f9926 vpop {d8}
0c0f992a movs r0, #0
0c0f992c pop {r3, r4, r5, r6, r7, pc}
0c0f8e58 movs r1, #0
0c0f8e5a push {r4, lr}
0c0f8e5c mov r3, r1
0c0f8e5e mov r4, r0
0c0f8e60 sub sp, #8
0c0f8e62 asr.w r2, r4, r3
0c0f8e66 lsls r0, r2, #0x1f
0c0f8e68 add.w r3, r3, #1
0c0f8e6c it mi
0c0f8e6e addmi r1, #1
0c0f8e70 cmp r3, #8
0c0f8e72 bne #0xc0f8e62
0c0f8e74 cmp r1, #1
0c0f8e76 bne #0xc0f8ef2
0c0f8e78 mrs ip, basepri
0c0f8e7c movs r3, #0x40
0c0f8e7e msr basepri, r3
0c0f8e82 movs r1, #0
0c0f8e84 mov r0, r1
0c0f8e86 mov r3, r1
0c0f8e88 asr.w r2, r4, r3
0c0f8e8c lsls r2, r2, #0x1f
0c0f8e8e it mi
0c0f8e90 movmi r1, r3
0c0f8e92 add.w r3, r3, #1
0c0f8e96 it mi
0c0f8e98 addmi r0, #1
0c0f8e9a cmp r3, #8
0c0f8e9c bne #0xc0f8e88
0c0f8e9e cmp r0, #1
0c0f8ea0 bne #0xc0f8ef2
0c0f8ea2 mov.w r3, #0x3f800000
0c0f8ea6 ldr r2, [pc, #0x54]
0c0f8ea8 add.w r0, r2, r1, lsl #3
0c0f8eac str r3, [r0, #0x40]
0c0f8eae str r3, [r0]
0c0f8eb0 str r3, [r0, #4]
0c0f8eb2 str r3, [r0, #0x44]
0c0f8eb4 str.w r3, [r0, #0x84]
0c0f8eb8 str.w r3, [r0, #0xc4]
0c0f8ebc str.w r3, [r0, #0x104]
0c0f8ec0 str.w r3, [r0, #0x80]
0c0f8ec4 str.w r3, [r0, #0xc0]
0c0f8ec8 str.w r3, [r0, #0x100]
0c0f8ecc msr basepri, ip
0c0f8ed0 mov r1, sp
0c0f8ed2 add r2, sp, #4
0c0f8ed4 mov r0, r4
0c0f8ed6 str r3, [sp]
0c0f8ed8 str r3, [sp, #4]
0c0f8eda bl #0xc0f8da0
0c0f8ede mov r0, r4
0c0f8ee0 vldr s1, [sp, #4]
0c0f8ee4 vldr s0, [sp]
0c0f8ee8 bl #0xc0b20c8
0c0f8eec movs r0, #0
0c0f8eee add sp, #8
0c0f8ef0 pop {r4, pc}
0c0f8ef2 mov r2, r4
0c0f8ef4 ldr r1, [pc, #8]
0c0f8ef6 ldr r0, [pc, #0xc]
0c0f8ef8 bl #0xc1b60c0
0c0f8240 push.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c0f8244 mov r5, r1
0c0f8246 sub sp, #0x38
0c0f8248 mov r1, r0
0c0f824a mov r0, sp
0c0f824c mov r4, r2
0c0f824e bl #0xc0f9988
0c0f8252 ldrd r8, sl, [sp]
0c0f8256 mov r1, r5
0c0f8258 add r0, sp, #0x1c
0c0f825a ldr.w sb, [sp, #0x10]
0c0f825e bl #0xc0f9988
0c0f8262 ldr r7, [sp, #0x2c]
0c0f8264 ldr r6, [sp, #0x1c]
0c0f8266 cmp r7, sb
0c0f8268 ldr r5, [sp, #0x20]
0c0f826a beq #0xc0f8286
0c0f826c cmp.w sb, #0xff
0c0f8270 beq #0xc0f833c
0c0f8272 cmp r7, #0xff
0c0f8274 bne #0xc0f8302
0c0f8276 cmp r4, #0
0c0f8278 bne #0xc0f8312
0c0f827a movs r0, #4
0c0f827c bl #0xc0b1c30
0c0f8280 movs r0, #4
0c0f8282 bl #0xc1a5fbc
0c0f8286 cmp r6, r8
0c0f8288 beq #0xc0f82a6
0c0f828a cmp.w r8, #0xff
0c0f828e beq.w #0xc0f83aa
0c0f8292 cmp r6, #0xff
0c0f8294 bne #0xc0f82d6
0c0f8296 cmp r4, #0
0c0f8298 bne #0xc0f8320
0c0f829a movs r0, #1
0c0f829c bl #0xc0b1c30
0c0f82a0 movs r0, #1
0c0f82a2 bl #0xc1a5fbc
0c0f82a6 cmp r5, sl
0c0f82a8 beq #0xc0f82e8
0c0f82aa cmp.w sl, #0xff
0c0f82ae beq #0xc0f836e
0c0f82b0 cmp r5, #0xff
0c0f82b2 bne #0xc0f82ee
0c0f82b4 cmp r4, #0
0c0f82b6 bne #0xc0f832e
0c0f82b8 movs r0, #2
0c0f82ba bl #0xc0b1c30
0c0f82be movs r0, #2
0c0f82c0 bl #0xc1a5fbc
0c0f82c4 movs r0, #8
0c0f82c6 bl #0xc0f8f08
0c0f82ca movs r0, #8
0c0f82cc add sp, #0x38
0c0f82ce pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c0f82d2 b.w #0xc0b1c30
0c0f82d6 ldr r3, [pc, #0x100]
0c0f82d8 uxtb r1, r6
0c0f82da ldr r0, [r3]
0c0f82dc movs r3, #1
0c0f82de mov r2, r3
0c0f82e0 bl #0xc0ad284
0c0f82e4 cmp r5, sl
0c0f82e6 bne #0xc0f82aa
0c0f82e8 add sp, #0x38
0c0f82ea pop.w {r4, r5, r6, r7, r8, sb, sl, pc}
0c0f82ee movs r3, #1
0c0f82f0 movs r2, #0xa
0c0f82f2 ldr r1, [pc, #0xe4]
0c0f82f4 ldr r0, [r1]
0c0f82f6 uxtb r1, r5
0c0f82f8 add sp, #0x38
0c0f82fa pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c0f82fe b.w #0xc0ad284
0c0f8302 ldr r3, [pc, #0xd4]
0c0f8304 movs r2, #4
0c0f8306 ldr r0, [r3]
0c0f8308 uxtb r1, r7
0c0f830a movs r3, #1
0c0f830c bl #0xc0ad284
0c0f8310 b #0xc0f8286
0c0f8312 movs r0, #4
0c0f8314 bl #0xc0f8f08
0c0f8318 movs r0, #0xc8
0c0f831a bl #0xc1ad004
0c0f831e b #0xc0f827a
0c0f8320 movs r0, #1
0c0f8322 bl #0xc0f8f08
0c0f8326 movs r0, #0xc8
0c0f8328 bl #0xc1ad004
0c0f832c b #0xc0f829a
0c0f832e movs r0, #2
0c0f8330 bl #0xc0f8f08
0c0f8334 movs r0, #0xc8
0c0f8336 bl #0xc1ad004
0c0f833a b #0xc0f82b8
0c0f833c ldr.w sb, [pc, #0x98]
0c0f8340 ldr r3, [pc, #0x98]
0c0f8342 ldr.w r2, [sb]
0c0f8346 movs r0, #4
0c0f8348 mov r1, r2
0c0f834a bl #0xc1a5f88
0c0f834e movs r0, #4
0c0f8350 bl #0xc0b0f0c
0c0f8354 movs r3, #1
0c0f8356 movs r2, #4
0c0f8358 ldr.w r0, [sb]
0c0f835c uxtb r1, r7
0c0f835e bl #0xc0ad284
0c0f8362 cmp r4, #0
0c0f8364 beq #0xc0f8286
0c0f8366 movs r0, #4
0c0f8368 bl #0xc0f8e58
0c0f836c b #0xc0f8286
0c0f836e ldr r6, [pc, #0x68]
0c0f8370 ldr r3, [pc, #0x68]
0c0f8372 ldr r2, [r6]
0c0f8374 movs r0, #2
0c0f8376 mov r1, r2
0c0f8378 bl #0xc1a5f88
0c0f837c movs r0, #2
0c0f837e bl #0xc0b0f0c
0c0f8382 movs r0, #8
0c0f8384 bl #0xc0b0f0c
0c0f8388 movs r0, #8
0c0f838a bl #0xc0f8e58
0c0f838e movs r3, #1
0c0f8390 movs r2, #0xa
0c0f8392 ldr r0, [r6]
0c0f8394 uxtb r1, r5
0c0f8396 bl #0xc0ad284
0c0f839a cmp r4, #0
0c0f839c beq #0xc0f82e8
0c0f839e movs r0, #2
0c0f83a0 add sp, #0x38
0c0f83a2 pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c0f83a6 b.w #0xc0f8e58
0c0f83aa ldr r7, [pc, #0x2c]
0c0f83ac ldr r3, [pc, #0x2c]
0c0f83ae ldr r2, [r7]
0c0f83b0 movs r0, #1
0c0f83b2 mov r1, r2
0c0f83b4 bl #0xc1a5f88
0c0f83b8 movs r0, #1
0c0f83ba bl #0xc0b0f0c
0c0f83be movs r3, #1
0c0f83c0 ldr r0, [r7]
0c0f83c2 mov r2, r3
0c0f83c4 uxtb r1, r6
0c0f83c6 bl #0xc0ad284
0c0f83ca cmp r4, #0
0c0f83cc beq.w #0xc0f82a6
0c0f83d0 movs r0, #1
0c0f83d2 bl #0xc0f8e58
0c0f83d6 b #0xc0f82a6
0c0f8f08 movs r1, #0
0c0f8f0a push {r4, lr}
0c0f8f0c mov r3, r1
0c0f8f0e mov r4, r0
0c0f8f10 sub sp, #8
0c0f8f12 asr.w r2, r4, r3
0c0f8f16 lsls r0, r2, #0x1f
0c0f8f18 add.w r3, r3, #1
0c0f8f1c it mi
0c0f8f1e addmi r1, #1
0c0f8f20 cmp r3, #8
0c0f8f22 bne #0xc0f8f12
0c0f8f24 cmp r1, #1
0c0f8f26 bne #0xc0f8fa4
0c0f8f28 mrs ip, basepri
0c0f8f2c movs r3, #0x40
0c0f8f2e msr basepri, r3
0c0f8f32 movs r1, #0
0c0f8f34 mov r0, r1
0c0f8f36 mov r3, r1
0c0f8f38 asr.w r2, r4, r3
0c0f8f3c lsls r2, r2, #0x1f
0c0f8f3e it mi
0c0f8f40 movmi r1, r3
0c0f8f42 add.w r3, r3, #1
0c0f8f46 it mi
0c0f8f48 addmi r0, #1
0c0f8f4a cmp r3, #8
0c0f8f4c bne #0xc0f8f38
0c0f8f4e cmp r0, #1
0c0f8f50 bne #0xc0f8fa4
0c0f8f52 movs r3, #0
0c0f8f54 ldr r2, [pc, #0x58]
0c0f8f56 add.w r0, r2, r1, lsl #3
0c0f8f5a str r3, [r0, #0x40]
0c0f8f5c str r3, [r0]
0c0f8f5e str r3, [r0, #4]
0c0f8f60 str r3, [r0, #0x44]
0c0f8f62 str.w r3, [r0, #0x84]
0c0f8f66 str.w r3, [r0, #0xc4]
0c0f8f6a str.w r3, [r0, #0x104]
0c0f8f6e str.w r3, [r0, #0x80]
0c0f8f72 str.w r3, [r0, #0xc0]
0c0f8f76 str.w r3, [r0, #0x100]
0c0f8f7a msr basepri, ip
0c0f8f7e mov.w r3, #0x3f800000
0c0f8f82 mov r1, sp
0c0f8f84 add r2, sp, #4
0c0f8f86 mov r0, r4
0c0f8f88 str r3, [sp]
0c0f8f8a str r3, [sp, #4]
0c0f8f8c bl #0xc0f8da0
0c0f8f90 mov r0, r4
0c0f8f92 vldr s1, [sp, #4]
0c0f8f96 vldr s0, [sp]
0c0f8f9a bl #0xc0b20c8
0c0f8f9e movs r0, #0
0c0f8fa0 add sp, #8
0c0f8fa2 pop {r4, pc}
0c0f8fa4 mov r2, r4
0c0f8fa6 ldr r1, [pc, #0xc]
0c0f8fa8 ldr r0, [pc, #0xc]
0c0f8faa bl #0xc1b60c0
"""
POOLS = [
    (
        0x0E03D8,
        (
            0x200F6D44,
            0x0C0F885D,
        ),
    ),
    (
        0x0E0EFC,
        (
            0x200F7554,
            0x2C1B6E90,
            0x2C1C0848,
        ),
    ),
    (
        0x0E0FB0,
        (
            0x200F7554,
            0x2C1B6E90,
            0x2C1C0848,
        ),
    ),
    (
        0x0E1930,
        (
            0x3B000000,
            0x00000000,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


def writes(old, new, enabled):
    """Signed one-bit masks: positive for unity, negative for zero."""
    result = []
    for column, mask in ((4, 4), (0, 1), (1, 2)):
        if old[column] == new[column]:
            continue
        if old[column] == 255:
            if mask == 2:
                result.append(8)
            if enabled:
                result.append(mask)
        elif new[column] == 255:
            if enabled:
                result.append(-mask)
            if mask == 2:
                result.append(-8)
    return tuple(result)


def from_presence(old, new, enabled):
    """Independent model using just the relevant membership bits."""
    changed = old ^ new
    order = []
    if enabled and changed & 4:
        order.append(4 if new & 4 else -4)
    if enabled and changed & 1:
        order.append(1 if new & 1 else -1)
    if changed & 2:
        if not enabled:
            order.append(8 if new & 2 else -8)
        else:
            order.extend((8, 2) if new & 2 else (-2, -8))
    return tuple(order)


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
    need(
        actual == EXPECTED.strip().splitlines(),
        "ordered gain down-ramp and local comparison of two records",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(words) == 10, "ten directly read literals")
    modes.verify(d)
    need(
        d[0x19E0C0:0x19E0CA] == bytes.fromhex("01b4 0248 8446 01bc 6047")
        and unpack_from("<I", d, 0x19E0CC)[0] == 0x002B4A49,
        "terminal veneer",
    )
    terminal.verify(d)
    need(words[0xE0EFC] == words[0xE0FB0] == 0x200F7554, "same five-bank base")
    step, last = unpack_from("<ff", d, 0xE1930)
    need((step, last) == (1 / 512, 0), "downward increment and repeated endpoint")
    # All multiples of 2**-9 in [0,1] are exactly representable in binary32.
    values = []
    level = 1.0
    for _ in range(512):
        level -= step
        values.append(level)
    values.append(last)
    need(values == [j / 512 for j in range(511, -1, -1)] + [0], "subtract before publishing")
    rows = [unpack_from("<7I", d, modes.BASE - modes.FLASH + 28 * i) for i in range(14)]
    masks = [modes.presence(row) for row in rows]
    need(
        [len(values) * x.bit_count() for x in masks] == [0, 1539] + [1026] * 12,
        "nominal update counts",
    )
    for enabled in (False, True):
        hist = Counter()
        for a, b in product(range(14), repeat=2):
            events = writes(rows[a], rows[b], enabled)
            need(
                events == from_presence(masks[a], masks[b], enabled),
                f"rows {a}/{b} enable {enabled}",
            )
            hist[len(events)] += 1
        expected = {0: 146, 1: 24, 3: 24, 4: 2} if enabled else {0: 170, 1: 26}
        need(hist == expected, "number of whole-slot writes on all 196 ordered pairs")
    need(writes(rows[0], rows[1], True) == (4, 1, 8, 2), "0 to 1")
    need(writes(rows[1], rows[0], True) == (-4, -1, -2, -8), "1 to 0")
    need(writes(rows[2], rows[6], True) == (), "present index zero")
    print(
        "512-step fade to zero and one repeated zero; 196 ordered pairs for each flag; 40 literal bytes"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
