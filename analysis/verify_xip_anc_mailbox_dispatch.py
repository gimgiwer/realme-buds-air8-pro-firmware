#!/usr/bin/env python3
"""Check the local ANC mailbox, five-entry dispatch and bounded branch walk."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_cp0_tail as terminal
import verify_rtos_threads as threads
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C0F8738, 0x0C0F8770),
    (0x0C0F8776, 0x0C0F87E4),
    (0x0C0F8468, 0x0C0F8716),
    (0x0C1ACDDC, 0x0C1ACE20),
    (0x0C1ACE84, 0x0C1ACED2),
    (0x0C0F8C1A, 0x0C0F8C36),
    (0x0C0F504A, 0x0C0F504E),
    (0x0C10F9F0, 0x0C10F9F4),
    (0x0C10FA0C, 0x0C10FA10),
    (0x0C10FA28, 0x0C10FA2C),
    (0x0C10FC08, 0x0C10FC0C),
    (0x0C10FCB0, 0x0C10FCB4),
    (0x0C10FCB8, 0x0C10FCBC),
    (0x0C10FCC0, 0x0C10FCC4),
    (0x0C110246, 0x0C11024A),
    (0x0C11025A, 0x0C11025E),
    (0x0C110618, 0x0C11061C),
]
EXPECTED = """
0c0f8738 push {r7, lr}
0c0f873a ldr r6, [pc, #0xa8]
0c0f873c ldr.w sl, [pc, #0xa8]
0c0f8740 ldr.w sb, [pc, #0xa8]
0c0f8744 ldr.w r8, [pc, #0xa8]
0c0f8748 sub sp, #0x10
0c0f874a mov.w r2, #-1
0c0f874e ldr r1, [r6]
0c0f8750 add r0, sp, #4
0c0f8752 bl #0xc1ace84
0c0f8756 ldr r3, [sp, #4]
0c0f8758 cmp r3, #0x20
0c0f875a bne #0xc0f874a
0c0f875c ldr r4, [sp, #8]
0c0f875e movs r0, #1
0c0f8760 ldrd r5, r7, [r4]
0c0f8764 bl #0xc075654
0c0f8768 cmp r5, #4
0c0f876a bhi #0xc0f8782
0c0f876c tbb [pc, r5]
0c0f8776 mov r0, r7
0c0f8778 bl #0xc0f8004
0c0f877c uxtb r0, r7
0c0f877e bl #0xc0f78d4
0c0f8782 movs r0, #0
0c0f8784 bl #0xc075654
0c0f8788 mov r1, r4
0c0f878a ldr r0, [r6]
0c0f878c bl #0xc1acec8
0c0f8790 cmp r0, #0
0c0f8792 bne #0xc0f874a
0c0f8794 ldrb.w r3, [r8]
0c0f8798 subs r3, #1
0c0f879a strb.w r3, [r8]
0c0f879e b #0xc0f874a
0c0f87a0 ldr r3, [r4, #0xc]
0c0f87a2 ldrb r1, [r4, #4]
0c0f87a4 vmov s1, r3
0c0f87a8 ldr r3, [r4, #8]
0c0f87aa movs r0, #0
0c0f87ac vmov s0, r3
0c0f87b0 bl #0xc0f8fbc
0c0f87b4 b #0xc0f8782
0c0f87b6 ldrb.w r0, [sb]
0c0f87ba uxtb r1, r7
0c0f87bc bl #0xc0f8468
0c0f87c0 strb.w r0, [sb]
0c0f87c4 b #0xc0f8782
0c0f87c6 ldrb.w r3, [sl]
0c0f87ca cmp r7, r3
0c0f87cc beq #0xc0f8782
0c0f87ce mov r0, r7
0c0f87d0 bl #0xc0f7fd8
0c0f87d4 ldrb.w r0, [sb]
0c0f87d8 uxtb r1, r7
0c0f87da bl #0xc0f8468
0c0f87de strb.w r0, [sb]
0c0f87e2 b #0xc0f8782
0c0f8468 push.w {r4, r5, r6, r7, r8, sb, lr}
0c0f846c ldr r6, [pc, #0x2a8]
0c0f846e mov r5, r0
0c0f8470 ldrb r3, [r6]
0c0f8472 sub sp, #0xc
0c0f8474 cmp r3, r1
0c0f8476 beq #0xc0f8540
0c0f8478 mov r4, r1
0c0f847a cbnz r3, #0xc0f8482
0c0f847c cmp r1, #0
0c0f847e bne.w #0xc0f85ec
0c0f8482 mov r0, r3
0c0f8484 bl #0xc0f9a24
0c0f8488 mov r8, r0
0c0f848a mov r0, r4
0c0f848c bl #0xc0f9a24
0c0f8490 ldr.w sb, [pc, #0x2a0]
0c0f8494 mov r7, r0
0c0f8496 ldrb.w r3, [sb]
0c0f849a cbz r3, #0xc0f84ac
0c0f849c cmp.w r8, #2
0c0f84a0 beq.w #0xc0f8692
0c0f84a4 cmp.w r8, #4
0c0f84a8 beq.w #0xc0f85f4
0c0f84ac ldrb r0, [r6]
0c0f84ae cmp r0, #0
0c0f84b0 bne #0xc0f8548
0c0f84b2 cmp r5, #0
0c0f84b4 bne.w #0xc0f870c
0c0f84b8 movs r0, #1
0c0f84ba bl #0xc0b044c
0c0f84be movs r0, #0xc
0c0f84c0 bl #0xc0b0e9c
0c0f84c4 bl #0xc0746f0
0c0f84c8 cmp r0, #0
0c0f84ca bne.w #0xc0f862c
0c0f84ce movs r2, #0
0c0f84d0 mov r1, r4
0c0f84d2 ldrb r0, [r6]
0c0f84d4 bl #0xc0f8240
0c0f84d8 mov r0, r7
0c0f84da bl #0xc0f74dc
0c0f84de ldrb.w r3, [sb]
0c0f84e2 cmp r3, #0
0c0f84e4 bne.w #0xc0f8618
0c0f84e8 mov.w r0, #0x258
0c0f84ec bl #0xc1ad004
0c0f84f0 mov r0, r4
0c0f84f2 bl #0xc0f99c8
0c0f84f6 bl #0xc0f9810
0c0f84fa bl #0xc0f90f8
0c0f84fe bl #0xc0f7220
0c0f8502 bl #0xc0f76f0
0c0f8506 bl #0xc075778
0c0f850a sub.w r3, r4, #0xa
0c0f850e cmp r3, #2
0c0f8510 bls #0xc0f8584
0c0f8512 movs r5, #1
0c0f8514 ldrb.w r3, [sb]
0c0f8518 cmp r3, #0
0c0f851a bne #0xc0f8594
0c0f851c cmp r7, #2
0c0f851e strb r4, [r6]
0c0f8520 bne #0xc0f85a8
0c0f8522 movs r0, #1
0c0f8524 ldr r1, [pc, #0x1f4]
0c0f8526 bl #0xc07b87c
0c0f852a ldrb r0, [r6]
0c0f852c cmp r0, #1
0c0f852e beq #0xc0f8606
0c0f8530 cmp r0, #0
0c0f8532 bne #0xc0f85fc
0c0f8534 bl #0xc0746f0
0c0f8538 cbz r0, #0xc0f8540
0c0f853a movs r0, #0
0c0f853c bl #0xc0746b4
0c0f8540 mov r0, r5
0c0f8542 add sp, #0xc
0c0f8544 pop.w {r4, r5, r6, r7, r8, sb, pc}
0c0f8548 cbz r4, #0xc0f85ae
0c0f854a cmp r5, #1
0c0f854c bne.w #0xc0f86f8
0c0f8550 mov r1, r4
0c0f8552 bl #0xc07465c
0c0f8556 cmp r0, #0
0c0f8558 bne #0xc0f863c
0c0f855a mov r2, r5
0c0f855c mov r1, r4
0c0f855e ldrb r0, [r6]
0c0f8560 bl #0xc0f8240
0c0f8564 mov r0, r7
0c0f8566 bl #0xc0f74dc
0c0f856a ldrb.w r3, [sb]
0c0f856e cmp r3, #0
0c0f8570 bne.w #0xc0f86dc
0c0f8574 sub.w r3, r4, #0xa
0c0f8578 cmp r3, #2
0c0f857a bls #0xc0f8584
0c0f857c ldrb r3, [r6]
0c0f857e subs r3, #0xa
0c0f8580 cmp r3, #2
0c0f8582 bhi #0xc0f8512
0c0f8584 mov r0, r4
0c0f8586 bl #0xc077224
0c0f858a ldrb.w r3, [sb]
0c0f858e movs r5, #1
0c0f8590 cmp r3, #0
0c0f8592 beq #0xc0f851c
0c0f8594 mov r0, r4
0c0f8596 bl #0xc0f770c
0c0f859a cmp r7, #2
0c0f859c beq.w #0xc0f86ac
0c0f85a0 cmp r7, #4
0c0f85a2 beq.w #0xc0f86ca
0c0f85a6 strb r4, [r6]
0c0f85a8 bl #0xc0759fc
0c0f85ac b #0xc0f8522
0c0f85ae cmp r5, #1
0c0f85b0 bne.w #0xc0f8702
0c0f85b4 bl #0xc075670
0c0f85b8 bl #0xc077540
0c0f85bc bl #0xc0770d0
0c0f85c0 ldrb r0, [r6]
0c0f85c2 bl #0xc0f99c8
0c0f85c6 bl #0xc0f98b0
0c0f85ca bl #0xc0f845c
0c0f85ce mov r5, r0
0c0f85d0 bl #0xc0f8460
0c0f85d4 cmp r5, r0
0c0f85d6 ble #0xc0f868a
0c0f85d8 bl #0xc0f845c
0c0f85dc adds r0, #0x14
0c0f85de bl #0xc1ad004
0c0f85e2 ldrb r0, [r6]
0c0f85e4 bl #0xc0f83e0
0c0f85e8 movs r5, #0
0c0f85ea b #0xc0f8514
0c0f85ec bl #0xc1acc10
0c0f85f0 ldrb r3, [r6]
0c0f85f2 b #0xc0f8482
0c0f85f4 movs r0, #0
0c0f85f6 bl #0xc0f76d4
0c0f85fa b #0xc0f84ac
0c0f85fc vldr s0, [pc, #0x120]
0c0f8600 bl #0xc088314
0c0f8604 b #0xc0f8534
0c0f8606 movs r1, #0
0c0f8608 movw r2, #0x7530
0c0f860c mov r0, r1
0c0f860e ldr r3, [pc, #0x10c]
0c0f8610 str r1, [sp]
0c0f8612 bl #0xc07b6dc
0c0f8616 b #0xc0f8534
0c0f8618 mov r0, r4
0c0f861a bl #0xc0f770c
0c0f861e cmp r7, #4
0c0f8620 bne.w #0xc0f84e8
0c0f8624 movs r0, #1
0c0f8626 bl #0xc0f76d4
0c0f862a b #0xc0f84e8
0c0f862c mov.w r0, #0x15e
0c0f8630 bl #0xc1ad004
0c0f8634 mov r0, r5
0c0f8636 bl #0xc0746b4
0c0f863a b #0xc0f84ce
0c0f863c ldrb r0, [r6]
0c0f863e bl #0xc0f99c8
0c0f8642 bl #0xc0f98b0
0c0f8646 bl #0xc0f845c
0c0f864a mov r5, r0
0c0f864c bl #0xc0f8460
0c0f8650 cmp r5, r0
0c0f8652 bgt #0xc0f86c2
0c0f8654 bl #0xc0f8460
0c0f8658 adds r0, #0x14
0c0f865a bl #0xc1ad004
0c0f865e movs r2, #0
0c0f8660 mov r1, r4
0c0f8662 ldrb r0, [r6]
0c0f8664 bl #0xc0f8240
0c0f8668 mov r0, r7
0c0f866a bl #0xc0f74dc
0c0f866e mov r0, r4
0c0f8670 bl #0xc0f99c8
0c0f8674 bl #0xc0f9810
0c0f8678 bl #0xc0f90f8
0c0f867c bl #0xc0f7220
0c0f8680 bl #0xc0f76f0
0c0f8684 bl #0xc075778
0c0f8688 b #0xc0f8574
0c0f868a bl #0xc0f8460
0c0f868e adds r0, #0x14
0c0f8690 b #0xc0f85de
0c0f8692 movs r0, #0
0c0f8694 bl #0xc0755c4
0c0f8698 movs r0, #0
0c0f869a bl #0xc0f766c
0c0f869e bics r3, r7, #2
0c0f86a2 beq.w #0xc0f84ac
0c0f86a6 bl #0xc0f7768
0c0f86aa b #0xc0f84ac
0c0f86ac bl #0xc0755b8
0c0f86b0 cbz r0, #0xc0f86f0
0c0f86b2 movs r0, #1
0c0f86b4 bl #0xc0f766c
0c0f86b8 bics r3, r8, #2
0c0f86bc bne #0xc0f86d4
0c0f86be strb r4, [r6]
0c0f86c0 b #0xc0f8522
0c0f86c2 bl #0xc0f845c
0c0f86c6 adds r0, #0x14
0c0f86c8 b #0xc0f865a
0c0f86ca movs r0, #1
0c0f86cc bl #0xc0f76d4
0c0f86d0 strb r4, [r6]
0c0f86d2 b #0xc0f85a8
0c0f86d4 bl #0xc0f774c
0c0f86d8 strb r4, [r6]
0c0f86da b #0xc0f8522
0c0f86dc mov r0, r4
0c0f86de bl #0xc0f770c
0c0f86e2 cmp r7, #4
0c0f86e4 bne.w #0xc0f8574
0c0f86e8 mov r0, r5
0c0f86ea bl #0xc0f76d4
0c0f86ee b #0xc0f8574
0c0f86f0 movs r0, #1
0c0f86f2 bl #0xc0f76ac
0c0f86f6 b #0xc0f86b2
0c0f86f8 mov r2, r5
0c0f86fa ldr r1, [pc, #0x28]
0c0f86fc ldr r0, [pc, #0x28]
0c0f86fe bl #0xc1b60c0
0c0f8702 mov r2, r5
0c0f8704 ldr r1, [pc, #0x1c]
0c0f8706 ldr r0, [pc, #0x24]
0c0f8708 bl #0xc1b60c0
0c0f870c mov r2, r5
0c0f870e ldr r1, [pc, #0x14]
0c0f8710 ldr r0, [pc, #0x1c]
0c0f8712 bl #0xc1b60c0
0c1acddc push {r3, r4, r5, lr}
0c1acdde cbz r0, #0xc1ace1a
0c1acde0 ldr r5, [r0, #8]
0c1acde2 mov r4, r0
0c1acde4 cbz r5, #0xc1ace1a
0c1acde6 ldr r1, [r0, #4]
0c1acde8 add.w r2, r0, #0xc
0c1acdec ldr r0, [r0]
0c1acdee bl #0xc1afa00
0c1acdf2 mov r2, r4
0c1acdf4 str r0, [r5]
0c1acdf6 movs r1, #4
0c1acdf8 ldr r0, [r2], #0x24
0c1acdfc bl #0xc1ad95c
0c1ace00 ldr r3, [r5]
0c1ace02 str r0, [r5, #4]
0c1ace04 cbz r3, #0xc1ace14
0c1ace06 cbz r0, #0xc1ace0c
0c1ace08 mov r0, r5
0c1ace0a pop {r3, r4, r5, pc}
0c1ace0c mov r0, r3
0c1ace0e bl #0xc1afb08
0c1ace12 ldr r0, [r5, #4]
0c1ace14 cbz r0, #0xc1ace1a
0c1ace16 bl #0xc1adaec
0c1ace1a movs r5, #0
0c1ace1c mov r0, r5
0c1ace1e pop {r3, r4, r5, pc}
0c1ace84 push {r4, r5, lr}
0c1ace86 mov r4, r0
0c1ace88 sub sp, #0xc
0c1ace8a cbz r1, #0xc1aceae
0c1ace8c mov r3, r2
0c1ace8e ldr r0, [r1, #4]
0c1ace90 movs r2, #0
0c1ace92 add r1, sp, #4
0c1ace94 bl #0xc1ada0c
0c1ace98 adds r2, r0, #2
0c1ace9a beq #0xc1acec4
0c1ace9c cbz r0, #0xc1acebe
0c1ace9e adds r3, r0, #3
0c1acea0 it eq
0c1acea2 moveq r0, #0
0c1acea4 strd r0, r5, [r4]
0c1acea8 mov r0, r4
0c1aceaa add sp, #0xc
0c1aceac pop {r4, r5, pc}
0c1aceae mvn r3, #3
0c1aceb2 movs r5, #0
0c1aceb4 strd r3, r5, [r0]
0c1aceb8 mov r0, r4
0c1aceba add sp, #0xc
0c1acebc pop {r4, r5, pc}
0c1acebe movs r0, #0x20
0c1acec0 ldr r5, [sp, #4]
0c1acec2 b #0xc1acea4
0c1acec4 movs r0, #0x40
0c1acec6 b #0xc1acea4
0c1acec8 cbz r0, #0xc1aced8
0c1aceca cbz r1, #0xc1aced2
0c1acecc ldr r0, [r0]
0c1acece b.w #0xc1afa80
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
0c0f504a bl #0xc1b60c0
0c10f9f0 bl #0xc1b60c0
0c10fa0c bl #0xc1b60c0
0c10fa28 bl #0xc1b60c0
0c10fc08 bl #0xc1b60c0
0c10fcb0 bl #0xc1b60c0
0c10fcb8 bl #0xc1b60c0
0c10fcc0 bl #0xc1b60c0
0c110246 bl #0xc1b60c0
0c11025a bl #0xc1b60c0
0c110618 bl #0xc1b60c0
"""
POOLS = [
    (
        0x0E0718,
        (
            0x200F6D42,
            0x0C0882DD,
            0x00000000,
            0x2C1B6E74,
            0x2C1C07D0,
            0x2C1C07AC,
            0x2C1C0788,
            0x200CC2E0,
        ),
    ),
    (
        0x0E07E4,
        (
            0x200F6D14,
            0x200F6D42,
            0x200F6D41,
            0x200F6D18,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


STOPS = (
    0xC0F504A,
    0xC0F86FE,
    0xC0F8708,
    0xC0F8712,
    0xC10F9F0,
    0xC10FA0C,
    0xC10FA28,
    0xC10FC08,
    0xC10FCB0,
    0xC10FCB8,
    0xC10FCC0,
    0xC110246,
    0xC11025A,
    0xC110618,
)


def dispatch(tag, value, current):
    """Ordinary per-case projection, not the rest of the thread loop."""
    if tag == 0:
        return ("change", value & 255)
    if tag == 1:
        return ("skip",) if value == current else ("prepare", value, "change", value & 255)
    if tag == 2:
        return ("pair", 0, value & 255)
    if tag == 3:
        return ("first", value, "shared", value & 255)
    if tag == 4:
        return ("shared", value & 255)
    return ()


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
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and item.mnemonic != "tbb":
                    offset = ((item.address + 4) & ~3) + op.mem.disp - BASE
                    words[offset] = unpack_from("<I", d, offset)[0]
        need(pc == hi, f"last instruction of {lo:#x}")
    need(
        actual == EXPECTED.strip().splitlines(),
        "ordered mailbox, selector, gain cases and terminal sites",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    earlier = {
        0x0E0CAC: 0x2C21DA50,
        0x0E0CB0: 0x200F6D1C,
        0x0E0CB4: 0x2C21DA14,
        0x0E0CB8: 0x200F6D14,
    }
    need(
        words == wanted | earlier and len(wanted) == 12,
        "two local pools and four existing setup references",
    )
    need(
        d[0x19E0C0:0x19E0CA] == bytes.fromhex("01b4 0248 8446 01bc 6047")
        and unpack_from("<I", d, 0x19E0CC)[0] == 0x002B4A49,
        "terminal veneer",
    )
    terminal.verify(d)
    need(
        {int(x.split()[0], 16) for x in actual if x.endswith(" bl #0xc1b60c0")} == set(STOPS),
        "exact terminal calls",
    )
    anc = [row for row in threads.verify(d) if row[0] == "app_anc"]
    need(
        len(anc) == 1 and anc[0][1:5] == (0xE0C1E, 0x2C21DA54, 0xC0F8739, 0xE0738),
        "thread to local entry",
    )
    need(
        words[0xE07E4] == earlier[0xE0CB8] and words[0xE07E8] == words[0xE0718],
        "shared mailbox and current-byte pointers",
    )
    ref = earlier[0xE0CB4] - threads.FLASH
    need(ref == 0x205A14, "descriptor start")
    n, width, handles = unpack_from("<3I", d, ref)
    need((n, width, handles) == (20, 16, 0x200F6D48), "block pool and handle pair")
    need(unpack_from("<6I", d, ref + 12) == (0,) * 6, "pool attributes")
    need(unpack_from("<6I", d, ref + 36) == (0x2C21DA08, 0, 0, 0, 0, 0), "queue attributes")
    need(d[0x205A08:ref] == b"anc_mailbox\x00", "exact queue name")
    entries = tuple(d[0xE0770:0xE0775])
    need(entries == (35, 43, 24, 3, 6), "exact five entries without padding")
    targets = [0xC0F8770 + 2 * x for x in entries]
    need(targets == [0xC0F87B6, 0xC0F87C6, 0xC0F87A0, 0xC0F8776, 0xC0F877C], "case destinations")
    need(
        dispatch(1, 2, 2) == ("skip",) and dispatch(1, 258, 2) == ("prepare", 258, "change", 2),
        "full compare before low byte",
    )
    need(
        dispatch(0, 258, 2) == ("change", 2) and dispatch(2, 258, 2) == ("pair", 0, 2),
        "distinct low-byte consumers",
    )
    need(
        dispatch(3, 258, 2) == ("first", 258, "shared", 2) and dispatch(4, 258, 2) == ("shared", 2),
        "shared suffix",
    )
    print(
        "app_anc: 20 x 16 pool, queue of four-byte references, five TBB destinations; 14 terminal call sites; 125 data bytes"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
