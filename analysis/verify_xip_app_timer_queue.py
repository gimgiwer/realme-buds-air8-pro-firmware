#!/usr/bin/env python3
"""Check the ordinary local XIP app-timer table and its two clock conversions."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
RAM1 = 0x002B0200
RAM1_FILE = 0x20B0
RECORDS = 0x200CEB44
TIMER_HANDLE = 0x200CECE8
MUTEX_HANDLE = 0x200CECF4

# Source instruction, PC-relative literal location, stored word.
LITERALS = (
    (0x0C07B524, 0x0C07B590, RECORDS),
    (0x0C07B594, 0x0C07B5D0, TIMER_HANDLE),
    (0x0C07B5F0, 0x0C07B6CC, RECORDS),
    (0x0C07B67A, 0x0C07B6D0, TIMER_HANDLE),
    (0x0C07B5EC, 0x0C07B6D4, MUTEX_HANDLE),
    (0x0C07B600, 0x0C07B6D8, 0x200CECF0),
    (0x0C07B822, 0x0C07B868, RECORDS),
    (0x0C07B7E4, 0x0C07B86C, 0x2C1D8230),
    (0x0C07B82C, 0x0C07B870, 0x2C1D821C),
    (0x0C07B6F2, 0x0C07B874, MUTEX_HANDLE),
    (0x0C07B700, 0x0C07B878, TIMER_HANDLE),
    (0x0C07B884, 0x0C07B8F0, RECORDS),
    (0x0C07B880, 0x0C07B8F4, MUTEX_HANDLE),
    (0x0C080DA6, 0x0C080DE4, 0x0C07FF45),
    (0x0C080DD6, 0x0C080DE4, 0x0C07FF45),
    (0x0C080DC0, 0x0C080DE8, 0x0C07FE4D),
    (0x0C07603A, 0x0C076078, 0x0C076009),
    (0x0C081DF8, 0x0C081E38, 0x0C081C6D),
    (0x0C081ED6, 0x0C081F28, 0x0C081C39),
    (0x0C1B5F72, 0x0C1B5F7C, 0x002B7295),
    (0x0C1B6292, 0x0C1B629C, 0x002B6F95),
    (0x0C1B63B2, 0x0C1B63BC, 0x002B7345),
    (0x0C1ACAF8, 0x0C1ACB00, 0x0C1AC7B9),
    (0x0C1AD388, 0x0C1AD394, 0x0C1AD0F5),
    (0x0C1AD3AA, 0x0C1AD3B8, 0x0C1AD225),
)
# Straight-line and branch witnesses. Isolated disassembly deliberately
# checks IT as its own instruction, not via a mnemonic suffix on the next.
OPS = """
0c076032 movs r1, #0
0c076034 movw r2, #0x2710
0c076038 mov r0, r1
0c07603c str r1, [sp]
0c07603e bl #0xc07b6dc
0c080da0 movs r1, #0
0c080da2 movs r2, #0xc8
0c080da4 mov r0, r1
0c080da8 str r1, [sp]
0c080daa bl #0xc07b6dc
0c080db8 movs r1, #0
0c080dba movw r2, #0x3a98
0c080dbe mov r0, r1
0c080dc2 str r1, [sp]
0c080dc4 bl #0xc07b6dc
0c080dd0 movs r1, #0
0c080dd2 movs r2, #0x64
0c080dd4 mov r0, r1
0c080dd8 str r4, [sp]
0c080dda bl #0xc07b6dc
0c081dfa movs r0, #1
0c081dfc bl #0xc07b87c
0c081ed8 movs r0, #1
0c081eda bl #0xc07b87c
0c07b520 bl #0xc1b6290
0c07b528 mov.w r7, #-1
0c07b536 cmp r4, #0x1e
0c07b53a ldrb r3, [r5]
0c07b53c adds r5, #0xe
0c07b540 beq #0xc07b534
0c07b542 rsb r6, r4, r4, lsl #3
0c07b548 add.w r6, sb, r6, lsl #1
0c07b54c ldr.w fp, [r6, #2]
0c07b546 movs r0, #1
0c07b550 bl #0xc1b5f70
0c07b554 sub.w r0, fp, r0
0c07b558 cmp r0, r8
0c07b55a bls #0xc07b578
0c07b55c ldr.w r3, [r6, #2]
0c07b562 cmp r7, r3
0c07b564 it hs
0c07b566 mov r7, r3
0c07b56a mov.w r2, #1
0c07b570 cbnz r2, #0xc07b582
0c07b578 movs r0, #1
0c07b57a bl #0xc1b5f70
0c07b57e add.w r7, r0, r8
0c07b584 str.w r7, [sl]
0c07b59a cmp r0, #1
0c07b5a8 bl #0xc1ad398
0c07b5e2 bl #0xc1b6290
0c07b5e8 bl #0xc1b6290
0c07b60a ldr.w r2, [sb]
0c07b60e cbz r2, #0xc07b65c
0c07b610 mov r1, r0
0c07b612 mov r0, r3
0c07b614 blx r2
0c07b616 adds r4, #1
0c07b618 cmp r4, #0x1e
0c07b61a add.w r5, r5, #0xe
0c07b61e beq #0xc07b668
0c07b622 rsb r3, r4, r4, lsl #3
0c07b626 add.w r3, r6, r3, lsl #1
0c07b62c beq #0xc07b616
0c07b62e ldr.w r2, [r3, #2]
0c07b632 cmp sl, r2
0c07b634 blo #0xc07b616
0c07b636 ldr.w r3, [r3, #6]
0c07b63c beq #0xc07b616
0c07b63e ldrb r2, [r5, #1]
0c07b640 ldr.w r0, [r5, #0xa]
0c07b644 ldr.w r3, [r5, #6]
0c07b648 str.w fp, [r5]
0c07b64c str.w fp, [r5, #4]
0c07b650 str.w fp, [r5, #8]
0c07b654 strh.w fp, [r5, #0xc]
0c07b658 cmp r2, #0
0c07b65a bne #0xc07b60a
0c07b65c adds r4, #1
0c07b65e blx r3
0c07b660 cmp r4, #0x1e
0c07b662 add.w r5, r5, #0xe
0c07b666 bne #0xc07b620
0c07b66c bl #0xc1acb28
0c07b672 bl #0xc07b518
0c07b676 cmp r0, #1
0c07b678 beq #0xc07b688
0c07b67e bl #0xc1ad3bc
0c07b68a bl #0xc1b63b0
0c07b692 bl #0xc1b63b0
0c07b696 cmp r4, r0
0c07b698 bhs #0xc07b6a6
0c07b69a movs r0, #0x14
0c07b69c bl #0xc07b594
0c07b6a8 bl #0xc1b63b0
0c07b6b0 bl #0xc1b63b0
0c07b6b4 subs r0, r4, r0
0c07b6b6 cmp r0, #0x14
0c07b6b8 bls #0xc07b69a
0c07b6ca b #0xc07b69c
0c07b6e4 mov r4, r3
0c07b6e8 mov sb, r0
0c07b6ea mov r7, r1
0c07b6ec mov r6, r2
0c07b6ee bl #0xc1b6290
0c07b6f8 ldr.w r3, [r8]
0c07b70a bl #0xc1acb04
0c07b712 cmp r1, #0
0c07b714 beq.w #0xc07b81e
0c07b71e cmp.w sb, #0
0c07b722 bne #0xc07b7c6
0c07b730 cmp.w ip, #0x1e
0c07b734 beq #0xc07b7c8
0c07b736 ldrb r0, [r2]
0c07b738 rsb r3, ip, ip, lsl #3
0c07b73c add.w r3, r1, r3, lsl #1
0c07b740 adds r2, #0xe
0c07b742 cmp r0, #0
0c07b744 beq #0xc07b72c
0c07b746 ldr.w r3, [r3, #6]
0c07b74a cmp r4, r3
0c07b74c bne #0xc07b72c
0c07b74e movs r3, #0
0c07b750 mov.w lr, #1
0c07b760 str.w r3, [r1, r0, lsl #1]
0c07b764 str.w r3, [sb, #4]
0c07b768 str.w r3, [sb, #8]
0c07b76c strh.w r3, [sb, #0xc]
0c07b770 strb.w r7, [sb, #1]
0c07b774 strb.w lr, [r1, r0, lsl #1]
0c07b778 bl #0xc1b6290
0c07b782 bl #0xc1b5f70
0c07b786 ldr r3, [sp, #0x30]
0c07b788 add r6, r0
0c07b78a str.w r3, [sb, #0xa]
0c07b78e str.w r4, [sb, #6]
0c07b794 str.w r6, [sb, #2]
0c07b798 bl #0xc07b518
0c07b79e bl #0xc1b63b0
0c07b7a6 bl #0xc1b63b0
0c07b7aa cmp r4, r0
0c07b7ac bhs #0xc07b7f8
0c07b7ae movs r0, #0x14
0c07b7b0 bl #0xc07b594
0c07b7d4 cmp.w ip, #0x1e
0c07b7da ldrb r2, [r3]
0c07b7dc adds r3, #0xe
0c07b7e0 bne #0xc07b7d0
0c07b7e6 bl #0xc1acce8
0c07b7ec str.w r0, [r8]
0c07b7fa bl #0xc1b63b0
0c07b802 bl #0xc1b63b0
0c07b806 subs r0, r4, r0
0c07b808 cmp r0, #0x14
0c07b80a bls #0xc07b7ae
0c07b81e mov.w r2, #0x1a4
0c07b826 bl #0xc1b5ce0
0c07b82a ldr r1, [sp, #4]
0c07b82e mov r2, r1
0c07b830 bl #0xc1accd8
0c07b834 str.w r0, [sl]
0c07b89a ldrb.w r4, [ip]
0c07b8a2 add.w lr, r5, r2, lsl #1
0c07b8a8 add.w ip, ip, #0xe
0c07b8ae cbz r4, #0xc07b8b8
0c07b8b0 ldr.w r1, [lr, #6]
0c07b8b4 cmp r7, r1
0c07b8b6 beq #0xc07b8cc
0c07b8b8 cmp r3, #0x1e
0c07b8cc cbnz r6, #0xc07b8dc
0c07b8de str r3, [r5, r2]
0c07b8e0 str.w r3, [lr, #4]
0c07b8e4 str.w r3, [lr, #8]
0c07b8e8 strh.w r3, [lr, #0xc]
0c07b8ec b #0xc07b8ce
0c1acce0 b.w #0xc1ad36c
0c1accea b.w #0xc1acae0
0c1ac7be ldrd r2, r5, [r4]
0c1ac7c2 ldr r0, [r0, #8]
0c1ac7ea ldr r3, [r4, #0xc]
0c1ac7e0 strb r5, [r0, #3]
0c1ac7e2 str r2, [r0, #4]
0c1ad0a2 ldrb r3, [r4, #3]
0c1ad0a4 cmp r3, #1
0c1ad0a6 beq #0xc1ad0de
0c1ad0a8 strb r6, [r4, #1]
0c1ad0e2 bl #0xc1ad028
0c1ad12e strb r6, [r0, #3]
0c1ad106 ldr r0, [r3, #8]
0c1ad108 ldr r2, [r3]
0c1ad122 strd r5, r7, [r0, #0x18]
0c1ad134 ldr r3, [r3, #0xc]
0c1ad23e str r1, [r0, #0x14]
0c1ad3ae svc #0
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def file_offset(va):
    return va-XIP if va >= XIP else RAM1_FILE+va-RAM1


def ins_at(md, image, va):
    p = file_offset(va)
    return next(md.disasm(image[p:p+4], va, count=1))


def first_slot(rows, op, callback):
    if op == 0:
        matched = next((i for i, row in enumerate(rows) if row and row[2] == callback), None)
        if matched is not None:
            return matched
    return next((i for i, row in enumerate(rows) if row is None), None)


def first_wake(rows, now, ticks_per_s):
    e = (ticks_per_s+999)//1000  # one millisecond, rounded up
    due = [row[1] for row in rows if row]
    if not due:
        return None
    d = now+e if any(t-e <= now for t in due) else min(due)
    return d


def rounded_ms(t, f):
    return (1000*t+f//2)//f


def rearm(due, base, f):
    return max(20, rounded_ms(due, f)-rounded_ms(base, f))


def fixture():
    # Nominal software-counter rate and synthetic positive non-wrapping ticks.
    f = 16_000
    rows = [None] * 30
    rows[0] = (0, 4_032, 2, 9)
    rows[first_slot(rows, 0, 7)] = (0, 1_600, 7, 1)
    assert first_slot(rows, 0, 7) == 1
    assert first_slot(rows, 1, 7) == 2
    rows[first_slot(rows, 0, 7)] = (0, 3_200, 7, 0)
    assert [row[3] for row in rows if row] == [9, 0]
    assert first_wake(rows, 2_880, f) == 3_200
    assert rearm(3_200, 2_880, f) == 20
    assert first_wake(rows, 3_184, f) == 3_200
    assert rearm(3_200, 3_184, f) == 20
    assert rearm(3_200, 2_879, f) == 20   # Round stamps, not the difference.
    assert rearm(3_200, 2_870, f) == 21
    assert rearm(3_208, 2_871, f) == 22
    assert rounded_ms(3_208-2_871, f) == 21
    seen = []
    for i, row in enumerate(rows):
        if row and row[1] <= 4_032:
            rows[i] = None
            seen.append((row[2], row[3]))
    assert seen == [(2, 9), (7, 0)]  # Index order, not deadline order.
    assert first_wake(rows, 4_032, f) is None


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        ins = ins_at(md, image, int(p, 16))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = ins_at(md, image, va)
        operand = ins.operands[1]
        must(operand.type == ARM_OP_MEM and operand.mem.base == ARM_REG_PC,
             f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+operand.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, literal-XIP)[0] == expected, f"word at {literal:#x}")

    timer = 0x2C1D821C-FLASH
    mutex = 0x2C1D8230-FLASH
    must(unpack_from("<5I", image, timer) == (0x0C07B5D9, 0x2C1B8DE8, 0, 0, 0),
         "timer callback and attributes")
    must(unpack_from("<4I", image, mutex) == (0x2C1D8208, 11, 0, 0), "mutex attributes")
    for start, end, label in (
        (0x1A0DE8, 0x1A0DF3, b"QC_OSTIMER\0"),
        (0x1C0208, 0x1C0219, b"qc_ostimer_mutex\0"),
    ):
        must(image[start:end] == label, f"exact NUL-delimited name at {start:#x}")
    must(RECORDS+30*14 == TIMER_HANDLE, "queue's exact packed end")
    must(unpack_from("<I", image, 0xB59C)[0] == 16_000, "initial system-counter rate")
    must(unpack_from("<I", image, 0x234A18)[0] == 1_000, "configured RTOS rate")
    fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"app-timer verification failed: {error}\n")
    print("ok: app-timer table, callback registration, nominal clock conversion and dispatch")


if __name__ == "__main__":
    main()
