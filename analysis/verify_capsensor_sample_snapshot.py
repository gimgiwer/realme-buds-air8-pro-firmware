#!/usr/bin/env python3
"""Verify local capsensor snapshot status, field permutation and deferred count."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
BIAS = 0x4CCCC
STRIDE = 36
STATUS = 0x20103100
LITERALS = (
    (0x0C10F68C, 0x0C10F780, STATUS),
    (0x0C10F6FA, 0x0C10F774, 0x201030F8),
    (0x0C10F700, 0x0C10F778, 0x201030FA),
    (0x0C10F714, 0x0C10F77C, 0x201030FC),
    (0x0C10F81A, 0x0C10F8E4, STATUS),
    (0x0C10F83C, 0x0C10F8E4, STATUS),
    (0x0C10F86E, 0x0C10F8E4, STATUS),
    (0x0C10F816, 0x0C10F8EC, 0x201030F9),
    (0x0C10F85E, 0x0C10F8EC, 0x201030F9),
)
OPS = """
0c10e88a add.w r4, r4, r4, lsl #3
0c10e88e and r3, r6, #7
0c10e892 strb.w r3, [r5, r4, lsl #2]
0c10e8a6 ubfx r6, r6, #4, #4
0c10e8aa add.w r4, r5, r4, lsl #2
0c10e8ae orr.w r6, r6, r3, lsl #4
0c10e8b2 str r6, [r4, #0x10]
0c10e93a subs r4, r1, #0
0c10e93c ble #0xc10e984
0c10e93e movs r5, #0
0c10e940 adds r5, #1
0c10e942 cmp r4, r5
0c10e946 add.w lr, r0, #0x10
0c10e94a beq #0xc10e984
0c10e94c mov r3, r1
0c10e94e mov r2, r5
0c10e950 ldrb.w ip, [r3, #0x24]
0c10e954 ldrb r0, [lr, #-0x10]
0c10e958 adds r2, #1
0c10e95a cmp ip, r0
0c10e95c bhs #0xc10e96e
0c10e95e strb ip, [lr, #-0x10]
0c10e962 strb.w r0, [r3, #0x24]
0c10e966 ldr r0, [r1, #0x10]
0c10e968 ldr r6, [r3, #0x34]
0c10e96a str r6, [r1, #0x10]
0c10e96c str r0, [r3, #0x34]
0c10e96e cmp r4, r2
0c10e970 add.w r3, r3, #0x24
0c10e974 bne #0xc10e950
0c10e976 adds r5, #1
0c10e978 cmp r4, r5
0c10e97a add.w r1, r1, #0x24
0c10e97e add.w lr, lr, #0x24
0c10e982 bne #0xc10e94c
0c10f68a movs r3, #4
0c10f690 cmp r5, #0
0c10f692 strb.w r3, [r8]
0c10f696 ble #0xc10f740
0c10f698 movs r4, #0
0c10f69a mov r1, r4
0c10f69c mov r0, r6
0c10f69e adds r4, #1
0c10f6a0 bl #0xc10e864
0c10f6a4 cmp r5, r4
0c10f6a6 bne #0xc10f69a
0c10f6cc movs r3, #5
0c10f6ce mov r1, r5
0c10f6d0 mov r0, r6
0c10f6d2 strb.w r3, [r8]
0c10f6d6 bl #0xc10e938
0c10f6da mov r2, r4
0c10f6dc add.w r5, r5, r5, lsl #3
0c10f6e0 add.w r0, r6, #0x10
0c10f6e4 ldr.w r3, [r0, r2, lsl #2]
0c10f6e8 add.w r3, r3, #0x4c800
0c10f6ec addw r3, r3, #0x4cc
0c10f6f0 str.w r3, [r0, r2, lsl #2]
0c10f6f4 adds r2, #9
0c10f6f6 cmp r5, r2
0c10f6f8 bne #0xc10f6e4
0c10f6fc ldrb r3, [r4]
0c10f6fe cbz r3, #0xc10f726
0c10f702 ldrb r3, [r3]
0c10f704 cbnz r3, #0xc10f714
0c10f710 b.w #0xc10ed24
0c10f716 ldr r3, [r2]
0c10f718 adds r1, r3, #1
0c10f71a cmp r3, #5
0c10f71c str r1, [r2]
0c10f71e bgt #0xc10f732
0c10f728 bl #0xc10f5f4
0c10f72c movs r3, #1
0c10f72e strb r3, [r4]
0c10f730 b #0xc10f700
0c10f73c b.w #0xc10f450
0c10f7b2 bl #0xc10f95c
0c10f7b6 cmp r0, #0
0c10f7b8 beq #0xc10f846
0c10f7ba movs r4, #0xf
0c10f7ce ldrh.w r3, [sp, #0x38]
0c10f7d2 and r3, r3, #0x7f
0c10f7d6 cmp r3, r5
0c10f7d8 ble #0xc10f82c
0c10f7e8 ldrh.w r3, [sp, #0x38]
0c10f7ec and r3, r3, #0x7f
0c10f7f0 cmp r3, r5
0c10f7f2 ble #0xc10f838
0c10f800 ldrh.w r3, [sp, #0x38]
0c10f804 and r3, r3, #0x7f
0c10f808 cmp r3, r5
0c10f80a ble #0xc10f838
0c10f80c mov r1, r5
0c10f80e mov r0, r7
0c10f810 bl #0xc10f678
0c10f814 movs r3, #3
0c10f81c ldrb.w r4, [r8]
0c10f820 strb r3, [r5]
0c10f822 cbz r4, #0xc10f87a
0c10f824 ldrb r0, [r5]
0c10f82c movs r0, #1
0c10f82e bl #0xc1ad004
0c10f832 subs r4, #1
0c10f834 bne #0xc10f7c2
0c10f836 b #0xc10f7da
0c10f838 movs r3, #2
0c10f83a mov r0, r3
0c10f83e strb r3, [r2]
0c10f86c movs r3, #1
0c10f870 ldrb.w r4, [r8]
0c10f874 strb r3, [r5]
0c10f876 cmp r4, #0
0c10f878 bne #0xc10f824
0c10f8da movs r3, #1
0c10f8dc strb.w r3, [r8]
0c10f8e0 b #0xc10f824
0c10f924 movs r0, #7
0c10f926 bx lr
0c10f9bc bl #0xc10f924
0c10f9c0 mov r1, r0
0c10f9c8 b.w #0xc10f7a8
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def project_records(records):
    """Sort only offset 0 and offset 16 together, retaining all other bytes."""
    records = [bytearray(row) for row in records]
    for i, current in enumerate(records[:-1]):
        for later in records[i+1:]:
            if later[0] < current[0]:
                current[0], later[0] = later[0], current[0]
                current[16:20], later[16:20] = later[16:20], current[16:20]
    for row in records:
        x = int.from_bytes(row[16:20], "little")
        row[16:20] = (x+BIAS).to_bytes(4, "little")
    return records


def path_status(ready, polling, first, second, n=7):
    if not ready:
        return 1, 0
    waits = 0
    for v in polling[:15]:
        if (v & 127) > n:
            break
        waits += 1
    return (3 if (first & 127) > n and (second & 127) > n else 2), waits


def deferred(old):
    return old+1, old > 5


def fixture():
    rows = []
    for i, tag, sample in ((2, 10, 0x12345), (2, 20, 0xFFFFF), (1, 30, 0x00012)):
        q = bytearray([tag]*STRIDE)
        q[0] = i
        q[16:20] = sample.to_bytes(4, "little")
        rows.append(q)
    out = project_records(rows)
    assert [r[0] for r in out] == [1, 2, 2]
    assert [int.from_bytes(r[16:20], "little") for r in out] == [BIAS+18, 0x14CCCB, BIAS+0x12345]
    for before, after in zip(rows, out, strict=True):
        assert len(after[1:16])+len(after[20:]) == 31
        assert before[1:16]+before[20:] == after[1:16]+after[20:]
    assert path_status(False, [], 0, 0) == (1, 0)
    assert path_status(True, [7]*15, 8, 8) == (3, 15)
    assert path_status(True, [8], 7, 8) == (2, 0)
    assert path_status(True, [8], 8, 7) == (2, 0)
    assert path_status(True, [0x88], 0x88, 8) == (3, 0)
    assert deferred(5) == (6, False)
    assert deferred(6) == (7, True)


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        op = ins.operands[1]
        must(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+op.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, literal-XIP)[0] == expected, f"word at {literal:#x}")
    fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"capsensor sample snapshot verification failed: {error}\n")
    print("ok: local snapshot confirmation, two-field permutation and deferred count")


if __name__ == "__main__":
    main()
