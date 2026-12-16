#!/usr/bin/env python3
"""Check local ANC capture fields, setup copy and result callback on user index 2."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C0F7784, 0x0C0F789A),
    (0x0C110490, 0x0C11061C),
    (0x0C110634, 0x0C11064C),
    (0x0C0F89F8, 0x0C0F89FC),
    (0x0C11092C, 0x0C110958),
]
EXPECTED = """
0c0f7784 push {r4, lr}
0c0f7786 mov r4, r0
0c0f7788 bl #0xc0f89f8
0c0f778c cbz r0, #0xc0f77b6
0c0f778e vldr s15, [r0]
0c0f7792 vcvt.f32.s32 s15, s15
0c0f7796 vstr s15, [r4]
0c0f779a vldr s15, [r0, #4]
0c0f779e vcvt.f32.s32 s15, s15
0c0f77a2 vstr s15, [r4, #4]
0c0f77a6 vldr s15, [r0, #0xc]
0c0f77aa vcvt.f32.s32 s15, s15
0c0f77ae vstr s15, [r4, #8]
0c0f77b2 movs r0, #0
0c0f77b4 pop {r4, pc}
0c0f77b6 mov.w r3, #0x44000000
0c0f77ba str r3, [r4]
0c0f77bc str r3, [r4, #4]
0c0f77be str r3, [r4, #8]
0c0f77c0 movs r0, #0
0c0f77c2 pop {r4, pc}
0c0f77c4 push {r4, r5, r6, r7, lr}
0c0f77c6 mov r4, r0
0c0f77c8 movs r0, #1
0c0f77ca ldr r7, [pc, #0xd0]
0c0f77cc sub sp, #0x64
0c0f77ce mov r6, r0
0c0f77d0 bl #0xc075838
0c0f77d4 mov r0, r7
0c0f77d6 bl #0xc0f7784
0c0f77da ldr r5, [pc, #0xc4]
0c0f77dc ldr r3, [pc, #0xc4]
0c0f77de movs r1, #4
0c0f77e0 movs r0, #0x23
0c0f77e2 str r3, [r5, #4]
0c0f77e4 str r7, [r5]
0c0f77e6 bl #0xc0fee38
0c0f77ea movs r2, #0x54
0c0f77ec movs r1, #0
0c0f77ee add r0, sp, #0xc
0c0f77f0 bl #0xc1b5ce0
0c0f77f4 mov.w r3, #0x7d00
0c0f77f8 movs r1, #4
0c0f77fa movs r2, #0
0c0f77fc strd r3, r1, [sp, #0x10]
0c0f7800 movs r3, #0xf0
0c0f7802 mov r1, r2
0c0f7804 mov r0, r2
0c0f7806 str r3, [sp, #0x1c]
0c0f7808 strb.w r6, [sp, #0x34]
0c0f780c bl #0xc110634
0c0f7810 movs r2, #5
0c0f7812 mov r3, r0
0c0f7814 str r2, [sp, #0x20]
0c0f7816 str r3, [sp, #0x2c]
0c0f7818 movs r2, #3
0c0f781a mov.w r3, #0x2d0
0c0f781e add r1, sp, #0xc
0c0f7820 movs r0, #2
0c0f7822 str r3, [sp, #0x24]
0c0f7824 strb.w r2, [sp, #0x35]
0c0f7828 str r5, [sp, #0x30]
0c0f782a bl #0xc110490
0c0f782e movs r0, #2
0c0f7830 ldr r1, [pc, #0x74]
0c0f7832 bl #0xc11092c
0c0f7836 ldr r3, [pc, #0x74]
0c0f7838 ldrb.w r3, [r3, #0x38]
0c0f783c cbz r3, #0xc0f788c
0c0f783e movs r3, #0
0c0f7840 mov r1, r6
0c0f7842 movs r0, #2
0c0f7844 mov r2, r3
0c0f7846 str r6, [sp]
0c0f7848 bl #0xc110890
0c0f784c movs r3, #1
0c0f784e movs r1, #2
0c0f7850 add.w r2, sp, #0xb
0c0f7854 str r3, [sp]
0c0f7856 mov r0, r1
0c0f7858 strb.w r4, [sp, #0xb]
0c0f785c bl #0xc110890
0c0f7860 movs r1, #0xf0
0c0f7862 mov.w r0, #0x7d00
0c0f7866 bl #0xc0e43d8
0c0f786a ldr r3, [pc, #0x44]
0c0f786c ldr r0, [r3]
0c0f786e bl #0xc0f6388
0c0f7872 movs r0, #0
0c0f7874 bl #0xc075838
0c0f7878 ldr r3, [pc, #0x38]
0c0f787a mov.w r2, #0xaa0
0c0f787e ldr r1, [r3]
0c0f7880 ldr r0, [pc, #0x34]
0c0f7882 bl #0xc1b5710
0c0f7886 movs r0, #0
0c0f7888 add sp, #0x64
0c0f788a pop {r4, r5, r6, r7, pc}
0c0f788c mov r2, r3
0c0f788e mov r1, r3
0c0f7890 str r6, [sp]
0c0f7892 movs r0, #2
0c0f7894 bl #0xc110890
0c0f7898 b #0xc0f784c
0c110490 push.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c110494 cmp r0, #4
0c110496 mov r4, r0
0c110498 sub sp, #8
0c11049a bhi.w #0xc110612
0c11049e ldr.w sb, [pc, #0x18c]
0c1104a2 ldr r7, [pc, #0x178]
0c1104a4 rsb r5, r4, r4, lsl #3
0c1104a8 mov sl, r1
0c1104aa ldr.w r0, [sb, r0, lsl #2]
0c1104ae mov.w r1, #-1
0c1104b2 bl #0xc1acb04
0c1104b6 lsls r3, r5, #4
0c1104b8 ldrb.w r8, [r7, r3]
0c1104bc lsls r6, r4, #3
0c1104be add.w r5, r7, r5, lsl #4
0c1104c2 cmp.w r8, #0
0c1104c6 bne.w #0xc110604
0c1104ca mov r1, r8
0c1104cc movs r2, #0x70
0c1104ce mov r0, r5
0c1104d0 bl #0xc1b5ce0
0c1104d4 strd r8, r8, [r5, #0x5c]
0c1104d8 ldr.w r8, [pc, #0x154]
0c1104dc movs r2, #0x54
0c1104de mov r1, sl
0c1104e0 strb.w r4, [r5, #0x58]
0c1104e4 adds r0, r5, #4
0c1104e6 bl #0xc1b5710
0c1104ea ldrb.w r3, [r8]
0c1104ee add r1, sp, #4
0c1104f0 strb.w r3, [r5, #0x59]
0c1104f4 ldrb.w r3, [r5, #0x2c]
0c1104f8 mov r0, r4
0c1104fa strb.w r3, [sp, #4]
0c1104fe ldrb.w r3, [r5, #0x54]
0c110502 strb.w r3, [sp, #5]
0c110506 ldrb.w r3, [r5, #0x2d]
0c11050a strb.w r3, [sp, #6]
0c11050e ldrb.w r3, [r5, #0x55]
0c110512 strb.w r3, [sp, #7]
0c110516 bl #0xc10fad4
0c11051a ldr r0, [pc, #0x104]
0c11051c bl #0xc10fac8
0c110520 mov r0, r4
0c110522 bl #0xc10fc28
0c110526 ldrb.w r3, [r5, #0x2c]
0c11052a cbz r3, #0xc110560
0c11052c ldr r3, [r5, #0x14]
0c11052e cbnz r3, #0xc110534
0c110530 ldr r3, [r5, #0x10]
0c110532 str r3, [r5, #0x14]
0c110534 sub.w sl, r6, r4
0c110538 add.w sl, r7, sl, lsl #4
0c11053c ldrb.w r2, [sl, #0x2d]
0c110540 ldrb.w r3, [r8]
0c110544 mov r1, r5
0c110546 cmp r2, r3
0c110548 mov r0, r4
0c11054a mov.w r2, #0x70
0c11054e beq #0xc1105ee
0c110550 bl #0xc10fdc0
0c110554 movs r2, #0
0c110556 subs r3, r6, r4
0c110558 add.w r3, r7, r3, lsl #4
0c11055c strh.w r2, [r3, #0x6c]
0c110560 subs r3, r6, r4
0c110562 add.w r3, r7, r3, lsl #4
0c110566 ldrb.w r2, [r3, #0x54]
0c11056a cbz r2, #0xc1105c0
0c11056c ldr r2, [r3, #0x3c]
0c11056e cbnz r2, #0xc110574
0c110570 ldr r2, [r3, #0x38]
0c110572 str r2, [r3, #0x3c]
0c110574 subs r3, r6, r4
0c110576 add.w r3, r7, r3, lsl #4
0c11057a ldr r2, [r3, #0x40]
0c11057c cmp r2, #1
0c11057e ble #0xc110594
0c110580 movs r1, #1
0c110582 str r1, [r3, #0x40]
0c110584 ldr r1, [r3, #0x3c]
0c110586 mul r1, r2, r1
0c11058a str r1, [r3, #0x3c]
0c11058c ldr r1, [r3, #0x38]
0c11058e mul r2, r1, r2
0c110592 str r2, [r3, #0x38]
0c110594 ldrb.w r3, [r8]
0c110598 sub.w r8, r6, r4
0c11059c add.w r8, r7, r8, lsl #4
0c1105a0 ldrb.w r2, [r8, #0x55]
0c1105a4 mov r1, r5
0c1105a6 cmp r2, r3
0c1105a8 mov r0, r4
0c1105aa mov.w r2, #0x70
0c1105ae beq #0xc1105d8
0c1105b0 bl #0xc10fe00
0c1105b4 movs r2, #0
0c1105b6 subs r3, r6, r4
0c1105b8 add.w r3, r7, r3, lsl #4
0c1105bc strh.w r2, [r3, #0x6e]
0c1105c0 movs r3, #1
0c1105c2 subs r6, r6, r4
0c1105c4 ldr.w r0, [sb, r4, lsl #2]
0c1105c8 lsls r6, r6, #4
0c1105ca strb r3, [r7, r6]
0c1105cc bl #0xc1acb28
0c1105d0 movs r0, #0
0c1105d2 add sp, #8
0c1105d4 pop.w {r4, r5, r6, r7, r8, sb, sl, pc}
0c1105d8 b #0xc1105dc
0c1105da nop
0c1105dc ldrd r2, r3, [r8, #0x38]
0c1105e0 cmp r2, r3
0c1105e2 ite eq
0c1105e4 moveq r3, #1
0c1105e6 movne r3, #0
0c1105e8 strb.w r3, [r8, #2]
0c1105ec b #0xc1105b4
0c1105ee b #0xc1105f2
0c1105f0 nop
0c1105f2 ldrd r2, r3, [sl, #0x10]
0c1105f6 cmp r2, r3
0c1105f8 ite eq
0c1105fa moveq r3, #1
0c1105fc movne r3, #0
0c1105fe strb.w r3, [sl, #1]
0c110602 b #0xc110554
0c110604 ldr.w r0, [sb, r4, lsl #2]
0c110608 bl #0xc1acb28
0c11060c mov.w r0, #-1
0c110610 b #0xc1105d2
0c110612 mov r2, r0
0c110614 ldr r1, [pc, #0xc]
0c110616 ldr r0, [pc, #0x10]
0c110618 bl #0xc1b60c0
0c110634 cmp r0, #0
0c110636 ite eq
0c110638 moveq r0, #0
0c11063a movne.w r0, #0x100
0c11063e cbz r1, #0xc110644
0c110640 orr r0, r0, #0x200
0c110644 cbz r2, #0xc11064a
0c110646 orr r0, r0, #0x400
0c11064a bx lr
0c0f89f8 ldr r0, [pc, #0]
0c0f89fa bx lr
0c11092c push {r4, r5, r6, lr}
0c11092e mov r4, r0
0c110930 mov r5, r1
0c110932 ldr r6, [pc, #0x24]
0c110934 mov.w r1, #-1
0c110938 ldr.w r0, [r6, r0, lsl #2]
0c11093c bl #0xc1acb04
0c110940 ldr r3, [pc, #0x18]
0c110942 rsb r2, r4, r4, lsl #3
0c110946 add.w r3, r3, r2, lsl #4
0c11094a str r5, [r3, #0x64]
0c11094c ldr.w r0, [r6, r4, lsl #2]
0c110950 pop.w {r4, r5, r6, lr}
0c110954 b.w #0xc1acb28
"""
POOLS = [
    (
        0x0DF89C,
        (
            0x200F2310,
            0x200F6CA0,
            0x200CA89C,
            0x0C0F729D,
            0x200CBC70,
            0x200F104C,
            0x200CE300,
            0x200F6200,
        ),
    ),
    (0x0E09FC, (0x200F6D30,)),
    (
        0x0F861C,
        (
            0x20103A20,
            0x0C1103F5,
            0x2C1B7260,
            0x2C1C1C10,
            0x20103A0C,
            0x2010312A,
        ),
    ),
    (
        0x0F8958,
        (
            0x20103A0C,
            0x20103A20,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


def project(words):
    return unpack("<3f", pack("<3f", words[0], words[1], words[3]))


def setup(descriptor):
    config = bytearray(84)
    pack_into("<II", config, 4, 32000, 4)
    pack_into("<IIII", config, 16, 240, 5, 720, 0)
    pack_into("<II", config, 32, 0, descriptor)
    config[40:42] = bytes([1, 3])
    return config


def slot_inputs(config, user):
    slot = bytearray(112)
    slot[4:88] = config
    slot[88] = user
    return slot, tuple(slot[x] for x in (44, 84, 45, 85))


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
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    offset = ((item.address + 4) & ~3) + op.mem.disp - BASE
                    words[offset] = unpack_from("<I", d, offset)[0]
        need(pc == hi, f"last instruction of {lo:#x}")
    need(
        actual == EXPECTED.strip().splitlines(),
        "ordered capture setup, open and callback registration",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(words) == 17, "seventeen directly referenced words")
    need(
        words[0xE09FC] == 0x200F6D30 and words[0xDF89C] == 0x200F2310, "fixed three-word projection"
    )
    need(
        project((16777217, -7, 123, 51)) == (16777216.0, -7.0, 51.0),
        "signed conversion, rounding and skipped third word",
    )
    need(
        words[0xDF8A0] == 0x200F6CA0 and words[0xDF8A4] == 0x200CA89C,
        "separate descriptor and configuration",
    )
    need(
        words[0xF861C] == words[0xF895C] == 0x20103A20
        and words[0xF862C] == words[0xF8958] == 0x20103A0C,
        "shared state and mutex bases",
    )
    req = setup(words[0xDF8A0])
    slots, route = slot_inputs(req, 2)
    need(
        unpack_from("<10I", req) == (0, 32000, 4, 0, 240, 5, 720, 0, 0, 0x200F6CA0),
        "all first ten setup words",
    )
    need(req[40:] == bytes([1, 3]) + bytes(42), "remaining setup bytes")
    need((len(slots), route, slots[88]) == (112, (1, 0, 3, 0), 2), "local byte projection")
    need(240 * 1000000 == 7500 * 32000, "nominal 7.5 ms input span")
    record = words[0xF861C] + 2 * 112
    need(
        record == 0x20103B00 and record + 100 == 0x20103B64 and words[0xDF8A8] == 0xC0F729D,
        "capture callback slot",
    )
    need(words[0xDF8B4] == 0x200CE300 and words[0xDF8B8] == 0x200F6200, "boot coefficient staging")
    need(unpack_from("<I", d, 0x244284)[0] == 0x2C018000 + 0x2352C4, "initial row-zero source")
    print(
        "Capture user 2: 84-byte setup, 112-byte local record, 1/0/3/0 projection, separate callback and 2720-byte coefficient staging; 68 literal bytes"
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
