#!/usr/bin/env python3
"""Check the analysis timer constructor, nominal intervals and callback argument."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C125AE0, 0x0C125AEE),
    (0x0C125B2A, 0x0C125B46),
    (0x0C125B6C, 0x0C125BE2),
    (0x0C125EE0, 0x0C125F10),
    (0x0C103CAE, 0x0C103CB8),
    (0x0C103DCC, 0x0C103DD6),
    (0x0C104378, 0x0C104380),
    (0x0C12A54C, 0x0C12A556),
    (0x0C1A8A9E, 0x0C1A8AA8),
    (0x0C1ACCD8, 0x0C1ACCE6),
    (0x0C1AD36C, 0x0C1AD392),
    (0x0C1AD0F4, 0x0C1AD11A),
    (0x0C1AD11A, 0x0C1AD134),
    (0x0C1AD134, 0x0C1AD168),
    (0x0C1AD0AE, 0x0C1AD0CC),
    (0x0C1AD29E, 0x0C1AD2D8),
    (0x0C1AD306, 0x0C1AD312),
]
EXPECTED = """
0c125ae0 push {r3, r4, r5, lr}
0c125ae2 ldr r5, [pc, #0x64]
0c125ae4 ldr r3, [r5]
0c125ae6 cbz r3, #0xc125b2a
0c125ae8 ldr r4, [pc, #0x60]
0c125aea ldr r1, [r4]
0c125aec cbz r1, #0xc125b3a
0c125b2a ldr r0, [pc, #0x34]
0c125b2c bl #0xc1acce8
0c125b30 ldr r4, [pc, #0x18]
0c125b32 str r0, [r5]
0c125b34 ldr r1, [r4]
0c125b36 cmp r1, #0
0c125b38 bne #0xc125aee
0c125b3a ldr r2, [pc, #0x28]
0c125b3c ldr r0, [pc, #0x28]
0c125b3e bl #0xc1accd8
0c125b42 str r0, [r4]
0c125b44 b #0xc125aee
0c125b6c push {r3, r4, r5, r6, r7, lr}
0c125b6e mov r5, r0
0c125b70 movs r4, #0
0c125b72 ldr r7, [pc, #0x70]
0c125b74 mov r3, r5
0c125b76 ldr r2, [pc, #0x70]
0c125b78 mov r6, r1
0c125b7a ldr r0, [pc, #0x70]
0c125b7c ldr r1, [pc, #0x70]
0c125b7e bl #0xc1435a8
0c125b82 mov.w r1, #-1
0c125b86 ldr r0, [r7]
0c125b88 bl #0xc1acb04
0c125b8c ldr r2, [pc, #0x64]
0c125b8e mov r1, r4
0c125b90 strd r4, r4, [r2]
0c125b94 strd r4, r4, [r2, #8]
0c125b98 strd r4, r4, [r2, #0x10]
0c125b9c ldr r0, [pc, #0x58]
0c125b9e movs r2, #0x2c
0c125ba0 bl #0xc1b5ce0
0c125ba4 movs r2, #0x2c
0c125ba6 mov r1, r4
0c125ba8 ldr r0, [pc, #0x50]
0c125baa bl #0xc1b5ce0
0c125bae movs r2, #2
0c125bb0 ldr r3, [pc, #0x4c]
0c125bb2 cmp.w r6, #0x3e8
0c125bb6 str r4, [r3]
0c125bb8 ldr r3, [pc, #0x48]
0c125bba strh r5, [r3]
0c125bbc ldr r3, [pc, #0x48]
0c125bbe strb r4, [r3]
0c125bc0 ldr r3, [pc, #0x48]
0c125bc2 strb r4, [r3]
0c125bc4 ldr r3, [pc, #0x48]
0c125bc6 strb r2, [r3]
0c125bc8 beq #0xc125bd8
0c125bca ldr r2, [pc, #0x48]
0c125bcc ldr r3, [pc, #0x48]
0c125bce mov r1, r6
0c125bd0 ldr r0, [r2]
0c125bd2 str r5, [r3]
0c125bd4 bl #0xc1ad398
0c125bd8 ldr r0, [r7]
0c125bda bl #0xc1acb28
0c125bde movs r0, #0
0c125be0 pop {r3, r4, r5, r6, r7, pc}
0c125ee0 push {r4, r5, lr}
0c125ee2 mov r4, r0
0c125ee4 ldr r3, [pc, #0x28]
0c125ee6 sub sp, #0xc
0c125ee8 ldrh r5, [r3]
0c125eea ldr r2, [pc, #0x28]
0c125eec mov r3, r5
0c125eee ldr r1, [pc, #0x28]
0c125ef0 ldr r0, [pc, #0x28]
0c125ef2 str r4, [sp]
0c125ef4 bl #0xc1435a8
0c125ef8 cmp r4, r5
0c125efa beq #0xc125f00
0c125efc add sp, #0xc
0c125efe pop {r4, r5, pc}
0c125f00 movs r0, #0xd
0c125f02 bl #0xc150798
0c125f06 add sp, #0xc
0c125f08 pop.w {r4, r5, lr}
0c125f0c b.w #0xc125e84
0c103cae mov.w r1, #0x3e8
0c103cb2 ldrh r0, [r7, #0x1c]
0c103cb4 bl #0xc125b6c
0c103dcc mov.w r1, #0x3e8
0c103dd0 ldrh r0, [r5, #0x1c]
0c103dd2 bl #0xc125b6c
0c104378 mov.w r1, #0x3e8
0c10437c bl #0xc125b6c
0c12a54c mov.w r1, #0x3e8
0c12a550 subs r0, #3
0c12a552 bl #0xc125b6c
0c1a8a9e mov.w r1, #0x3e8
0c1a8aa2 movs r0, #0
0c1a8aa4 bl #0xc125b6c
0c1accd8 mov r3, r0
0c1accda cbz r0, #0xc1acce4
0c1accdc ldr r0, [r3], #4
0c1acce0 b.w #0xc1ad36c
0c1acce4 bx lr
0c1ad36c push {r4, r5}
0c1ad36e mrs r4, ipsr
0c1ad372 cbnz r4, #0xc1ad37a
0c1ad374 mrs r5, primask
0c1ad378 cbz r5, #0xc1ad380
0c1ad37a pop {r4, r5}
0c1ad37c movs r0, #0
0c1ad37e bx lr
0c1ad380 mrs r4, basepri
0c1ad384 cmp r4, #0
0c1ad386 bne #0xc1ad37a
0c1ad388 ldr.w ip, [pc, #8]
0c1ad38c svc #0
0c1ad38e pop {r4, r5}
0c1ad390 bx lr
0c1ad0f4 cbz r0, #0xc1ad164
0c1ad0f6 cmp r1, #1
0c1ad0f8 push {r3, r4, r5, r6, r7, lr}
0c1ad0fa mov r6, r1
0c1ad0fc bhi #0xc1ad148
0c1ad0fe mov r5, r0
0c1ad100 mov r7, r2
0c1ad102 mov r4, r3
0c1ad104 cbz r3, #0xc1ad13a
0c1ad106 ldr r0, [r3, #8]
0c1ad108 ldr r2, [r3]
0c1ad10a cbz r0, #0xc1ad134
0c1ad10c ands r3, r0, #3
0c1ad110 bne #0xc1ad148
0c1ad112 ldr r1, [r4, #0xc]
0c1ad114 cmp r1, #0x1f
0c1ad116 bls #0xc1ad148
0c1ad118 strb r3, [r0, #2]
0c1ad11a movs r3, #0
0c1ad11c str r2, [r0, #4]
0c1ad11e mov.w r2, #0x1f2
0c1ad122 strd r5, r7, [r0, #0x18]
0c1ad126 strd r3, r3, [r0, #8]
0c1ad12a strd r3, r3, [r0, #0x10]
0c1ad12e strb r6, [r0, #3]
0c1ad130 strh r2, [r0]
0c1ad132 pop {r3, r4, r5, r6, r7, pc}
0c1ad134 ldr r3, [r3, #0xc]
0c1ad136 cbnz r3, #0xc1ad148
0c1ad138 mov r4, r2
0c1ad13a ldr r3, [pc, #0x2c]
0c1ad13c ldr.w r0, [r3, #0x8c]
0c1ad140 cbz r0, #0xc1ad152
0c1ad142 bl #0xc1af704
0c1ad146 cbnz r0, #0xc1ad14c
0c1ad148 movs r0, #0
0c1ad14a pop {r3, r4, r5, r6, r7, pc}
0c1ad14c mov r2, r4
0c1ad14e movs r3, #1
0c1ad150 b #0xc1ad118
0c1ad152 movs r2, #1
0c1ad154 movs r1, #0x20
0c1ad156 ldr.w r0, [r3, #0x80]
0c1ad15a bl #0xc1acf24
0c1ad15e cmp r0, #0
0c1ad160 beq #0xc1ad148
0c1ad162 b #0xc1ad14c
0c1ad164 movs r0, #0
0c1ad166 bx lr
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
0c1ad306 bl #0xc1b6290
0c1ad30a mov r8, r0
0c1ad30c ldrd r3, r0, [sp, #8]
0c1ad310 blx r3
"""
POOLS = [
    (0x10DB4C, (0x201051E4,)),
    (
        0x10DB64,
        (
            0x201051E8,
            0x2C21FBF0,
        ),
    ),
    (
        0x10DBE4,
        (
            0x201051D4,
            0x2C1C258C,
            0x0006DD02,
            0xFFC0708C,
            0x201051B8,
            0x20105160,
            0x2010518C,
            0x201051D8,
            0x2010515C,
            0x201051DE,
            0x201051DD,
            0x201051D0,
            0x201051E4,
            0x201051E8,
        ),
    ),
    (
        0x10DF10,
        (
            0x2010515C,
            0x2C1C25B0,
            0xFFC07218,
            0x00014102,
        ),
    ),
    (0x195168, (0x200CE1DC,)),
    (0x195394, (0x0C1AD0F5,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


FLASH = 0x2C018000


def direct_calls(d, dest):
    """Match Thumb BL T1 encodings only in the main, pre-sensor XIP region."""
    for off in range(0x5BC6C, 0x1C8E10 - 3, 2):
        if d[off + 1] & 0xF8 != 0xF0:
            continue
        a, b = unpack_from("<HH", d, off)
        if b & 0xD000 != 0xD000:
            continue
        sign = a >> 10 & 1
        i1 = 1 ^ sign ^ ((b >> 13) & 1)
        i2 = 1 ^ sign ^ ((b >> 11) & 1)
        delta = (i1 << 23) | (i2 << 22) | ((a & 1023) << 12) | ((b & 2047) << 1)
        if BASE + off + 4 + delta - (sign << 24) == dest:
            yield BASE + off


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
        "analysis setup, start, timer pair stores, queue and expiry",
    )
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(
        words == wanted | {0x10DB48: 0x201051D4, 0x10DB60: 0x2C21FBE0} and len(wanted) == 23,
        "timer pools and existing mutex references",
    )
    need(
        words[0x10DB68] - FLASH == 0x207BF0
        and unpack_from("<5I", d, 0x207BF0) == (0xC125EE1, FLASH + 0x1A332C, 0, 0, 0),
        "timer descriptor",
    )
    need(d[0x1A332C:0x1A3347] == b"AUDIO_ANALYSIS_CHECK_TIMER\0", "timer name")
    need(
        words[0x10DBE8] - FLASH == 0x1AA58C
        and d[0x1AA58C:0x1AA5AE] == b"app_tws_ibrt_audio_analysis_start\0",
        "start label",
    )
    need(
        words[0x10DF14] - FLASH == 0x1AA5B0
        and d[0x1AA5B0:0x1AA5D8] == b"app_tws_ibrt_audio_analysis_check_timer\0",
        "expiry label",
    )
    need(words[0x10DB4C] == words[0x10DC14] == 0x201051E4, "same timer handle")
    need(words[0x10DC04] == words[0x10DF10] == 0x2010515C, "same halfword")
    need(words[0x195394] == 0xC1AD0F5 and words[0x195168] == 0x200CE1DC, "timer creator and kernel")
    sites = (0xC103CB4, 0xC103DD2, 0xC10437C, 0xC12A552, 0xC1A8AA4)
    need(tuple(direct_calls(d, 0xC125B6C)) == sites, "five main XIP direct callers")
    need(
        {int(x.split()[0], 16) for x in actual if x.endswith(" bl #0xc125b6c")} == set(sites),
        "witnesses cover all five direct branches",
    )
    need(
        {int(x.split()[0], 16) for x in actual if x.endswith(" mov.w r1, #0x3e8")}
        == {0xC103CAE, 0xC103DCC, 0xC104378, 0xC12A54C, 0xC1A8A9E},
        "five interval loads",
    )
    argument = words[0x10DB64]
    need(
        argument == words[0x10DC18] == 0x201051E8,
        "literal argument and separate word store destination",
    )
    need(not any(argument == v for v in range(65536)), "argument is not the halfword value")
    print(
        "Audio analysis: 5 direct calls with 1000 skip the local timer start; RTX pair uses the address, not its contents."
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
