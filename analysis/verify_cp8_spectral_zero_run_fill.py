#!/usr/bin/env python3
"""Verify the ordinary CP8 spectral zero-run fill and local gain arithmetic."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x039888, 0x042168, 0x00200B80
LITERALS = (
    (0x00204646, 0x03D4A4, 0x30800000),
    (0x0020464A, 0x03D4A8, 0x35800000),
    (0x00205868, 0x03E5AC, 0x66666667),
)
OPS = """
00204628 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
00204632 ldr r3, [r0, #0x14]
00204634 ldr.w sb, [sp, #0x38]
0020463a ble.w #0x20476c
00204642 ble.w #0x20476c
00204646 vldr s13, [pc, #0x154]
0020464a vldr s14, [pc, #0x154]
00204662 cmp r3, #0
00204666 blt.w #0x204772
00204672 vldr s15, [r3]
00204676 vcvt.f32.s32 s15, s15
0020467a vmul.f32 s15, s15, s14
00204688 cmp r3, sb
0020468e mov sl, sb
00204692 vcvt.s32.f32 s12, s12, #0x14
00204696 add.w lr, r0, r3, lsl #2
0020469a ldr r3, [r1, #4]
0020469c vmov r2, s12
002046a0 cmp sb, r3
002046a2 ite le
002046a4 rsb sl, sl, sb
002046a8 rsb sl, sl, r3
002046c4 ldrd r5, r4, [r3, #-0x10]
002046c8 smull r5, fp, r2, r5
002046d0 lsrs r5, r5, #0x14
002046d2 orr.w r5, r5, fp, lsl #12
002046d6 str r5, [r3, #-0x10]
00204704 str r1, [r3, #-0x4]
00204720 smull r3, r1, r2, r3
00204724 lsr.w r3, r3, #0x14
00204728 orr.w r3, r3, r1, lsl #12
0020472c str.w r3, [lr]
00204772 ldr r2, [sp, #8]
0020477e vldr s15, [r3]
00204782 vcvt.f32.s32 s15, s15
00204786 vmul.f32 s15, s15, s13
0020478a b #0x20467e
002048c8 movs r1, #0xa
002048ca str.w r0, [r4, #0x998]
00204a10 movs r1, #0x14
00204a16 bl #0x208c70
00204a1a movw r2, #0x607f
00204a20 strh r2, [r0]
00204b20 movs r1, #0x14
00204b24 bl #0x208c70
00204b2c ldr.w r3, [fp, #0x998]
00204b32 str r3, [sp, #0x34]
00204b42 str r0, [sp, #0x58]
002051b6 ldr r3, [sp, #0x50]
002051b8 add.w r6, fp, #0x184
002051bc add.w r6, r6, r3, lsl #2
002051c0 vldr s16, [r6]
002051c4 vcmp.f32 s16, #0
00205836 ldr r3, [sp, #0x18]
00205840 cmp r3, #0x17
00205842 beq #0x2058c6
00205846 ldr r6, [sp, #0x34]
00205848 ldr.w r2, [fp, #0x9a0]
0020584c add.w r0, fp, #0x4c
00205852 addw r1, fp, #0x9cc
00205856 mov r3, r6
00205858 bl #0x204628
0020585c vldr s15, [fp, #0x4c]
00205860 vmul.f32 s16, s16, s15
00205864 ldr.w r3, [fp, #0x24]
00205868 ldr r5, [pc, #0x38]
0020586a ldr.w r0, [fp, #0x17c]
0020586e smull r2, r5, r5, r3
00205872 asrs r3, r3, #0x1f
00205874 rsb r5, r3, r5, asr #3
00205878 sub.w lr, r0, #2
0020587c cmp r5, lr
0020587e vneg.f32 s15, s16
00205882 bge #0x2058c6
00205884 movw r7, #0x41c5
00205888 mvn r8, #2
0020588c ldr r4, [sp, #0x58]
0020588e subs r3, r5, #2
00205890 cmp r0, r3
00205892 ble #0x2058b6
00205894 add.w r2, r5, #0x40000000
00205898 subs r2, #3
0020589a add.w r2, r6, r2, lsl #2
0020589e b #0x2058ae
002058a8 adds r3, #1
002058aa cmp r0, r3
002058ac beq #0x2058b6
002058ae ldr r1, [r2, #4]!
002058b2 cmp r1, #0
002058b4 beq #0x2058a8
002058b6 add.w sb, r5, #2
002058ba cmp sb, r3
002058bc blt.w #0x205a4a
002058c0 adds r5, #1
002058c2 cmp lr, r5
002058c4 bgt #0x20588e
002058c6 movs r2, #1
002058c8 ldr r1, [sp, #0x34]
002058d6 bl #0x2073a0
00205a4a sub.w ip, r3, #2
00205a4e cmp ip, r5
00205a50 ble.w #0x205d00
00205a54 mov r1, r5
00205a56 ldrh r2, [r4]
00205a58 rsb sl, r2, r2, lsl #4
00205a5c add.w sl, r2, sl, lsl #2
00205a60 rsb sl, sl, sl, lsl #3
00205a64 rsb sl, sl, sl, lsl #4
00205a68 add.w r2, r2, sl, lsl #1
00205a6c add r2, r7
00205a6e uxth r2, r2
00205a70 strh r2, [r4]
00205a72 lsls r2, r2, #0x10
00205a74 ite pl
00205a76 vcvt.s32.f32 s14, s16
00205a7a vcvt.s32.f32 s14, s15
00205a7e vmov r2, s14
00205a82 str.w r2, [r6, r1, lsl #2]
00205a86 adds r1, #2
00205a88 cmp ip, r1
00205a8a bgt #0x205a56
00205a8c sub.w r5, r8, r5
00205a90 add r5, r3
00205a92 bic r5, r5, #1
00205a96 add r5, sb
00205a98 adds r5, #2
00205a9a b #0x2058c0
00208c70 ldr.w r0, [r0, r1, lsl #2]
00208c74 bx lr
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def s32(x):
    return ((x & 0xFFFFFFFF) ^ 0x80000000) - 0x80000000


def scaled(word, q20):
    return s32((word * q20) >> 20)


def initial_index(p):
    high = s32((p * 0x66666667) >> 32)
    return (high >> 3) - (p >> 31)


def one_run(x, g, bound, a, seed):
    j = g - 2
    while j < bound and x[j] == 0:
        j += 1
    if j <= g + 2:
        return g + 1, seed, []
    history = []
    for i in range(g, j - 2, 2):
        seed = (12811 * seed + 16837) & 0xFFFF
        x[i] = int(-a if seed & 0x8000 else a)
        history.append((i, seed, x[i]))
    return j + 1 + ((j - g) & 1), seed, history


def synthetic():
    require([initial_index(p) for p in (240, 480, 960)] == [12, 24, 48], "local P/20 reciprocal")
    require((scaled(3, 0xC0000), scaled(-3, 0xC0000)) == (2, -3), "product bits 20 through 51")
    x = [0] * 20
    x[19] = 9
    start = initial_index(240)
    require(start == 12 and start < 20 - 2, "starting and ending count roles")
    pos, seed, writes = one_run(x, start, 20, 2.75, 0x607F)
    require((pos, seed) == (21, 0xEFA6) and pos >= 20 - 2, "odd-gap resume and stop")
    require(writes == [(12, 0x353A, 2), (14, 0xDF43, -2), (16, 0xEFA6, -2)],
            "updated halfword, alternating positions and signed truncation")
    require([(i, y) for i, y in enumerate(x) if y] == [(12, 2), (14, -2), (16, -2), (19, 9)],
            "preserve nonselected words including terminator")
    x = [0] * 20
    x[14] = 9
    before = x[:]
    require(one_run(x, start, 20, 2.75, 0x607F) == (13, 0x607F, []) and
            x == before, "run equality must not advance seed or store")
    x = [0] * 20
    pos, _, writes = one_run(x, start, 20, 2.75, 0x607F)
    require(pos == 21 and [i for i, _, _ in writes] == [12, 14, 16], "even gap at exclusive scan end")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def off(addr):
        p = addr - EXEC + FILE_START
        require(FILE_START <= p < FILE_END, "CP8 overlay address")
        return p

    def ins(a):
        p = off(a)
        return next(cs.disasm(data[p:p+4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    for addr, expected_off, expected_word in LITERALS:
        i = ins(addr)
        require(i is not None and i.mnemonic.startswith(("ldr", "vldr")), f"literal load at {addr:#x}")
        src = i.operands[1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        p = off(((addr + 4) & ~3) + src.mem.disp)
        require(p == expected_off and unpack_from("<I", data, p)[0] == expected_word,
                f"literal location and value at {addr:#x}")
    synthetic()
    print("CP8 spectral fill: local gain, exact zero-run scan, sign recurrence and resume verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
