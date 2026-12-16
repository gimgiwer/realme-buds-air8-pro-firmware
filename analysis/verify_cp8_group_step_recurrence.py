#!/usr/bin/env python3
"""Verify ordinary CP8 signed group-step generation, recentering and smoothing."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
RANGES = ((0x204514, 0x2045DE), (0x2045F2, 0x204600), (0x20922C, 0x2092A0))
SINGLE = {
    0x2044FC: "movs r4, #0",
    0x204500: "ldr r0, [r0, #0x14]",
    0x204512: "str r4, [sp, #4]",
    0x204CE0: "bl #0x2044f8",
}
OPS = """
00204514 ble #0x204600
00204516 mov r3, r1
00204518 add r1, sp, #4
0020451a mov lr, r1
0020451c mov.w sb, #1
00204520 add.w r8, r3, #-1
00204524 ldr.w sl, [pc, #0xfc]
00204528 add r8, r0
0020452a ldrb ip, [r3], #1
0020452e ldr.w r7, [sl, r2, lsl #2]
00204532 cmp.w ip, #0
00204536 beq #0x20453a
00204538 rsbs r7, r7, #0
0020453a add r4, r7
0020453c cmp r8, r3
0020453e str r4, [lr, #4]!
00204542 beq #0x204572
00204544 ldrb r7, [r3]
00204546 cmp r7, ip
00204548 beq #0x2045f2
0020454a add.w r2, r2, r2, lsl #1
0020454e adds r2, #2
00204550 asrs r2, r2, #2
00204552 ldrb ip, [r3], #1
00204556 bic.w r2, r2, r2, asr #31
0020455a mov.w sb, #1
0020455e ldr.w r7, [sl, r2, lsl #2]
00204562 cmp.w ip, #0
00204566 bne #0x204538
00204568 add r4, r7
0020456a cmp r8, r3
0020456c str r4, [lr, #4]!
00204570 bne #0x204544
00204572 cmp r0, #1
00204574 ldr r4, [sp, #4]
00204576 ble #0x204606
00204578 mov ip, r1
0020457a mov r2, r1
0020457c movs r3, #1
0020457e ldr r7, [r2, #4]!
00204582 adds r3, #1
00204584 cmp r0, r3
00204586 add r4, r7
00204588 bne #0x20457e
0020458a movs r2, #1
0020458c ldr r3, [r6, #4]
0020458e rsbs r4, r4, #0
00204590 smull r4, r3, r4, r3
00204594 lsrs r4, r4, #0x1f
00204596 orr.w r4, r4, r3, lsl #1
0020459a str r4, [sp, #4]
0020459c ldr r3, [ip, #4]!
002045a0 adds r2, #1
002045a2 add r3, r4
002045a4 cmp r0, r2
002045a6 str.w r3, [ip]
002045aa bne #0x20459c
002045ac mov r2, r5
002045ae mov r0, r6
002045b0 bl #0x20922c
002045b4 ldr r3, [r6, #0x14]
002045b6 cmp r3, #0
002045b8 ble #0x2045de
002045ba movs r3, #0
002045bc ldr r1, [pc, #0x60]
002045be subs r5, #4
002045c0 ldr r2, [r5, #4]!
002045c4 adds r3, #1
002045c6 cmp.w r2, #0x400
002045ca it ge
002045cc movge.w r2, #0x400
002045d0 cmp r2, r1
002045d2 it lt
002045d4 movlt r2, r1
002045d6 str r2, [r5]
002045d8 ldr r2, [r6, #0x14]
002045da cmp r2, r3
002045dc bgt #0x2045c0
002045f2 add.w sb, sb, #1
002045f6 add r2, sb
002045f8 cmp r2, #0x3f
002045fa it ge
002045fc movge r2, #0x3f
002045fe b #0x20452a
0020922c push {r4, r5, r6, r7, lr}
0020922e ldr r3, [r1]
00209230 str r3, [r2]
00209232 ldr r4, [r1, #4]
00209234 add r3, r4
00209236 ldrd r4, r5, [r1, #8]
0020923a add r4, r5
0020923c add r3, r4
0020923e adds r4, r3, #2
00209240 asrs r4, r4, #2
00209242 str r4, [r2, #4]
00209244 ldr r4, [r0, #0x14]
00209246 cmp r4, #4
00209248 ble #0x2092a0
0020924a mov.w ip, #2
0020924e subs r5, r1, #4
00209250 adds r6, r2, #4
00209252 ldr r4, [r5, #0x14]
00209254 ldr lr, [r5, #4]!
00209258 mov r7, ip
0020925a sub.w r4, r4, lr
0020925e add r3, r4
00209260 adds r4, r3, #2
00209262 asrs r4, r4, #2
00209264 str r4, [r6, #4]!
00209268 ldr r4, [r0, #0x14]
0020926a add.w ip, ip, #1
0020926e sub.w lr, r4, #2
00209272 cmp lr, ip
00209274 bgt #0x209252
00209276 add.w r7, r7, #0x40000000
0020927a subs r7, #1
0020927c lsls r0, r7, #2
0020927e add.w r4, r0, #8
00209282 add.w r7, r1, r7, lsl #2
00209286 adds r0, #0xc
00209288 ldr r5, [r7]
0020928a subs r3, r3, r5
0020928c ldr r5, [r1, r4]
0020928e ldr r1, [pc, #0x18]
00209290 smull r3, r1, r3, r1
00209294 lsrs r3, r3, #0x1f
00209296 orr.w r3, r3, r1, lsl #1
0020929a str r3, [r2, r4]
0020929c str r5, [r2, r0]
0020929e pop {r4, r5, r6, r7, pc}
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def s32(x):
    return ((x + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


def recurrence(symbols, start, table):
    j, repeat, total = start, 1, 0
    prefix, indices, repeats = [0], [], []
    for i, current in enumerate(symbols):
        if i:
            if current == symbols[i-1]:
                repeat += 1
                j = min(63, j + repeat)
            else:
                j = max(0, (3*j + 2) >> 2)
                repeat = 1
        total = s32(total + (table[j] if current == 0 else -table[j]))
        indices.append(j)
        repeats.append(repeat)
        prefix.append(total)
    return prefix, indices, repeats


def recenter(prefix, k):
    acc = s32(sum(prefix[1:]))
    bias = s32((s32(-acc) * s32(k)) >> 31)
    return [s32(bias + x) for x in prefix], bias


def smooth_and_clip(x, third, low):
    n = len(x)
    calculated = [x[0]]
    for i in range(1, n-2):
        calculated.append(s32(2 + sum(x[i-1:i+3])) >> 2)
    calculated.append(s32((s32(sum(x[-3:])) * third) >> 31))
    calculated.append(x[-2])
    return calculated, [max(low, min(1024, y)) for y in calculated]


def fixtures(table, third, low):
    def examine(symbols, j):
        p, index, repeats = recurrence(symbols, j, table)
        x, bias = recenter(p, 0x10000000)
        raw, out = smooth_and_clip(x, third, low)
        return p, index, repeats, bias, x, raw, out

    big = examine([0, 0, 0, 1, 1, 0], 60)
    p, index, repeats, bias, x, raw, out = big
    need(index == [60,62,63,47,49,37] and repeats == [1,2,3,1,2,1], "repeats and switch")
    need([table[j] for j in index] == [3386,3840,4096,1453,1677,717], "stock step values")
    need(p == [0,3386,7226,11322,9869,8192,8909] and bias == -6113, "signed running and center")
    need(x == [-6113,-2727,1113,5209,3756,2079,2796], "zero replaced by the common adjustment")
    need(raw == [-6113,-629,1838,3039,3460,2876,2079]
         and out == [-2560,-629,1024,1024,1024,1024,1024], "both clip limits")

    lower = examine([1, 1, 1, 0, 1, 0], 2)
    need(lower[1] == [2,4,7,5,4,3] and lower[3] == 50, "low-index nominal example")
    need(lower[5] == lower[6] == [50,7,-9,-28,-33,-27,-46], "signed shifts; not truncation")
    # At its third output word (index 2), intermediate -34 >> 2 is -9.
    need(2 + sum(lower[4][1:5]) == -34, "negative odd numerator witness")

    alternating = examine([0, 1, 0, 1, 0, 1], 0)
    need(alternating[1] == [0]*6 and alternating[3] == -3 and sum(alternating[0]) == 18,
         "negative correction floors -18/8 rather than truncating to -2")
    print("CP8 group steps: repeat indices", index, "correction", bias, "clipped", out)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def inst(addr):
        off = addr - VIEW
        return next(cs.disasm(d[off:off+4], addr, count=1), None)

    def literal(addr):
        ins = inst(addr)
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal {addr:#x}")
        return (((addr+4) & ~3) + op.mem.disp) - VIEW

    # Decode contiguous witnesses so Thumb IT predicates are not lost.
    rows = []
    for lo, hi in RANGES:
        cursor = lo
        for ins in cs.disasm(d[lo-VIEW:hi-VIEW], lo):
            need(ins.address == cursor, f"instruction {cursor:#x}")
            rows.append(f"{ins.address:08x} {ins.mnemonic} {ins.op_str}".rstrip())
            cursor += ins.size
        need(cursor == hi, "complete witness span")
    need(rows == OPS.strip().splitlines(), "ordered recurrence, center and smoother")
    for addr, expected in SINGLE.items():
        ins = inst(addr)
        need(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"instruction {addr:#x}")
    need(literal(0x204524) == 0x03D32C and literal(0x2045BC) == 0x03D328
         and literal(0x20928E) == 0x041FB0, "existing step/clip/smoother literal links")
    low, table_view = unpack_from("<iI", d, 0x03D328)
    third = unpack_from("<i", d, 0x041FB0)[0]
    need((low,table_view,third) == (-2560,0x2001059C,0x2AAAAAAA), "known words")
    need(0x05A4CC + table_view - 0x20010300 == 0x05A768, "previously typed data view")
    table = unpack_from("<64I", d, 0x05A768)
    need(table[0] == 6 and table[-1] == 4096 and tuple(sorted(set(table))) == table,
         "ordinary positive 64-word step lookup")
    fixtures(table, third, low)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
