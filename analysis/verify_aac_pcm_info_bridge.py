#!/usr/bin/env python3
"""Verify ordinary CP4 AAC PCM info view and backend boundary literals."""

from argparse import ArgumentParser
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02C098
VENEERS = 0x0035C030 - 0x019BB8
DATA = (
    (0x019BBC, 0x019BC0, "aac-pcm-info-rom-target"),
    (0x019BC4, 0x019BC8, "aac-pcm-stage-rom-target"),
    (0x02CA8C, 0x02CA90, "aac-output-publication-diagnostic-pointer"),
    (0x050E74, 0x050EAF, "aac-output-publication-diagnostic"),
)
OPS = """
00201408 add r1, sp, #0x40
0020140a bl #0x201a24
0020140e ldr r2, [sp, #0x40]
00201410 cmp r2, #0
00201412 beq #0x2014e0
00201414 ldr r3, [pc, #0x154]
00201416 ldrh.w r1, [sp, #0x44]
0020141a ldrb.w r2, [sp, #0x46]
0020141e ldr r0, [r3]
00201420 mul r2, r1, r2
00201424 ldrb.w lr, [r0, #5]
00201428 lsls r3, r2, #1
0020142a cmp.w lr, #0x18
0020142e beq #0x2014ea
00201430 cmp.w r1, #0x400
00201434 bne.w #0x2015a2
00201438 add r7, r3
0020143a mov.w r1, #0x400
00201458 strh r1, [r4, #0xc]
00201470 ldrh r2, [r4, #0x12]
00201474 add r7, r2
00201476 strh r7, [r4, #0x12]
00201478 bl #0x2009fc
0020147c cmp r0, #0
0020147e beq #0x20151c
00201480 mov r1, r0
00201482 ldr r0, [pc, #0xf0]
00201484 bl #0x2b4a48
002014ca ldrh r2, [r4, #0x12]
002014cc add r7, r2
002014ce uxth r7, r7
002014d0 strh r7, [r4, #0x12]
002014e0 movs r6, #1
002014e2 b #0x20143a
002014ea ldrb.w r0, [r0, #0x2d]
002014ee cmp r0, #0x18
002014f0 bne #0x201430
002014f2 ldr r0, [sp, #0x34]
002014f4 lsr.w lr, r3, #1
002014f8 cbz r3, #0x201514
002014fa add.w ip, r0, lr, lsl #1
002014fe add.w lr, r0, lr, lsl #2
00201502 ldrsh r3, [ip, #-0x2]!
00201506 lsls r3, r3, #8
00201508 cmp r0, ip
0020150a str r3, [lr, #-0x4]!
0020150e bne #0x201502
00201510 ldrh.w r1, [sp, #0x44]
00201514 lsls r3, r2, #2
00201516 b #0x201430
00201934 push {r3, lr}
00201936 bl #0x35c038
0020193a uxth r0, r0
0020193c pop {r3, pc}
00201948 b.w #0x35c030
00201a24 cbz r0, #0x201a52
00201a26 push {r4, lr}
00201a28 mov r4, r1
00201a2a cbz r1, #0x201a4c
00201a2c ldr r0, [r0]
00201a2e bl #0x201948
00201a32 mov r3, r0
00201a34 ldr r2, [r3]
00201a36 movs r0, #0
00201a38 str r2, [r4]
00201a3a ldr r2, [r3, #4]
00201a3c strh r2, [r4, #4]
00201a3e ldr r2, [r3, #8]
00201a40 strb r2, [r4, #6]
00201a42 ldr r2, [r3, #0x14]
00201a44 str r2, [r4, #8]
00201a46 ldr r3, [r3, #0x20]
00201a48 strb r3, [r4, #0xc]
00201a4a pop {r4, pc}
00201a7e bl #0x201934
00201a86 bl #0x201948
00201a94 ldrd r3, r2, [r2, #4]
00201a98 mul r3, r2, r3
00201a9c lsl.w r3, r3, #1
00201aa0 str r3, [r5, #8]
0035c030 ldr.w pc, [pc, #0]
0035c038 ldr.w pc, [pc, #0]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def snapshot(info):
    return {0: info[0], 4: info[4] & 0xFFFF, 6: info[8] & 0xFF, 8: info[0x14],
            0xC: info[0x20] & 0xFF}


def block_bytes(view, out_width, stream_width):
    if not view[0]:
        return 0
    return view[4] * view[6] * (4 if out_width == stream_width == 24 else 2)


def host_check():
    n = 1024
    info = {0: 1, 4: n, 8: 2, 0x14: 0x23456789, 0x20: 0x12}
    view = snapshot(info)
    need(view == {0: 1, 4: 1024, 6: 2, 8: 0x23456789, 0xC: 0x12}, "local view fields")
    need(block_bytes(view, 16, 16) == block_bytes(view, 24, 16) == 4096, "two-byte lanes")
    need(block_bytes(view, 24, 24) == 8192, "four-byte lanes")
    info[8] = 1
    need(block_bytes(snapshot(info), 16, 16) == 2048, "single lane at the same count")
    info[0] = 0
    need(block_bytes(snapshot(info), 16, 16) == 0, "zero tag skips this count add")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def off(addr):
        return addr-(VENEERS if addr >= 0x0035C000 else VIEW)

    def inst(addr):
        p = off(addr)
        return next(cs.disasm(d[p:p+4], addr, count=1), None)

    def literal(addr):
        ins = inst(addr)
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC,
             f"pc-relative literal at {addr:#x}")
        return off(((addr+4) & ~3)+op.mem.disp)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        ins = inst(int(anchor, 16))
        need(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"instruction {anchor}")
    for addr, p, v in ((0x0035C030, 0x019BBC, 0x00033671),
                       (0x0035C038, 0x019BC4, 0x00033489),
                       (0x00201482, 0x02CA8C, 0x200104FC)):
        need(literal(addr) == p and unpack_from("<I", d, p)[0] == v, f"literal {p:#x}")
    need(0x050C78 + 0x200104FC - 0x20010300 == 0x050E74, "CP4 diagnostic data alias")
    expected = b"[CP][AAC] a2dp_cp_consume_emtpy_out_frame() failed: ret=%d\x00"
    need(d[0x050E74:0x050EAF] == expected, "complete NUL-terminated output label")
    need(sum(b-a for a,b,_ in DATA) == 71 and all(
        a1 <= b0 for (_,a1,_),(b0,_,_) in pairwise(DATA)
    ), "71 disjoint typed bytes")
    host_check()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    parser.add_argument("--ranges", action="store_true")
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    if args.ranges:
        for a,b,tag in DATA:
            print(f"0x{a:06x}\t0x{b:06x}\t{tag}\taac-pcm-info-bridge.md#checked-file-spans")
    else:
        print("Verified AAC PCM info snapshot, worker byte arithmetic and 71 literal/label bytes.")
