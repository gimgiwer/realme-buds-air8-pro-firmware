#!/usr/bin/env python3
"""Verify normal local CP0 voice-module construction and arena bindings."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
XIP = 0x0C018000
ANNOTATIONS = (
    (0x02280C, 0x022818, "cp0-voice-bf-construction-bindings"),
    (0x022854, 0x022858, "cp0-voice-bf-config-return-word"),
    (0x0242E0, 0x0242EC, "cp0-voice-ns-construction-bindings"),
    (0x024350, 0x024354, "cp0-voice-ns-config-return-word"),
    (0x02B274, 0x02B278, "cp0-voice-local-arena-no-op-veneer"),
    (0x02B2F4, 0x02B2F8, "cp0-voice-local-arena-builder-veneer"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - (XIP if a >= XIP else CP0)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation, p, raw in (
        (0x00205674, "ldr r2, [pc, #0x6c]", 0x02280C, 0x2001E082),
        (0x0020568A, "ldr r3, [pc, #0x5c]", 0x022810, 0x2001E0CC),
        (0x002056CE, "ldr r0, [pc, #0x1c]", 0x022814, 0x2001E08E),
        (0x00205728, "ldr r0, [pc, #0]", 0x022854, 0x80000010),
        (0x002070CE, "ldr r2, [pc, #0xe8]", 0x0242E0, 0x2001E3F0),
        (0x002070E8, "ldr r3, [pc, #0xd0]", 0x0242E4, 0x2001E410),
        (0x00207192, "ldr r2, [pc, #0x2c]", 0x0242E8, 0x2001E3FC),
        (0x00207224, "ldr r0, [pc, #0]", 0x024350, 0x80000010),
        (0x0020E142, "ldr r0, [pc, #8]", 0x02B274, 0x0C106C55),
        (0x0020E1C2, "ldr r0, [pc, #8]", 0x02B2F4, 0x0C106B81),
        (0x0020E122, "ldr r0, [pc, #8]", 0x02B254, 0x0C106BF9),
        (0x0020E282, "ldr r0, [pc, #8]", 0x02B3B4, 0x0C106BA1),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock literal word")

    for va, off in (
        (0x2001E082, 0x04FF02), (0x2001E0CC, 0x04FF4C), (0x2001E08E, 0x04FF0E),
        (0x2001E3F0, 0x050270), (0x2001E410, 0x050290), (0x2001E3FC, 0x05027C),
    ):
        need(va - 0x20010300 + 0x042180 == off, "already mapped target load view")

    instructions = """
205670 push {r4, r5, lr}
205676 mov r5, r0
205678 add r1, sp, #4
20567a adds r0, #0x18
20567c bl #0x20e1c0
205680 movs r2, #8
205682 movs r1, #0x18
205684 add r0, sp, #4
205686 bl #0x20e120
20568c str r5, [r0, #4]
205690 str r3, [r0]
205692 movs r2, #0x20
205694 movs r1, #1
205698 bl #0x20439c
20569c str r0, [r4, #0xc]
2056a0 movs r1, #0x68
2056a4 bl #0x204a3c
2056a8 str r0, [r4, #0x10]
2056ac movs r1, #0xa0
2056b0 bl #0x2053d0
2056b4 str r0, [r4, #0x14]
2056b8 movs r2, #8
2056ba movs r1, #0x64
2056bc add r0, sp, #4
2056be bl #0x20e120
2056c6 str r0, [r4, #8]
2056d0 bl #0x2b2a70
2056dc add r0, sp, #4
2056de bl #0x20e140
2070c4 push.w {r4, r5, r6, r7, r8, lr}
2070ca ldrh.w r6, [r0, #0x4c]
2070d2 mov r1, sp
2070d4 adds r0, #0x18
2070d6 bl #0x20e1c0
2070da movs r2, #8
2070dc mov.w r1, #0x150
2070e0 mov r0, sp
2070e2 bl #0x20e120
2070e6 lsls r7, r6, #3
2070ea str r3, [r0]
2070ee str r5, [r0, #4]
2070f0 movs r2, #8
2070f2 mov r1, r7
2070f4 mov r0, sp
2070f6 bl #0x20e280
2070fa lsl.w r8, r6, #2
2070fe str.w r0, [r4, #0x120]
207102 movs r2, #8
207104 mov r1, r8
207106 mov r0, sp
207108 bl #0x20e280
20710c movs r2, #8
20710e str.w r0, [r4, #0x124]
207112 mov r1, r8
207114 mov r0, sp
207116 bl #0x20e280
20711a movs r2, #8
20711c str.w r0, [r4, #0x128]
207120 mov r1, r7
207122 mov r0, sp
207124 bl #0x20e280
207128 movs r2, #8
20712a str.w r0, [r4, #0x12c]
20712e mov r1, r7
207130 mov r0, sp
207132 bl #0x20e280
207136 movs r2, #8
207138 str.w r0, [r4, #0x13c]
20713c mov r1, r7
20713e mov r0, sp
207140 bl #0x20e280
207144 str.w r0, [r4, #0x140]
20714a bl #0x205db8
20714e str.w r0, [r4, #0xd8]
207162 bl #0x205e9c
207166 str.w r0, [r4, #0xe4]
207174 bl #0x2061d0
207178 str.w r0, [r4, #0xe8]
207186 bl #0x20679c
20718a str.w r0, [r4, #0xf0]
207194 add r1, sp, #0x1c
207196 mov r0, sp
207198 bl #0x20e1c0
20719c add r0, sp, #0x1c
20719e bl #0x205808
2071a2 str.w r0, [r4, #0xdc]
2071aa mov r0, sp
2071ac bl #0x20e140
2071b0 add r0, sp, #0x1c
2071b2 bl #0x20e140
20e140 push {r0}
20e144 mov ip, r0
20e146 pop {r0}
20e148 bx ip
20e1c0 push {r0}
20e1c4 mov ip, r0
20e1c6 pop {r0}
20e1c8 bx ip
c106b82 ldr r4, [r0, #4]
c106b84 ldr r3, [r0, #0xc]
c106b86 ldr r0, [r0, #0x18]
c106b88 strd r2, r4, [r1]
c106b8c ldr r2, [r4, #0xc]
c106b8e str r2, [r1, #0x10]
c106b90 movs r2, #0
c106b92 strd r3, r3, [r1, #8]
c106b96 strd r2, r0, [r1, #0x14]
c106b9e bx lr
c106c54 bx lr
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 voice module construction, allocation requests and arena bindings (40 bytes).")


if __name__ == "__main__":
    main()
