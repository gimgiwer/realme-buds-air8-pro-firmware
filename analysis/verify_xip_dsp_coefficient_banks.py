#!/usr/bin/env python3
"""Verify main-XIP FIR coefficient banks and the two local resampler init paths."""

from argparse import ArgumentParser
from hashlib import sha256
from math import fsum, isfinite
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
UP_ALIAS, UP_FILE = 0x0035C000, 0x019B88
INIT_RAM, INIT_FILE = 0x200C8180, 0x23E104
BANKS = (
    (0x203A28, 0x203AA8, 2, 32, 0.952148),
    (0x203AA8, 0x203B68, 3, 48, 0.952208),
    (0x203B68, 0x203CE8, 6, 96, 0.952208),
    (0x203CE8, 0x203E68, 4, 96, 1.008484),
)
DESCRIPTORS, DESCRIPTORS_END = 0x203E68, 0x203EE8
SELECTORS, SELECTORS_END = 0x23EED0, 0x23EEF0
SCALE, SCALE_BITS = 0x0C0DE150, 0x3F7851EC

# Capstone is used as a disassembler only. These anchors cover both tap loops,
# the constructor's lengths and calls, and the two upper-SRAM initializers.
OPS = """
0c0ddfde ldr.w r5, [r3, r5, lsl #2]
0c0ddfea movs r1, #4
0c0ddfee ldr r0, [r5, #8]
0c0ddff0 blx r3
0c0ddff6 str r2, [r4, #0x20]
0c0de000 ldr r3, [r4, #0xc]
0c0de004 ldrb r3, [r3]
0c0de008 beq #0xc0de0b0
0c0de016 vldr s15, [r5, #4]
0c0de01a ldr r2, [r5, #0xc]
0c0de01c vcvt.f32.s32 s15, s15
0c0de020 add.w r2, r2, r3, lsl #2
0c0de024 vldr s14, [r2]
0c0de028 vmul.f32 s15, s15, s14
0c0de02c vmul.f32 s15, s15, s13
0c0de030 ldr r2, [r4, #0x20]
0c0de032 add.w r2, r2, r3, lsl #2
0c0de036 vstr s15, [r2]
0c0de03a ldr r2, [r5, #8]
0c0de03c adds r3, #1
0c0de03e cmp r2, r3
0c0de040 bgt #0xc0de016
0c0de042 ldr r3, [r5, #4]
0c0de044 ldr r0, [r4, #4]
0c0de048 mul r0, r3, r0
0c0de04e str r0, [r4, #0x3c]
0c0de070 ldrd r2, r3, [r5, #4]
0c0de074 sdiv r3, r3, r2
0c0de078 ldr r0, [r4, #4]
0c0de07c add r0, r3
0c0de082 subs r0, #1
0c0de08e ldr r3, [r4, #0x20]
0c0de090 ldrh r2, [r5, #8]
0c0de092 ldrb r1, [r5, #4]
0c0de094 strd ip, r8, [sp]
0c0de098 bl #0xc1b5bd0
0c0de0ba ldr r1, [r5, #0xc]
0c0de0bc ldr r2, [r4, #0x20]
0c0de0be add.w r1, r1, r3, lsl #2
0c0de0c2 vldr s15, [r1]
0c0de0c6 vmul.f32 s15, s15, s14
0c0de0ca add.w r2, r2, r3, lsl #2
0c0de0ce vstr s15, [r2]
0c0de0d2 ldr r2, [r5, #8]
0c0de0d4 adds r3, #1
0c0de0d6 cmp r2, r3
0c0de0d8 bgt #0xc0de0ba
0c0de0da ldr r3, [r5, #4]
0c0de0dc ldr r0, [r4, #4]
0c0de0e0 sdiv r0, r0, r3
0c0de0e6 str r0, [r4, #0x3c]
0c0de10a ldr r0, [r5, #8]
0c0de10c ldrd r3, r2, [r4]
0c0de110 add r0, r2
0c0de116 subs r0, #1
0c0de120 ldr r3, [r4, #0x20]
0c0de122 ldrb r2, [r5, #4]
0c0de124 ldrh r1, [r5, #8]
0c0de126 strd r6, r8, [sp]
0c0de12a bl #0xc1b6380
0c1b5bd4 mov ip, r0
0c1b5bd8 bx ip
0c1b6384 mov ip, r0
0c1b6388 bx ip
0035e364 udiv r0, r2, r1
0035e368 mls r4, r1, r0, r2
0035e36e cbnz r4, #0x35e38c
0035e370 str r3, [r5, #4]
0035e372 ldr r3, [sp, #0x14]
0035e376 subs r2, r3, #1
0035e378 add r2, r0
0035e37a strh r0, [r5, #2]
0035e37c mov r1, r4
0035e380 lsls r2, r2, #2
0035e382 bl #0x2b028c
0035e38c mvn r0, #1
0035dad2 ldrd r7, ip, [sp, #0x18]
0035dad6 udiv r4, ip, r2
0035dada mls r4, r2, r4, ip
0035dade cbnz r4, #0x35dafe
0035dae4 str r3, [r0, #4]
0035dae6 subs r3, r1, #1
0035dae8 add r3, ip
0035daea strh r1, [r0, #2]
0035daec lsls r2, r3, #2
0035daee mov r1, r4
0035daf2 bl #0x2b028c
0035dafe mvn r0, #1
0c0f5d14 ldr r1, [r1]
0c0f5d16 ldr r0, [r3]
0c0f5d18 bl #0xc0f67ac
0c0f67ac cmp.w r0, #0x7d00
0c0f67b8 beq #0xc0f6800
0c0f67ba movw r3, #0xbb80
0c0f67be cmp r0, r3
0c0f67c0 beq #0xc0f67ea
0c0f67c4 cmp r0, r3
0c0f67c6 bne #0xc0f67e4
0c0f67c8 mov.w r8, #4
0c0f67d2 bl #0xc0f6d5c
0c0f67d6 cbnz r0, #0xc0f67f0
0c0f67d8 str r0, [r5]
0c0f67dc cmp r4, #5
0c0f67ea mov.w r8, #3
0c0f67f2 mov r2, r8
0c0f67f4 movs r1, #1
0c0f67f6 mov r0, r6
0c0f67f8 bl #0xc0ddfc4
0c0f67fc str r0, [r5]
0c0f6800 mov.w r8, #1
"""


def need(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def f32(x: float) -> float:
    return unpack("<f", pack("<f", x))[0]


def bits(x: float) -> int:
    return unpack("<I", pack("<f", x))[0]


def verify(data: bytes) -> None:
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        if UP_ALIAS <= addr < UP_ALIAS + 0x1D0C8 - UP_FILE:
            return UP_FILE + addr - UP_ALIAS
        p = addr - XIP
        need(0x5BC6C <= p < 0x1C8E10, f"XIP instruction {addr:#x}")
        return p

    for line in OPS.strip().splitlines():
        raw_addr, mnemonic, operands = line.split(maxsplit=2)
        addr = int(raw_addr, 16)
        p = off(addr)
        ins = next(md.disasm(data[p:p + 4], addr, count=1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    def literal(load: int, register: str, target: int, value: int) -> None:
        p = off(load)
        ins = next(md.disasm(data[p:p + 4], load, count=1), None)
        if ins is None or ins.mnemonic not in ("ldr", "ldr.w", "vldr"):
            raise ValueError(f"Evidence mismatch: PC-relative load at {load:#x}")
        reg, mem = ins.operands
        need(ins.reg_name(reg.reg) == register and mem.type == ARM_OP_MEM and
             mem.mem.base == ARM_REG_PC and ((load + 4) & ~3) + mem.mem.disp == target,
             f"literal xref at {load:#x}")
        need(unpack_from("<I", data, off(target))[0] == value, f"literal at {target:#x}")

    literal(0x0C0DDFDA, "r3", 0x0C0DE14C, 0x200C8F4C)
    literal(0x0C0DE012, "s13", SCALE, SCALE_BITS)
    literal(0x0C0DE0B6, "s14", SCALE, SCALE_BITS)
    literal(0x0C1B5BD2, "r0", 0x0C1B5BDC, 0x0035E361)
    literal(0x0C1B6382, "r0", 0x0C1B638C, 0x0035DAD1)
    literal(0x0C0F5D0E, "r3", 0x0C0F5DD4, 0x200CA858)
    literal(0x0C0F5D10, "r1", 0x0C0F5DD8, 0x200CA844)
    literal(0x0C0F5D12, "r2", 0x0C0F5DDC, 0x200CA820)
    literal(0x0C0F67C2, "r3", 0x0C0F6808, 96000)
    need(INIT_FILE + (0x200C8F4C - INIT_RAM) == SELECTORS, "selector initializer address")
    need(INIT_FILE + (0x200CA858 - INIT_RAM) == 0x2407DC, "rate initializer address")
    need(unpack_from("<I", data, 0x2407DC)[0] == 16000, "stored rate default")

    previous = BANKS[0][0]
    for start, end, factor, n, approx_sum in BANKS:
        need(start == previous and end - start == 4 * n, f"bank {factor} bounds")
        values = unpack_from(f"<{n}f", data, start)
        words = unpack_from(f"<{n}I", data, start)
        need(all(isfinite(v) for v in values) and words == words[::-1], f"bank {factor} symmetry")
        need(abs(fsum(values) - approx_sum) < 0.0000005, f"bank {factor} tap sum")
        previous = end
    need(previous == DESCRIPTORS and DESCRIPTORS_END - DESCRIPTORS == 128, "descriptor bounds")
    descriptors = tuple(
        unpack_from("<4I", data, p) for p in range(DESCRIPTORS, DESCRIPTORS_END, 16)
    )
    need(descriptors == tuple(
        (direction, factor, n, FLASH + start)
        for direction in (1, 0) for start, _, factor, n, _ in BANKS
    ), "direction, factor, length, and typed bank pointer")
    need(SELECTORS_END - SELECTORS == 32, "selector bounds")
    indexes = (0, 4, 1, 5, 6, 2, 7, 3)
    need(unpack_from("<8I", data, SELECTORS) == tuple(
        FLASH + DESCRIPTORS + 16 * i for i in indexes
    ), "selector order")
    need(tuple(n // k for _, k, n, _ in descriptors[:4]) == (16, 16, 16, 24), "phase lengths")
    for rate, idx, factor in ((32000, 1, 2), (48000, 3, 3), (96000, 4, 6)):
        direction, actual, _, _ = descriptors[indexes[idx]]
        need((direction, actual) == (0, factor) and rate // actual == 16000, f"rate case {rate}")

    # The first factor-3 coefficient distinguishes the two multiply orders.
    scalar = unpack_from("<f", data, off(SCALE))[0]
    coefficient = unpack_from("<f", data, BANKS[1][0])[0]
    need(bits(f32(coefficient * scalar)) == 0xBA974BE2, "factor-3 decimation example")
    need(bits(f32(f32(3.0 * coefficient) * scalar)) == 0xBB62F1D2, "observed multiplication order")
    need(bits(f32(3.0 * f32(coefficient * scalar))) == 0xBB62F1D3, "reordered arithmetic differs")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("OK: 1,248 bytes of FIR banks, descriptors and selector data; two scaling and init paths")


if __name__ == "__main__":
    main()
