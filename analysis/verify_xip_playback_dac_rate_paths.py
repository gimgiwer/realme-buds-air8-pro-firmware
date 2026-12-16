#!/usr/bin/env python3
"""Read-only check of ordinary main playback DAC and DAC2 rate setup paths."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
ROOT_REPLACEMENT = (0x0C09ED54, 0x0C09ECD8)
TERMINALS = (
    0x0C09EF9C, 0x0C09EFA4, 0x0C09EFAC, 0x0C09EFBA,
    0x0C09EFC4, 0x0C09EFCE, 0x0C09EFD6, 0x0C09EFDE,
)
ANNOTATIONS = (
    (0x086548, 0x08654C, "xip-main-dac-rate-table-lookup-literal"),
    (0x086FEC, 0x086FF8, "xip-dac2-rate-lookup-and-scale-literals"),
    (0x086FF8, 0x087024, "xip-dac2-setup-diagnostic-literals"),
    (0x087024, 0x087028, "xip-dac2-rate-index-cache-literal"),
    (0x190B50, 0x190B54, "xip-music-playback-rate-cell-literal"),
    (0x244134, 0x244138, "xip-music-playback-rate-initializer"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(a):
        if 0x002B0200 <= a < 0x002B96F8:
            return 0x0020B0 + a - 0x002B0200
        return a - XIP

    def ins(a, exact):
        p = off(a)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = off(((a + 4) & ~3) + m.mem.disp)
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    table = 0x2C1D96E0
    start, end = table - FLASH, 0x1C1800
    need(start == 0x1C16E0, "playback limits")
    rows = list(iter_unpack("<II4BI", image[start:end]))
    keys = [row[0] for row in rows]
    need(keys == [8463, 16927, 50781, 7350, 8000, 14700, 16000, 22050, 24000, 32000,
                  44100, 48000, 88200, 96000, 176400, 192000, 352800, 384000], "18 keys in stored order")
    family = {clock: {row[0] for row in rows if row[1] == clock} for clock in {r[1] for r in rows}}
    need(family == {
        24_000_000: {8463, 16927, 50781},
        22_579_200: {7350, 14700, 22050, 44100, 88200, 176400, 352800},
        24_576_000: {8000, 16000, 24000, 32000, 48000, 96000, 192000, 384000},
    }, "three ordinary row clock values")
    need(all(row[3] and row[2] % row[3] == 0 for row in rows), "whole local dividers")
    need(FLASH + off(ROOT_REPLACEMENT[1]) == 0x2C09ECD8
         and FLASH + off(ROOT_REPLACEMENT[0]) == 0x2C09ED54
         and ROOT_REPLACEMENT[0] - ROOT_REPLACEMENT[1] == 0x7C, "DAC2 address views")

    instructions = """
c09e208 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
c09e214 cmp r1, #0
c09e216 bne.w #0xc09e320
c09e24c lsls r2, r3, #0x1e
c09e24e bpl.w #0xc09e5ae
c09e256 movw r3, #0x210f
c09e25c movs r4, #0
c09e25e ldr r6, [r5, #4]
c09e260 b #0xc09e26e
c09e264 cmp r4, #0x12
c09e266 beq.w #0xc09ec62
c09e26a ldr r3, [r1, #0x10]!
c09e26e cmp r6, r3
c09e270 bne #0xc09e262
c09e276 ldrb.w ip, [r7, #9]
c09e27a ldrb r3, [r7, #8]
c09e280 udiv r2, r3, ip
c09e284 smulbb r2, r2, ip
c09e2ac bl #0xc09ade4
c09e2b0 cbnz r0, #0xc09e2ee
c09e2bc beq.w #0xc09ec0e
c09ec14 bl #0xc1b60c0
c09ecd8 push.w {r4, r5, r6, r7, r8, sb, lr}
c09ece0 ldr r3, [r1, #0x14]
c09ed4e lsls r0, r3, #0x1e
c09ed50 bpl.w #0xc09eefa
c09ed56 movw r3, #0x210f
c09ed5c movs r4, #0
c09ed5e ldr r6, [r5, #4]
c09ed60 b #0xc09ed6e
c09ed64 cmp r4, #0x12
c09ed66 beq.w #0xc09efc8
c09ed6a ldr r3, [r0, #0x10]!
c09ed6e cmp r6, r3
c09ed70 bne #0xc09ed62
c09ed76 ldrb.w ip, [sb, #9]
c09ed7a ldrb.w r3, [sb, #8]
c09ed82 udiv r2, r3, ip
c09ed86 smulbb r2, r2, ip
c09ed90 bl #0xc09ade4
c09ed96 beq #0xc09ee46
c09ed98 ldr.w r2, [sb, #4]
c09eda0 beq.w #0xc09ef44
c09edbc strb.w r4, [sb]
c09edd2 ldrb.w r3, [sb]
c09edd6 add.w r3, r7, r3, lsl #4
c09edda vldr s16, [r3, #4]
c09edde bl #0xc1b5b50
c09ede6 vcvt.f32.u32 s16, s16
c09edea vcvt.f32.u32 s14, s15
c09edf2 vdiv.f32 s15, s16, s14
c09edfe bge.w #0xc09ef92
c09ee06 vmul.f32 s15, s15, s14
c09ee0a vcvt.u32.f32 s15, s15
c09ee0e vmov r3, s15
c09ee58 bl #0xc09ade4
c09ee5c cbnz r0, #0xc09eea0
c09ee62 ldr.w r0, [sb, #4]
c09ee6a beq.w #0xc09efbe
c09eea4 ldrb r2, [r3, #0xa]
c09eeca ldrb r2, [r7, #0xb]
c0a523e mov r1, r4
c0a5242 bl #0xc09e208
c0a589e bl #0xc09ecd8
c0a5a1e movs r3, #0x10
c0a5a26 str r3, [r4, #0x58]
c0a5a28 bl #0xc09ecd8
c1a88de add.w sb, sp, #0x4c
c1a88f0 ldr r3, [r3]
c1a88f4 str r3, [sp, #0x14]
c1a890e ldr r3, [sp, #0x14]
c1a8910 str r3, [sp, #0x50]
c1a8918 movw r3, #0xc02
c1a891c strh.w r3, [sp, #0x5a]
c1a8962 movs r1, #0
c1a8964 mov r2, sb
c1a8966 mov r0, r1
c1a8968 bl #0xc1a4dc4
c1a4e82 ldrb r3, [r4, #0xe]
c1a4e88 strb r3, [r7, #3]
c1a4ec2 cbnz r5, #0xc1a4ef6
c1a4eda cmp r3, #2
c1a4edc bne.w #0xc1a50ce
c1a4fb6 bl #0xc1a4ac0
c1a50ce cmp r3, #3
c1a4ad0 mov r4, r1
c1a4b1c ldrb.w sb, [r6, #3]
c1a4b94 cmp.w sb, #2
c1a4b98 beq.w #0xc1a4cac
c1a4b9c cmp.w sb, #3
c1a4ba0 beq.w #0xc1a4ce6
c1a4cae ldr r0, [r5, #4]
c1a4cb4 str r0, [sp, #0xc]
c1a4cce add r1, sp, #8
c1a4cd0 mov r0, r4
c1a4ce0 bl #0xc0a512c
c1a4d1a bl #0xc0a57e8
c1b60c4 mov ip, r0
c1b60c8 bx ip
2b4a96 bl #0x2b547c
2b55c8 b #0x2b55c8
"""
    for line in instructions.strip().splitlines():
        a, op = line.split(" ", 1)
        ins(int(a, 16), op)
    for a in TERMINALS:
        ins(a, "bl #0xc1b60c0")
    for a, op, p, raw in (
        (0x0C09E252, "ldr.w r8, [pc, #0x2f4]", 0x086548, table),
        (0x0C09ED54, "ldr r7, [pc, #0x294]", 0x086FEC, table),
        (0x0C09ED9C, "ldr r3, [pc, #0x250]", 0x086FF0, 24_000_000),
        (0x0C09EE66, "ldr r3, [pc, #0x188]", 0x086FF0, 24_000_000),
        (0x0C09EE02, "vldr s14, [pc, #0x1f0]", 0x086FF4, 0x4E800000),
        (0x0C09EF98, "ldr r1, [pc, #0x5c]", 0x086FF8, 0x2C1B68DC),
        (0x0C09EF9A, "ldr r0, [pc, #0x60]", 0x086FFC, 0x2C1BEE10),
        (0x0C09EFA2, "ldr r0, [pc, #0x5c]", 0x087000, 0x2C1BEDD8),
        (0x0C09EFAA, "ldr r0, [pc, #0x58]", 0x087004, 0x2C1BEDF0),
        (0x0C09EFB4, "ldr r0, [pc, #0x50]", 0x087008, 0x2C1BEE28),
        (0x0C09EFC2, "ldr r0, [pc, #0x48]", 0x08700C, 0x2C1BEE68),
        (0x0C09EFCC, "ldr r0, [pc, #0x40]", 0x087010, 0x2C1BF010),
        (0x0C09EFD2, "ldr r1, [pc, #0x40]", 0x087014, 0x2C1C5594),
        (0x0C09EFD4, "ldr r0, [pc, #0x40]", 0x087018, 0x2C1BEEB4),
        (0x0C09EFDA, "ldr r1, [pc, #0x40]", 0x08701C, 0x2C1C55B8),
        (0x0C09EFDC, "ldr r0, [pc, #0x40]", 0x087020, 0x2C1BEE9C),
        (0x0C09EDA6, "ldr.w sb, [pc, #0x27c]", 0x087024, 0x200D8D00),
        (0x0C09EC12, "ldr r0, [pc, #0x88]", 0x086C9C, 0x2C1BEE68),
        (0x0C1A88EC, "ldr r3, [pc, #0x260]", 0x190B50, 0x200CE1B0),
        (0x0C1B60C2, "ldr r0, [pc, #8]", 0x19E0CC, 0x002B4A49),
    ):
        literal(a, op, p, raw)

    need(image.startswith(b"hal_codec_dac2_setup_stream\0", 0x2C1B68DC - FLASH), "DAC2 diagnostic name")
    need(image.startswith(b"%s: playback sample rate %u is for resample only\0", 0x2C1BEE68 - FLASH),
         "shared playback rate diagnostic")
    rate_init_p = 0x23E104 + (0x200CE1B0 - 0x200C8180)
    need(rate_init_p == 0x244134 and unpack_from("<I", image, rate_init_p)[0] == 48_000,
         "music rate initialized data mapping")
    reference = unpack_from("<I", image, 0x00B598)[0]
    need(reference == 24_000_000, "initialized reference clock")
    for key, step in ((44_100, 0x3C361140), (48_000, 0x41893780)):
        row_clock = rows[keys.index(key)][1]
        ratio = f32(f32(row_clock) / f32(reference))
        need(int(f32(ratio * 2**30)) == step, f"nominal DAC2 step for row {key}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Playback DACs: verified true entry, shared 18-row table, ordinary device split and local rates")
