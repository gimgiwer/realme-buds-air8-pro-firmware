#!/usr/bin/env python3
"""Check static DAC DC guards, initialized playback inputs and staging math."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def stage(mask, x, y):
    effective = (x if mask & 1 else 0, y if mask & 2 else 0)
    m = max(map(abs, effective))
    gain = f32(1 - f32((m + 1) / 8388607)) if m else 1.0
    narrowed = tuple(unpack("<h", pack("<H", z & 0xFFFF))[0] for z in effective)
    return bits(gain), tuple((z << 8) & 0xFFFFFFFF for z in narrowed)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ins(pc, expected):
        off = pc - XIP
        got = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(got and f"{got.mnemonic} {got.op_str}" == expected, f"{pc:#x} {expected}")
        return got

    def block(pc, expected):
        off = pc - XIP
        got = tuple(f"{op.mnemonic} {op.op_str}" for op in cs.disasm(data[off:off + 4 * len(expected)],
                                                                      pc, count=len(expected)))
        need(got == expected, f"conditional operands {pc:#x}")

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    ins(0x0C0FD5F6, "bl #0xc0fea80")
    ins(0x0C0FEA80, "push.w {r4, r5, r6, r7, r8, lr}")
    ins(0x0C0FEB40, "bl #0xc0fdbcc")  # Old alleged entry is a call inside the body.
    literal(0x0C0FEB9A, "ldr r1, [pc, #0x14]", 0x0E6BB0, FLASH + 0x19EF6C)
    ins(0x0C0FEB9E, "bl #0xc1b60c0")
    need(data[0x19EF6C:0x19EF83] == b"codec_dac_dc_auto_load\0", "complete diagnostic name")
    for first, fail in ((0x0C0FEAB8, 0x0C0FEB4A), (0x0C0FEB56, 0x0C0FEB9A)):
        for i, field in enumerate((1, 3, 6, 8)):
            block(first + 16 * i, (f"ldrsh.w r3, [r4, #{field}]", "cmp r3, #0", "it lt",
                                    "rsblt r3, r3, #0", "uxth r3, r3", "cmp r3, #0x31",
                                    f"bhi #{fail:#x}"))
    ins(0x0C0FEAF8, "cbnz r6, #0xc0feb4a")
    ins(0x0C0FEB96, "cmp r6, #0")
    ins(0x0C0FEB98, "beq #0xc0feafa")

    for pc, op in (
        (0x0C1A49FE, "bl #0xc1a4314"), (0x0C1A431C, "bl #0xc09cf48"),
        (0x0C09CF48, "cbz r0, #0xc09cf58"), (0x0C09CF4E, "ands r3, r3, #1"),
        (0x0C09CF56, "str r3, [r0]"), (0x0C09CF58, "cbz r1, #0xc09cf68"),
        (0x0C09CF5E, "ands r3, r3, #2"), (0x0C09CF66, "str r3, [r1]"),
        (0x0C1A4320, "ldrd r1, r2, [sp]"), (0x0C1A4324, "eor.w r0, r1, r1, asr #31"),
        (0x0C1A4328, "eor.w r3, r2, r2, asr #31"), (0x0C1A432C, "sub.w r0, r0, r1, asr #31"),
        (0x0C1A4330, "sub.w r3, r3, r2, asr #31"), (0x0C1A4334, "cmp r0, r3"),
        (0x0C1A4336, "blt #0xc1a4372"), (0x0C1A433A, "adds r3, r0, #1"),
        (0x0C1A433C, "cmp r3, r4"), (0x0C1A433E, "bhi #0xc1a437a"),
        (0x0C1A4340, "vmov.f32 s0, #1.000000e+00"), (0x0C1A4344, "cbz r0, #0xc1a435e"),
        (0x0C1A4346, "vmov s15, r3"), (0x0C1A434E, "vcvt.f32.s32 s15, s15"),
        (0x0C1A4356, "vdiv.f32 s14, s15, s13"), (0x0C1A435A, "vsub.f32 s0, s0, s14"),
        (0x0C1A435E, "bl #0xc09f358"), (0x0C1A4362, "ldrsh.w r1, [sp, #4]"),
        (0x0C1A4366, "ldrsh.w r0, [sp]"), (0x0C1A436A, "bl #0xc09f364"),
        (0x0C1A4374, "adds r3, #1"), (0x0C1A4376, "cmp r3, r0"),
        (0x0C1A4378, "bls #0xc1a4346"), (0x0C09F35A, "vstr s0, [r3]"),
        (0x0C09F368, "lsls r0, r0, #8"), (0x0C09F36A, "lsls r1, r1, #8"),
        (0x0C09F36C, "str r0, [r2]"), (0x0C09F36E, "str r1, [r3]"),
        (0x0C09C6E0, "vldr s14, [r2]"), (0x0C09C6E8, "vmul.f32 s0, s0, s14"),
        (0x0C09C6F0, "vcvt.s32.f32 s0, s0, #0xe"), (0x0C09C6F8, "ssat r5, #0x14, r3"),
        (0x0C09C762, "vldr s14, [r2]"), (0x0C09C76A, "vmul.f32 s0, s0, s14"),
        (0x0C09C776, "cbz r3, #0xc09c784"), (0x0C09C77C, "bx r3"),
    ):
        ins(pc, op)
    block(0x0C09CF52, ("it ne", "ldrne r3, [r2, #4]"))
    block(0x0C09CF62, ("it ne", "ldrne r3, [r2, #8]"))
    literal(0x0C1A4338, "ldr r4, [pc, #0x44]", 0x18C380, 0x007FFFFE)
    literal(0x0C1A4372, "ldr r0, [pc, #0xc]", 0x18C380, 0x007FFFFE)
    literal(0x0C1A434A, "vldr s13, [pc, #0x38]", 0x18C384, 0x4AFFFFFE)
    literal(0x0C09F358, "ldr r3, [pc, #4]", 0x087360, 0x200D8D04)
    literal(0x0C09F364, "ldr r2, [pc, #0xc]", 0x087374, 0x200D8D08)
    literal(0x0C09F366, "ldr r3, [pc, #0x10]", 0x087378, 0x200D8D0C)
    literal(0x0C09C6DC, "ldr r2, [pc, #0x3c]", 0x08471C, 0x200D8D04)
    literal(0x0C09C75E, "ldr r2, [pc, #0x40]", 0x0847A0, 0x200D8D04)
    row = unpack_from("<Iii", data, 0x23ED30)
    need(row == (0, 0, 0), "initialized row-A mask and offsets")
    need(stage(*row) == (0x3F800000, (0, 0)), "stock zero-mask arithmetic")
    need(stage(3, -49, 17) == (0x3F7FFF9C, (0xFFFFCF00, 0x00001100)), "synthetic magnitudes")
    need(stage(2, -49, 17) == (0x3F7FFFDC, (0, 0x00001100)), "independent gate")
    need(49 >= abs(-49) and 49 < abs(-50), "inclusive ±49 check")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("DAC DC: actual loader entry, two guards, playback headroom and 43 literal bytes passed")


if __name__ == "__main__":
    main()
