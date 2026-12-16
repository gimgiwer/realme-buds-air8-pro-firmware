#!/usr/bin/env python3
"""Verify the stored local playback level and envelope coefficient inputs."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
REFERENCE = 0x2C255C2C
TABLE = 0x2C255CCC
SCALE = 1 << 27

# Thumb witnesses for the two local rows, the finite arithmetic, and RAM stores.
OPS = """
0c0adc56 ldr r5, [pc, #0x268]
0c0adc58 mov r4, r0
0c0adc5a ldr r3, [r5]
0c0adc5c lsls r2, r3, #0x1f
0c0adc5e bpl #0xc0add5e
0c0adc60 ldrh r3, [r0]
0c0adc62 cmp r3, #0
0c0adc64 beq.w #0xc0ade76
0c0adc68 vldr s0, [r0, #4]
0c0adc6c vcmpe.f32 s0, #0
0c0adc74 ble.w #0xc0adea2
0c0adca0 vldr s14, [pc, #0x22c]
0c0adcac vldr s15, [r4, #8]
0c0adcb0 vcmpe.f32 s15, s14
0c0adcb4 vmrs apsr_nzcv, fpscr
0c0adcb8 ble #0xc0adcf2
0c0adcba vldr s14, [pc, #0x218]
0c0adcbe vcmpe.f32 s15, s14
0c0adcc2 vmrs apsr_nzcv, fpscr
0c0adcc6 bpl #0xc0adcf2
0c0adcc8 vldr s14, [pc, #0x20c]
0c0adccc vmul.f32 s15, s15, s14
0c0adcd0 movs r1, #0
0c0adcd2 vcvt.u32.f32 s15, s15
0c0adcd6 ldr r3, [pc, #0x204]
0c0adcd8 mov.w r2, #0x8000000
0c0adcdc strd r1, r1, [r3, #0xc]
0c0adce0 str r1, [r3, #4]
0c0adce2 vmov r1, s15
0c0adce6 udiv r2, r2, r1
0c0adcea add.w r1, r2, #-0x8000000
0c0adcee str r2, [r3, #8]
0c0adcf0 str r1, [r3]
0c0adcf2 vldr s15, [r4, #0xc]
0c0adcf6 vldr s14, [pc, #0x1d8]
0c0adcfa vcmpe.f32 s15, s14
0c0adcfe vmrs apsr_nzcv, fpscr
0c0add02 ble #0xc0add3c
0c0add04 vldr s14, [pc, #0x1cc]
0c0add08 vcmpe.f32 s15, s14
0c0add0c vmrs apsr_nzcv, fpscr
0c0add10 bpl #0xc0add3c
0c0add12 vldr s14, [pc, #0x1c4]
0c0add16 vmul.f32 s15, s15, s14
0c0add1a movs r1, #0
0c0add1c vcvt.u32.f32 s15, s15
0c0add20 ldr r3, [pc, #0x1b8]
0c0add22 mov.w r2, #0x8000000
0c0add26 strd r1, r1, [r3, #0x20]
0c0add2a str r1, [r3, #0x18]
0c0add2c vmov r1, s15
0c0add30 udiv r2, r2, r1
0c0add34 add.w r1, r2, #-0x8000000
0c0add38 str r2, [r3, #0x1c]
0c0add3a str r1, [r3, #0x14]
0c0add3e ldrh r3, [r4, #2]
0c0add44 and r3, r3, #0x7f
0c0add5e ldr r3, [r5]
0c0add60 lsls r3, r3, #0x1e
0c0add62 bpl #0xc0ade60
0c0add64 ldrh r3, [r4, #0x10]
0c0add66 cmp r3, #0
0c0add68 beq #0xc0ade64
0c0add6a vldr s0, [r4, #0x14]
0c0add6e vcmpe.f32 s0, #0
0c0add76 ble.w #0xc0ade86
0c0adda2 vldr s14, [pc, #0x12c]
0c0addae vldr s15, [r4, #0x18]
0c0addb2 vcmpe.f32 s15, s14
0c0addb6 vmrs apsr_nzcv, fpscr
0c0addba ble #0xc0addf4
0c0addbc vldr s14, [pc, #0x114]
0c0addc0 vcmpe.f32 s15, s14
0c0addc4 vmrs apsr_nzcv, fpscr
0c0addc8 bpl #0xc0addf4
0c0addca vldr s14, [pc, #0x10c]
0c0addce vmul.f32 s15, s15, s14
0c0addd2 movs r1, #0
0c0addd4 vcvt.u32.f32 s15, s15
0c0addd8 ldr r3, [pc, #0x100]
0c0addda mov.w r2, #0x8000000
0c0addde strd r1, r1, [r3, #0x34]
0c0adde2 str r1, [r3, #0x2c]
0c0adde4 vmov r1, s15
0c0adde8 udiv r2, r2, r1
0c0addec add.w r1, r2, #-0x8000000
0c0addf0 str r2, [r3, #0x30]
0c0addf2 str r1, [r3, #0x28]
0c0addf4 vldr s15, [r4, #0x1c]
0c0addf8 vldr s14, [pc, #0xd4]
0c0addfc vcmpe.f32 s15, s14
0c0ade00 vmrs apsr_nzcv, fpscr
0c0ade04 ble #0xc0ade3e
0c0ade06 vldr s14, [pc, #0xcc]
0c0ade0a vcmpe.f32 s15, s14
0c0ade0e vmrs apsr_nzcv, fpscr
0c0ade12 bpl #0xc0ade3e
0c0ade14 vldr s14, [pc, #0xc0]
0c0ade18 vmul.f32 s15, s15, s14
0c0ade1c movs r1, #0
0c0ade1e vcvt.u32.f32 s15, s15
0c0ade22 ldr r3, [pc, #0xb8]
0c0ade24 mov.w r2, #0x8000000
0c0ade28 strd r1, r1, [r3, #0x48]
0c0ade2c str r1, [r3, #0x40]
0c0ade2e vmov r1, s15
0c0ade32 udiv r2, r2, r1
0c0ade36 add.w r1, r2, #-0x8000000
0c0ade3a str r2, [r3, #0x44]
0c0ade3c str r1, [r3, #0x3c]
0c0ade40 ldrh r3, [r4, #0x12]
0c0ade46 and r3, r3, #0x7f
0c0ade86 bl #0xc0b3924
0c0ade8a vldr s15, [pc, #0x54]
0c0ade8e vmul.f32 s0, s0, s15
0c0ade92 vcvt.s32.f32 s15, s0
0c0adea2 bl #0xc0b3924
0c0adea6 vldr s15, [pc, #0x38]
0c0adeaa vmul.f32 s0, s0, s15
0c0adeae vcvt.s32.f32 s15, s0
0c0b3a24 vmul.f32 s15, s15, s10
0c0b3a5c vmul.f32 s15, s15, s9
0c1a3a6c ldr r3, [pc, #0xb4]
0c1a3a72 ldr r0, [r3]
0c1a3a74 bl #0xc0adc54
0c1a899a bl #0xc1a3a2c
"""

# The unused adjacent hardware-address and mask words are not in the manifest.
LITERALS = (
    (0x0C0ADC56, 0x268, 0x0C0ADEC0, 0x200C8F1C),
    (0x0C0ADCA0, 0x22C, 0x0C0ADED0, 0x3DCCCCCD),
    (0x0C0ADCBA, 0x218, 0x0C0ADED4, 0x4923D70A),
    (0x0C0ADCC8, 0x20C, 0x0C0ADED8, 0x42C80000),
    (0x0C0ADCD6, 0x204, 0x0C0ADEDC, 0x200D97EC),
    (0x0C0ADE8A, 0x54, 0x0C0ADEE0, 0x4AFFFFFE),
    (0x0C0ADEA6, 0x38, 0x0C0ADEE0, 0x4AFFFFFE),
    (0x0C1A3A6C, 0xB4, 0x0C1A3B24, REFERENCE),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def from_word(x):
    return unpack("<f", pack("<I", x))[0]


def word(x):
    return unpack("<I", pack("<f", x))[0]


def coefficient(input_value):
    n = int(f32(input_value * 100.0))
    q = SCALE // n
    return n, (q-SCALE, 0, q, 0, 0)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, 1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)
    for addr, displacement, pool, expected in LITERALS:
        need(((addr+4) & ~3) + displacement == pool, f"PC-relative reference {addr:#x}")
        need(unpack_from("<I", data, pool-XIP) == (expected,), f"word at {pool:#x}")

    need(unpack_from("<I", data, REFERENCE-FLASH) == (TABLE,), "linked preset pointer")
    need(unpack_from("<I", data, 0x23EEA0) == (3,), "already-typed initial lane word")
    p = TABLE - FLASH
    values = tuple(iter_unpack("<2H3f", data[p:p+32]))
    need(values == ((1, 127, -4.0, 2.0, 200.0),) * 2, "two 16-byte preset rows")
    need(all(row[1] & 0x7F == 127 for row in values), "two low-seven-bit values")

    # The existing dB helper takes 3 and then 1 for the stored -4 input.
    w1, w3 = unpack_from("<2I", data, 0x09BA8C)
    need((w1, w3) == (0x3F642905, 0x3F353BEF), "linked -1 and -3 factors")
    gain = f32(f32(1.0 * from_word(w3)) * from_word(w1))
    scaled = f32(gain * from_word(0x4AFFFFFE))
    need(word(gain) == 0x3F21866B and word(scaled) == 0x4AA1866A, "stored threshold conversion")
    need(int(scaled) == 5292853, "integer form before later use")
    need(coefficient(2.0) == (200, (-133546640, 0, 671088, 0, 0)), "first group fixture")
    need(coefficient(200.0) == (20000, (-134211018, 0, 6710, 0, 0)), "second group fixture")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("verified: two playback level rows, finite level conversion and four RAM groups")


if __name__ == "__main__":
    main()
