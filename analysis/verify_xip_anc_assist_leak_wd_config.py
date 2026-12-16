#!/usr/bin/env python3
"""Verify the stored local AncAssistConfig WD and custom leakage fields."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, CONFIG = 0x0C018000, 0x241C50


def need(ok, what):
    if not ok:
        raise ValueError(what)


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def wd_measure(history, first, second, completed, enabled, high, low):
    if not enabled or completed != first + second:
        return None
    acc = 0.0
    for v in history[:first]:
        acc = f32(acc + abs(f32(v)))
    mean = f32(acc / first)
    return mean, 1 if mean >= high else 2 if mean < low else 0


def custom_byte(enabled, completed, phase):
    if not enabled:
        return 4
    if completed <= 4:
        return 0
    return 2 if phase == 0 else 1 if phase == 1 else 4


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def decode(pc, expected):
        off = pc - XIP
        count = len(expected)
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * count], pc, count=count))
        need(got == expected, f"instruction block {pc:#x}")

    def ops(pc, *expected):
        decode(pc, expected)

    flags = unpack_from("<I6f4If", data, CONFIG + 0x2BC)
    wd, hi0, lo0, hi1, lo1, hi2, lo2, first, second, alt_first, alt_second, gain = flags
    need(flags[:-1] == (0, 1.0, 0.5, 1.0, 0.5, 1.0, 0.5, 3, 3, 4, 12),
         "WD initialized fields")
    need(data[CONFIG + 0x2E8:CONFIG + 0x2EC] == bytes.fromhex("3333333f"), "reset scale")
    need(unpack_from("<5I", data, CONFIG + 0x2F8) == (0, 2, 0x2C21D92C, 0, 0),
         "custom initialized fields")

    ops(0x0C0F7C06, "bl #0xc0f70e8", "movs r1, #1", "mov r3, r0", "movs r2, #0",
        "str r1, [r3, #0x2c]", "str.w r2, [r3, #0x260]",
        "str.w r1, [r3, #0x2bc]", "str.w r2, [r3, #0x2f8]", "ldr r0, [pc, #4]")
    ops(0x0C0F7DBE, "bl #0xc0f70e8", "movs r2, #1", "mov r3, r0", "movs r1, #0",
        "str r2, [r3, #0x2c]", "str.w r1, [r3, #0x260]",
        "str.w r1, [r3, #0x2bc]", "str.w r2, [r3, #0x2f8]", "ldr r0, [pc, #4]")
    for p in (0x0DFC24, 0x0DFDDC):
        need(unpack_from("<I", data, p)[0] == 0x00080002, f"same setup mask {p:#x}")

    ops(0x0C0E3404, "push {r3, r4, r5, lr}", "mov r4, r0", "movs r2, #0xbc",
        "add.w r1, r3, #0x250", "bl #0xc1b5710")
    ops(0x0C0E34D6, "ldr r3, [r4, #0x10]", "str.w r5, [r4, #0xb48]", "cmp r3, #1")
    ops(0x0C0E34EE, "beq #0xc0e3502", "ldr r3, [r4, #0x6c]", "cmp r3, #1",
        "beq #0xc0e3502", "ldr.w r3, [r4, #0xa8]", "cmp r3, #1", "beq #0xc0e3528")
    ops(0x0C0E3502, "ldr r3, [pc, #0x48]", "ldrb r3, [r3]", "cmp r3, #0",
        "bne #0xc0e34fe", "vldr s1, [r4, #0x98]", "vmov.f32 s15, #5.000000e-01",
        "vmov.f32 s0, #1.000000e+00", "mov r1, r3", "mov r0, r3",
        "vmul.f32 s1, s1, s15", "ldr r2, [r4, #0xc]", "bl #0xc0e3ba0")
    ops(0x0C0E3528, "vmov.f32 s1, #4.000000e+00", "ldrd r0, r1, [r4, #0xb0]",
        "vldr s0, [r4, #0xb8]", "ldr.w r3, [r4, #0xac]", "ldr r2, [r4, #0xc]",
        "bl #0xc0e3ba0")
    ops(0x0C0E3BA0, "lsls r2, r2, #3", "vmov s15, r2", "vmov.f32 s14, #1.000000e+00",
        "vcvt.f32.u32 s15, s15")
    for pc, op in (
        (0x0C0E3BB4, "str r0, [r4]"), (0x0C0E3BB8, "vdiv.f32 s13, s14, s15"),
        (0x0C0E3BC2, "vstr s15, [r4]"), (0x0C0E3BD4, "vstr s1, [r4]"),
        (0x0C0E3BDA, "vstr s0, [r4]"), (0x0C0E3BE4, "vstr s13, [r4]"),
        (0x0C0E3BEA, "str r1, [r4]"), (0x0C0E3BEE, "str r3, [r1]"),
    ):
        ops(pc, op)

    ops(0x0C0E382E, "ldr.w r2, [r0, #0xb50]", "cmp r2, r3", "beq #0xc0e387c")
    ops(0x0C0E38E6, "vstr s13, [r0, #0xf8]", "vstr s8, [r0, #0xf4]",
        "vadd.f32 s15, s15, s13", "ldr.w r3, [r0, #0xb54]",
        "str.w r4, [r0, #0xb50]", "adds r3, #1", "str.w r3, [r0, #0xb54]")
    ops(0x0C0E3910, "ldr r2, [pc, #0x270]", "ldr r2, [r2]", "cmp r2, #0",
        "bne.w #0xc0e3ae8", "ldrd r2, r4, [r1, #0x2d8]", "adds r5, r4, r2")
    ops(0x0C0E3AE8, "ldrd r2, r4, [r1, #0x2e0]", "b #0xc0e391e")
    ops(0x0C0E3934, "ldr.w r4, [r1, #0x2bc]", "cmp r4, #0", "beq #0xc0e39d0",
        "cmp r3, r5", "bne #0xc0e39d0")
    ops(0x0C0E394E, "add.w r4, r0, #0xf4", "vldmia r4!, {s15}", "vabs.f32 s15, s15",
        "adds r3, #1", "cmp r2, r3", "vadd.f32 s5, s5, s15", "bne #0xc0e3952",
        "vmov s15, r2", "vcvt.f32.s32 s15, s15", "vdiv.f32 s4, s5, s15")
    ops(0x0C0E3972, "add.w r3, r0, #0xb60", "ldr r2, [r2]", "vstr s4, [r3]",
        "cmp r2, #0", "beq.w #0xc0e3b42", "cmp r2, #1", "ittee eq",
        "vldreq s15, [r1, #0x2c8]", "vldreq s5, [r1, #0x2cc]",
        "vldrne s15, [r1, #0x2d0]", "vldrne s5, [r1, #0x2d4]",
        "vcmpe.f32 s4, s15", "vmrs apsr_nzcv, fpscr", "blt.w #0xc0e3b4c")
    ops(0x0C0E39A2, "movs r3, #1", "mov ip, r3", "str.w r3, [r0, #0xb48]")
    ops(0x0C0E3B42, "vldr s15, [r1, #0x2c0]", "vldr s5, [r1, #0x2c4]",
        "b #0xc0e3996", "vcmpe.f32 s4, s5", "vmrs apsr_nzcv, fpscr",
        "ite mi", "movmi r3, #2", "movpl r3, #0", "mov.w ip, #1", "str.w r3, [r0, #0xb48]")

    ops(0x0C0E3900, "ldr.w r2, [r1, #0x2f8]", "vadd.f32 s14, s15, s14", "cmp r2, #0",
        "bne #0xc0e39ac", "mov.w lr, #4")
    ops(0x0C0E38C0, "movs r4, #0")
    ops(0x0C0E39AC, "ldr.w r2, [r0, #0xb58]", "adds r2, #1", "cmp r2, #4",
        "str.w r2, [r0, #0xb58]", "ble.w #0xc0e3b0e", "ldr r2, [pc, #0x1d8]",
        "ldr r2, [r2]", "cmp r2, #1", "beq.w #0xc0e3b64", "cmp r2, #0",
        "bne #0xc0e390c", "mov.w lr, #2", "b #0xc0e3910")
    ops(0x0C0E3B0E, "mov lr, r4", "b #0xc0e3910")
    ops(0x0C0E3B64, "mov lr, r2", "b #0xc0e3910")
    ops(0x0C0E3840, "movs r0, #0", "bfi r0, r1, #0, #8", "bfi r0, ip, #8, #8",
        "bfi r0, lr, #0x10, #8")

    need(pack("<f", f32(gain * 0.5)) == bytes.fromhex("3333b33e"), "half scale fixture")
    need(wd_measure([0.75, -0.5, 0.25], first, second, 6, wd, hi0, lo0) is None,
         "initialized disabled WD fixture")
    for value, code in ((0.25, 2), (0.5, 0), (1.0, 1)):
        need(wd_measure([value, -value, value], first, second, 6, 1, hi0, lo0)
             == (value, code), f"WD boundary fixture {value}")
    need(wd_measure([0.25] * 4, alt_first, alt_second, 15, 1, hi1, lo1) is None,
         "no early alternate result")
    need(wd_measure([0.25, -0.75, 0.5, 0.5], alt_first, alt_second, 16, 1, hi2, lo2)
         == (0.5, 0), "alternate count and newest absolute values")
    need(tuple(custom_byte(1, count, phase) for count, phase in ((4, 0), (5, 0), (5, 1), (5, 2)))
         == (0, 2, 1, 4) and custom_byte(0, 5, 1) == 4, "custom result byte fixtures")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("AncAssistConfig: WD thresholds, custom selector arguments and 68 promoted bytes")


if __name__ == "__main__":
    main()
