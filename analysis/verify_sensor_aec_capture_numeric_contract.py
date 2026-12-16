#!/usr/bin/env python3
"""Verify the finite Sensor capture AEC boundary and residual rounding."""
from argparse import ArgumentParser
from hashlib import sha256
from math import copysign, modf, trunc
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST

BASE = 0x00540000
FILE = 0x1C8EA0
OPS = """
54a032 movs r1, #0xf0
54a036 mov.w r0, #0x7d00
54a03a bl #0x54a8c0
54a03e ldr r3, [pc, #0xb4]
54a042 str r0, [r3]
54a2ce bl #0x54a8ac
54a2d2 cmp r0, #2
54a2d4 beq #0x54a2f2
54a2f2 ldr r3, [r4, #8]
54a2f4 ldr r2, [r4, #0x18]
54a2f6 ldr r3, [r3]
54a2f8 ldr r0, [pc, #0x18]
54a2fa mov r1, r3
54a2fc ldr r2, [r2]
54a2fe ldr r0, [r0]
54a300 bl #0x54a9d8
54a306 bl #0x54280c
54a8d2 mov r6, r1
54a8f0 str r6, [r0, #8]
54a8f2 movs r0, #0
54a8f4 strd r0, r0, [sp, #0x10]
54a8f8 strd r0, r0, [sp, #8]
54a900 mov r1, r6
54a902 movs r2, #1
54a906 bl #0x54ba68
54a90a str r0, [r5, #4]
54a90e lsls r6, r6, #2
54a910 mov r0, r6
54a912 blx r1
54a914 str r0, [r5, #0xc]
54a918 mov r0, r6
54a91a blx r1
54a91c str r0, [r5, #0x10]
54a920 mov r0, r6
54a922 blx r1
54a92c str r0, [r5, #0x14]
54ba70 mov sb, r1
54ba8c strd sb, r5, [r4, #0x10]
54a9de mov r5, r0
54a9e0 mov lr, r2
54a9e2 ldrd ip, r2, [r5, #0xc]
54a9e6 ldr r0, [r0, #8]
54a9e8 ldr.w sb, [r5, #0x14]
54a9ec mov r8, r3
54a9ee cbz r0, #0x54aa2c
54a9f0 vldr s0, [pc, #0xb0]
54aa04 vldr s2, [r1, #4]
54aa0a vmul.f32 s2, s2, s0
54aa10 vstr s2, [r7, #4]
54aa16 vldr s2, [r4, #4]
54aa1c vmul.f32 s2, s2, s0
54aa20 vstr s2, [r3, #4]
54aa26 ldr r6, [r5, #8]
54aa28 cmp r0, r6
54aa2a blo #0x54aa04
54aa2c ldr r0, [r5, #4]
54aa2e mov r1, ip
54aa30 mov r3, sb
54aa32 bl #0x54d120
54aa36 ldr r0, [r5, #8]
54aa3a vldr s0, [pc, #0x6c]
54aa44 add.w r2, sb, r0
54aa48 vldr s2, [r2]
54aa4c add.w r3, r8, r0
54aa50 vmul.f32 s2, s2, s0
54aa56 vstr s2, [r3]
54aa5c cmp r6, r7
54aa5e bhs #0x54aa9e
54aa66 vmul.f32 s2, s2, s0
54aa6a vstr s2, [r3, #4]
54aa70 cmp r6, r7
54aa72 bhs #0x54aa9e
54aa7a vmul.f32 s2, s2, s0
54aa7e vstr s2, [r3, #8]
54aa84 cmp r6, r7
54aa86 bhs #0x54aa9e
54aa8e vmul.f32 s2, s2, s0
54aa94 vstr s2, [r3, #0xc]
54aa98 ldr r2, [r5, #8]
54aa9a cmp r1, r2
54aa9c blo #0x54aa44
54d12e ldrd r5, r0, [r0, #0x10]
54d2a0 strd lr, r3, [sp, #4]
54dce6 ldr r4, [sp, #0x3c]
54dcee bl #0x54f4e0
54dcf6 lsls r1, r6, #2
54dcfa bl #0x554acc
54dd16 ldr r1, [sp, #0x3c]
54dd18 ldr r4, [sp, #0x20]
54dd58 ldr.w lr, [sp, #4]
54dd5c add.w ip, r1, r6, lsl #2
54dd78 add.w r6, ip, r7
54dd7c add.w r5, lr, r7
54dd80 vldr s0, [r6]
54dd84 vldr s4, [r5]
54dd8a vsub.f32 s4, s4, s0
54dd92 vstr s4, [r6]
54df18 ldr.w r2, [fp, #0x38]
54df1c ldr.w r0, [fp, #0x98]
54df20 bl #0x54f410
54df24 ldr.w lr, [sp, #8]
54df42 bic r2, r5, #3
54df54 add.w r6, ip, r7
54df58 vldr s0, [r6]
54df5c add.w r5, lr, r7
54df60 vrinta.f32 s0, s0
54df66 vrintz.f32 s0, s0
54df6c vstr s0, [r5]
54df7a vrinta.f32 s0, s0
54df7e vrintz.f32 s0, s0
54df82 vstr s0, [r0, #-4]
54df8a vrinta.f32 s0, s0
54df8e vrintz.f32 s0, s0
54df92 vstr s0, [r0]
54df9a vrinta.f32 s0, s0
54df9e vrintz.f32 s0, s0
54dfa2 vstr s0, [r5, #0xc]
54dfa6 bne #0x54df54
54e018 ldrb.w r0, [fp, #5]
54e01c cmp r0, #0
54e01e beq.w #0x54e5b8
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def from_word(word):
    return unpack("<f", pack("<I", word))[0]


def to_word(x):
    return unpack("<I", pack("<f", x))[0]


def outward(e, scale):
    tail, whole = modf(abs(e))
    integral = copysign(whole + (tail >= 0.5), e)
    # Model the second integral Float32 operation without losing signed zero.
    return f32(copysign(trunc(abs(integral)), integral) * scale)


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        return address - BASE + FILE

    def insn(address):
        i = offset(address)
        item = next(cs.disasm(image[i:i+4], address, 1), None)
        require(item is not None, f"decode {address:#x}")
        return item

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = insn(int(p, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    def literal(site, off, expected):
        item = insn(site)
        op = item.operands[-1]
        require(op.mem.base == ARM_REG_PC, f"PC-relative operand {site:#x}")
        require(offset(((site + 4) & ~3) + op.mem.disp) == off,
                f"literal location {site:#x}")
        word = unpack_from("<I", image, off)[0]
        require(word == expected, f"literal word {site:#x}")
        return word

    context = literal(0x54A03E, 0x1D2F94, 0x2031A374)
    require(literal(0x54A2F8, 0x1D31B4, context) == context, "same context slot")
    down = from_word(literal(0x54A9F0, 0x1D3944, 0x3B800000))
    up = from_word(literal(0x54AA3A, 0x1D3948, 0x43800000))
    require((down, up, f32(down * up)) == (1/256, 256, 1.), "reciprocal powers of two")

    desired, reference = f32(384.0625 * down), f32(-130.25 * down)
    error = f32(desired - from_word(0x39800000))  # Prescribed toy prediction.
    require(tuple(map(to_word, (desired, reference, error, outward(error, up))))
            == (0x3FC00800, 0xBF024000, 0x3FC00000, 0x44000000),
            "synthetic scaled inputs, unquantized error and output")

    # Exact binary32 neighbors around a half, including negative zero.
    for residual, before, returned in (
        (0x3EFFFFFF, 0x42FFFFFF, 0x00000000),
        (0x3F000000, 0x43000000, 0x43800000),
        (0x3F000001, 0x43000001, 0x43800000),
        (0xBEFFFFFF, 0xC2FFFFFF, 0x80000000),
        (0xBF000000, 0xC3000000, 0xC3800000),
        (0xBF000001, 0xC3000001, 0xC3800000),
        (0x3FC00000, 0x43C00000, 0x44000000),
        (0xBFC00000, 0xC3C00000, 0xC4000000),
    ):
        e = from_word(residual)
        require((to_word(f32(e * up)), to_word(outward(e, up))) == (before, returned),
                f"finite quantizer {residual:#x}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor AEC capture numeric contract verification failed: {error}\n")
    print("ok: 240-sample float staging, unquantized residual history and 256-unit output steps")


if __name__ == "__main__":
    main()
