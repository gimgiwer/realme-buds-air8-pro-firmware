#!/usr/bin/env python3
"""Read-only checks of ordinary WD and KWS assist slots and PCM adapter."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
ANNOTATIONS = (
    (0x0DFC24, 0x0DFC28, "xip-wd-kws-wd-selection-mask-literal"),
    (0x0DFCE4, 0x0DFCF0, "xip-kws-handler-scratch-scale-literals"),
    (0x20592C, 0x205934, "xip-wd-first-setup-and-status-slots"),
    (0x20593C, 0x205940, "xip-wd-second-lifecycle-slot"),
    (0x205944, 0x20594C, "xip-wd-second-sum-and-rate-slots"),
    (0x205954, 0x205958, "xip-wd-second-frame-event-slot"),
    (0x20595C, 0x205960, "xip-kws-second-null-lifecycle-slot"),
    (0x205964, 0x20596C, "xip-kws-second-null-sum-and-rate-slots"),
    (0x205974, 0x205978, "xip-kws-second-pcm-bridge-slot"),
    (0x205978, 0x205980, "xip-kws-first-setup-and-null-status-slots"),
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

    def ins(a, exact):
        p = a - XIP
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = ((a + 4) & ~3) + m.mem.disp - XIP
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    for p, pair in (
        (0x24223C, (0x2C21D92C, 0x2C21D938)),
        (0x242244, (0x2C21D978, 0x2C21D958)),
    ):
        need(unpack_from("<II", image, p) == pair, "stored assist table pair")
    for p, expected in (
        (0x20592C, (0x0C0F7C05, 0x0C0F7BF5)),
        (0x20593C, (0x0C0F7BF9,)),
        (0x205944, (0, 0x0C0F7BED)),
        (0x205954, (0x0C0F7C29,)),
        (0x20595C, (0,)),
        (0x205964, (0, 0x0C0F7CF1)),
        (0x205974, (0x0C0F7C95,)),
        (0x205978, (0x0C0F7CF9, 0)),
    ):
        need(unpack_from(f"<{len(expected)}I", image, p) == expected, f"exact used slots at {p:#x}")
    need(image.startswith(b"wd\0", 0x2C1C06F8 - FLASH), "WD registry label")
    need(image.startswith(b"kws\0", 0x2C1C06FC - FLASH), "KWS registry label")

    instructions = """
c0f622e ldr r0, [r1]
c0f6234 str.w r0, [r1, r3, lsl #2]
c0f61fa ldr r2, [r2, #4]
c0f61fe str.w r2, [r3, r1, lsl #2]
c0f7c70 bl #0xc0f621c
c0f7c7c str r3, [r0]
c0f7c7e bl #0xc0f61f4
c0f7d14 bl #0xc0f621c
c0f7d20 str r3, [r0]
c0f7d22 bl #0xc0f61f4
c0f55dc ldr.w r3, [r8, r4, lsl #2]
c0f55e2 ldr r3, [r3]
c0f55e6 blx r3
c0f55e8 orrs r7, r0
c0f55f0 ubfx r0, r7, #0, #0x14
c0f561a ldr r3, [r3, #4]
c0f561c cbz r3, #0xc0f5622
c0f561e blx r3
c0f5620 orrs r7, r0
c0f5aaa ldr.w r3, [r3, r6, lsl #2]
c0f5ab0 ldr r3, [r3, #4]
c0f5ab2 cbz r3, #0xc0f5ab6
c0f5ab4 blx r3
c0f564e ldr.w r3, [r8, r4, lsl #2]
c0f5654 ldr r3, [r3, #0xc]
c0f5656 cbz r3, #0xc0f565c
c0f5658 blx r3
c0f565a add r7, r0
c0f64da ldr r3, [r3, #0x10]
c0f64de blx r3
c0f64e0 cmp.w r0, #0x3e80
c0f64e4 bne #0xc0f64ee
c0f64ea ldr r3, [r3, #0x1c]
c0f64ec blx r3
c0f70ea bl #0xc0e25b4
c0f70ee movw r3, #0x5ec
c0f70f2 cmp r0, r3
c0f70fe bl #0xc1b60c0
c0e25b4 movw r0, #0x5ec
c0f7bec mov.w r0, #0x3e80
c0f7bf0 bx lr
c0f7bf4 movs r0, #1
c0f7bf6 bx lr
c0f7bfa bl #0xc0f7178
c0f7bfe movs r0, #0
c0f7c00 pop {r3, pc}
c0f717a ldr r0, [r3]
c0f717c cbz r0, #0xc0f7182
c0f717e b.w #0xc0e2530
c0f7c06 bl #0xc0f70e8
c0f7c0a movs r1, #1
c0f7c0e movs r2, #0
c0f7c10 str r1, [r3, #0x2c]
c0f7c12 str.w r2, [r3, #0x260]
c0f7c16 str.w r1, [r3, #0x2bc]
c0f7c1a str.w r2, [r3, #0x2f8]
c0f7c2c bl #0xc0f61c4
c0f7c30 ldr r3, [r0, #4]
c0f7c34 ldrb.w r3, [r3, #0xa4]
c0f7c38 cmp r3, #1
c0f7c3a beq #0xc0f7c40
c0f7c44 bl #0xc0f63ac
c0f7c98 ldr r4, [r3]
c0f7c9a cbz r4, #0xc0f7ce0
c0f7c9e ldr r5, [r3]
c0f7ca0 cbz r5, #0xc0f7ce0
c0f7ca2 ldr r3, [r0, #0x10]
c0f7ca4 ldr r1, [r0, #0x24]
c0f7ca6 ldr r3, [r3]
c0f7caa mov ip, r3
c0f7cb6 vldmia ip!, {s15}
c0f7cba vmul.f32 s15, s15, s14
c0f7cbe vcvt.s32.f32 s15, s15
c0f7cc6 ssat r3, #0x10, r3
c0f7cca strh r3, [lr, #2]!
c0f7cce ldr r1, [r0, #0x24]
c0f7cd0 adds r2, #1
c0f7cd2 cmp r1, r2
c0f7cd4 bhi #0xc0f7cb6
c0f7cd6 lsls r1, r1, #1
c0f7cd8 mov r0, r5
c0f7cda blx r4
c0f7cdc movs r0, #0
c0f7ce0 movs r0, #1
c0f7cf0 mov.w r0, #0x3e80
c0f7cf4 bx lr
c0f7cfa bl #0xc0f70e8
c0f7cfe movs r2, #1
c0f7d02 str r2, [r3, #0x40]
c0f7d04 movs r0, #4
"""
    for line in instructions.strip().splitlines():
        a, op = line.split(" ", 1)
        ins(int(a, 16), op)
    for a, op, p, raw in (
        (0x0C0F7C66, "ldr r5, [pc, #0x20]", 0x0DFC88, 0x200CC2B8),
        (0x0C0F7D0A, "ldr r5, [pc, #0x20]", 0x0DFD2C, 0x200CC2C0),
        (0x0C0F7D1A, "ldr r0, [pc, #0x18]", 0x0DFD34, 0x200F6CBC),
        (0x0C0F7C2A, "ldr r0, [pc, #0x28]", 0x0DFC54, 0x2C1B98E4),
        (0x0C0F7C1E, "ldr r0, [pc, #4]", 0x0DFC24, 0x00080002),
        (0x0C0F7C96, "ldr r3, [pc, #0x4c]", 0x0DFCE4, 0x200F6CC4),
        (0x0C0F7C9C, "ldr r3, [pc, #0x48]", 0x0DFCE8, 0x200F6CC0),
        (0x0C0F7CAC, "vldr s14, [pc, #0x3c]", 0x0DFCEC, 0x3B800000),
        (0x0C0F6230, "ldr r1, [pc, #0x14]", 0x0DE248, 0x200E7178),
        (0x0C0F61F6, "ldr r3, [pc, #0xc]", 0x0DE204, 0x200E70F4),
        (0x0C0F5AA8, "ldr r3, [pc, #0x54]", 0x0DDB00, 0x200E70F4),
    ):
        literal(a, op, p, raw)
    # Ordinary nominal fixture, not a live input or an edge-condition probe.
    samples = (512.0, -511.0, 0.0)
    converted = tuple(max(-32768, min(32767, int(f32(x * 2**-8)))) for x in samples)
    need(converted == (2, -1, 0) and len(pack("<3h", *converted)) == 6, "synthetic PCM output")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("WD/KWS assist: exact used slots, distinct local state and conditional PCM bridge verified")
