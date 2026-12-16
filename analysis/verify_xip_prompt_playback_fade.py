#!/usr/bin/env python3
"""Verify local prompt gain requests and the ordinary PCM gain sink."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

OPS = """
1aab7a movs r2, #0
1aab7c vmov.f32 s0, #5.000000e-01
1aab80 mov r1, r2
1aab82 movs r0, #3
1aab86 bl #0xc1a3f58
1aab90 bl #0xc1b5ce0
1aab94 ldr r0, [r7]
1aab98 beq.w #0xc1aacac
1aacac ldr r3, [pc, #0x124]
1aacae ldrb r1, [r3]
1aacb0 str r3, [sp, #4]
1aacba cmp r1, #2
1aacbc beq #0xc1aadaa
1aad9a movs r6, #0
1aad9c movs r3, #2
1aada2 strb r3, [r2]
1aadaa movs r2, #0
1aadac movs r0, #3
1aadae mov r6, r2
1aadb0 ldr r3, [sp, #4]
1aadb2 mov r1, r2
1aadb4 vmov.f32 s0, #1.000000e+00
1aadb8 strb r0, [r3]
1aadba bl #0xc1a3f58
1aadca b #0xc1aacc0
1a3f58 cbz r2, #0xc1a3f5c
1a3f5a bx lr
1a3f60 cmp r1, #1
1a3f6e beq #0xc1a3fe4
1a3f70 add.w r3, r0, r0, lsl #1
1a3f74 lsls r3, r3, #5
1a3f76 add.w r6, r1, r1, lsl #1
1a3f7a ldr r7, [pc, #0xc0]
1a3f7c add.w r6, r3, r6, lsl #4
1a3f80 add r6, r7
1a3f90 ldrb r3, [r6, #0x18]
1a3f92 vstr s16, [r6, #0xc]
1a3f9c beq #0xc1a402e
1a3f9e ldrb r3, [r6, #0x1a]
1a3fa2 bne #0xc1a402e
1a3fa4 vldr s0, [r6, #8]
1a3fa8 vldr s15, [r6, #0x10]
1a3fac vmul.f32 s0, s16, s0
1a3fb0 vcmpe.f32 s0, s15
1a3fb4 vmrs apsr_nzcv, fpscr
1a3fb8 ldr r0, [r6, #0x14]
1a3fba ble #0xc1a3fc6
1a3fbc vmov.f32 s0, s15
1a3fc0 bl #0xc0e0c4c
1a3fc6 bl #0xc0e0c4c
1a405c add.w r0, r0, r0, lsl #1
1a409c ldrb r1, [r0, #0x18]
1a40a0 cbz r1, #0xc1a40f2
1a40a2 ldrb r1, [r0, #0x1b]
1a40a6 cbz r1, #0xc1a40f8
1a40ec ldr r0, [r5, #0x14]
1a40ee bl #0xc0e0f2c
1a40fc ldr r0, [r0, #0x14]
1a4100 bl #0xc0e0d38
1a4110 b.w #0xc1a407c
1a4156 ldrb r6, [r4, #0x1a]
1a4164 strb r3, [r4, #0x1a]
1a4178 vldr s0, [pc, #0x28]
1a417c ldr r0, [r4, #0x20]
1a417e bl #0xc0e0c4c
1a458c bl #0xc1a4110
0e0c4c subs r0, #1
0e0c4e cmp r0, #0x13
0e0c50 bhi #0xc0e0c80
0e0c52 vcmpe.f32 s0, #0
0e0c5a bmi #0xc0e0c86
0e0c60 vcmpe.f32 s0, s15
0e0c68 bgt #0xc0e0c86
0e0c6a movs r2, #0x68
0e0c6c mul r0, r2, r0
0e0c70 ldr r3, [pc, #0x20]
0e0c76 cbz r2, #0xc0e0c8c
0e0c78 vstr s0, [r0, #0x1c]
0e0d6e vldr s15, [r8, #0x1c]
0e0d72 vldr s14, [r8, #0x18]
0e0d7e bne #0xc0e0d88
0e0d80 ldrd r2, r3, [r8, #0x2c]
0e0d86 beq #0xc0e0d9c
0e0d92 vstr s15, [r2, #0x18]
0e0d96 str r3, [r2, #0x2c]
0e0d98 bl #0xc0e0934
0e0da8 cmp r3, #0x18
0e0daa beq #0xc0e0db6
0e0dac cmp r3, #0x20
0e0dae beq #0xc0e0db6
0e0dc0 lsr.w sl, sl, #2
0e0dc4 udiv r7, sl, r3
0e0dd8 bl #0xc0e099c
0e0ddc ldr r3, [r4, #0x34]
0e0dea vldr s14, [r4, #0x10]
0e0df2 vcvt.f32.s32 s15, s15
0e0df6 vmul.f32 s15, s15, s14
0e0dfa vcvt.s32.f32 s15, s15
0e0e02 str r1, [r6, r3]
0e0e04 ldr r1, [r4, #0x34]
0e0e06 adds r2, #1
0e0e0c bgt #0xc0e0de8
0e0e0e add.w sl, sl, #1
0e0e14 bhi #0xc0e0dd6
0e0e22 bl #0xc0e099c
0e0e26 ldr r3, [r4, #0x34]
0e0e38 vldr s14, [r4, #0x10]
0e0e40 vcvt.f32.s32 s15, s15
0e0e44 vmul.f32 s15, s15, s14
0e0e48 vcvt.s32.f32 s15, s15
0e0e50 str.w r1, [r6, r3, lsl #2]
0e0e54 ldr r3, [r4, #0x34]
0e0e56 adds r2, #1
0e0e5a bgt #0xc0e0e30
0e0e5c add.w sb, sb, #1
0e0e62 bhi #0xc0e0e20
0e0936 ldr r2, [r0, #0x2c]
0e0938 ldr r3, [r0, #0x24]
0e093a str r1, [r0, #0xc]
0e093c mul r1, r2, r3
0e0944 vldr s13, [pc, #0x50]
0e0948 vcvt.f32.s32 s14, s14
0e094c vmov.f32 s12, #5.000000e-01
0e0950 vdiv.f32 s15, s14, s13
0e0954 vadd.f32 s15, s15, s12
0e0958 vcvt.s32.f32 s15, s15
0e0964 vstr s15, [r0, #8]
0e0968 str.w ip, [r0, #0x14]
0e09aa ldrd r2, r1, [r0, #8]
0e09b0 bge #0xc0e09c4
0e09b2 cbz r2, #0xc0e09c4
0e09b4 cmp r3, #4
0e09b6 bhi.w #0xc0e0af6
0e09ba tbb [pc, r3]
0e09c4 ldr r3, [r4, #0x18]
0e09c6 str r3, [r4, #0x10]
0e0a24 vstr s0, [r4, #0x10]
0e0a28 adds r3, #1
0e0a2a str r3, [r4, #0xc]
0e0a32 ldr r3, [r4, #0xc]
0e0a34 vldr s0, [r4, #0x14]
0e0a48 vldr s15, [r4, #0x18]
0e0a4c vdiv.f32 s13, s12, s14
0e0a50 vsub.f32 s15, s15, s0
0e0a54 vfma.f32 s0, s13, s15
0e0a58 b #0xc0e0a24
"""


def check(value, label):
    if not value:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        suffix, mnemonic, operands = line.split(maxsplit=2)
        addr = 0x0C000000 + int(suffix, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, count=1), None)
        check(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for p, word in (
        (0x18C03C, 0x201364B4),
        (0x0C8C94, 0x200DE27C),
        (0x192DD4, 0x2013C57E),
        (0x0C8998, 0x447A0000),
    ):
        check(unpack_from("<I", data, p)[0] == word, f"literal {p:#x}")
    table = data[0x0C89BE:0x0C89C3]
    check(table == bytes((0x3A, 0x4E, 0x72, 0x90, 8)), "mode dispatch table")
    targets = tuple(XIP + 0x0C89BE + 2*entry for entry in table)
    check(targets == (0x0C0E0A32, 0x0C0E0A5A, 0x0C0E0AA2, 0x0C0E0ADE, 0x0C0E09CE),
          "mode dispatch targets")

    check(0x201364B4 + 96*3 + 48*0 == 0x201365D4, "prompt playback record")
    check(min(0.5*0.8, 0.6) == 0.4 and min(1.0*0.8, 0.6) == 0.6, "finite gain examples")
    gain = [0.5 + (i/4) * (1.0 - 0.5) if i < 4 else 1.0 for i in range(5)]
    check(gain == [0.5, 0.625, 0.75, 0.875, 1.0], "mode-zero example")
    print("Prompt target requests, nominal gain sink, PCM consumer and 21 data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
