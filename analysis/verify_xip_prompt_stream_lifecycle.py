#!/usr/bin/env python3
"""Verify normal local prompt stream calls and the auxiliary fade request."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x0C018000
OPS = """
0c1abbda ldr r7, [pc, #0x29c]
0c1abbde ldrb r2, [r7]
0c1abbe2 cmp r2, r0
0c1abbe4 beq.w #0xc1abe42
0c1abbe8 ldr r6, [pc, #0x290]
0c1abbea ldr r2, [pc, #0x294]
0c1abbec mov r5, r0
0c1abbee strb r3, [r6]
0c1abbf0 strb r3, [r2]
0c1abbf2 cmp r0, #0
0c1abbf4 beq.w #0xc1abdae
0c1abc3a ldr.w sl, [pc, #0x2a0]
0c1abc4c str.w r6, [sl]
0c1abd7c bl #0xc1a4dc4
0c1abd8a cmp.w sb, #0
0c1abd8e beq.w #0xc1abf96
0c1abd92 ldr r3, [pc, #0x138]
0c1abd94 ldr r3, [r3]
0c1abd96 cbz r3, #0xc1abd9e
0c1abd98 ldr.w r0, [sl]
0c1abd9c blx r3
0c1abd9e movs r2, #1
0c1abda0 ldr r3, [pc, #0x12c]
0c1abda2 strb r2, [r3]
0c1abda4 movs r1, #0
0c1abda6 movs r0, #3
0c1abda8 bl #0xc1a524c
0c1abdac b #0xc1abe08
0c1abdc4 ldr r4, [pc, #0xd8]
0c1abdc6 cmp r0, #0
0c1abdc8 beq.w #0xc1abf6e
0c1abdcc movs r1, #0
0c1abdce movs r0, #3
0c1abdd0 bl #0xc1a5490
0c1abdd4 movs r1, #0
0c1abdd6 movs r0, #3
0c1abdd8 bl #0xc1a55c8
0c1abde8 movs r0, #0x2f
0c1abdf0 str r0, [r4]
0c1abe08 movs r4, #0
0c1abe0a strb r5, [r7]
0c1abe0c mov r7, r4
0c1abe0e ldr r6, [pc, #0xc4]
0c1abe10 ldrb.w r3, [r6, r4, lsl #3]
0c1abe14 cbz r3, #0xc1abe26
0c1abe16 strb.w r7, [r6, r4, lsl #3]
0c1abe1a add.w r3, r6, r4, lsl #3
0c1abe1e ldr r3, [r3, #4]
0c1abe20 cbz r3, #0xc1abe26
0c1abe22 uxtb r0, r4
0c1abe24 blx r3
0c1abe26 adds r4, #1
0c1abe28 cmp r4, #6
0c1abe2a bne #0xc1abe10
0c1abe2c cbnz r5, #0xc1abe42
0c1abe2e ldr r3, [pc, #0xa8]
0c1abe30 ldr r3, [r3]
0c1abe32 cbz r3, #0xc1abe3a
0c1abe34 ldr r2, [pc, #0xa4]
0c1abe36 ldr r0, [r2]
0c1abe38 blx r3
0c1abe42 movs r0, #0
0c1abf58 ldr r3, [pc, #0xcc]
0c1abf5a ldrb r3, [r3]
0c1abf5c cmp r3, #0
0c1abf5e beq.w #0xc1abdc0
0c1abf62 movs r1, #7
0c1abf64 movs r0, #3
0c1abf66 bl #0xc1a4864
0c1abf6a ldr r4, [pc, #0xc0]
0c1abf6c b #0xc1abdcc
0c1abf6e ldr r3, [r4]
0c1abf70 cmp r3, #0x15
0c1abf72 bne.w #0xc1abdcc
0c1abf76 movs r1, #0x32
0c1abf78 movs r0, #3
0c1abf7a bl #0xc1a4864
0c1abf7e b #0xc1abdcc
0c1abfac ldr r3, [pc, #0x84]
0c1abfb8 blx r3
0c1abfc2 ldr r3, [pc, #0x64]
0c1abfc4 strb r2, [r3]
0c1a4866 mov r2, r1
0c1a4868 movs r1, #0
0c1a486a bl #0xc1a413c
0c1a413e add.w r0, r0, r0, lsl #1
0c1a4142 ldr r4, [pc, #0x5c]
0c1a4144 add.w r1, r1, r1, lsl #1
0c1a4148 lsls r0, r0, #5
0c1a414a add.w r0, r0, r1, lsl #4
0c1a414e add r4, r0
0c1a4150 ldrb r3, [r4, #0x18]
0c1a4154 cbz r3, #0xc1a419c
0c1a4156 ldrb r6, [r4, #0x1a]
0c1a4158 cbnz r6, #0xc1a419c
0c1a415a ldrb.w r3, [r4, #0x28]
0c1a415e cbz r3, #0xc1a419c
0c1a4160 movs r3, #1
0c1a4162 str r6, [r4, #0x24]
0c1a4164 strb r3, [r4, #0x1a]
0c1a4166 mov r5, r2
0c1a416e mov r1, r5
0c1a4172 ldr r0, [r4, #0x20]
0c1a4174 bl #0xc0e0c98
0c1a4178 vldr s0, [pc, #0x28]
0c1a417c ldr r0, [r4, #0x20]
0c1a417e bl #0xc0e0c4c
0c1a418c mov.w r2, #0x12c
0c1a4190 mov.w r1, #0x8000
0c1a4194 mov r0, sp
0c1a4196 bl #0xc1acc80
0c0e0c98 subs r0, #1
0c0e0c9a cmp r0, #0x13
0c0e0c9c bhi #0xc0e0cb2
0c0e0c9e movs r2, #0x68
0c0e0ca0 mul r0, r2, r0
0c0e0ca4 ldr r3, [pc, #0x18]
0c0e0ca6 ldr r2, [r3, r0]
0c0e0ca8 add r3, r0
0c0e0caa cbz r2, #0xc0e0cb8
0c0e0cae str r1, [r3, #0x30]
0c0e0c78 vstr s0, [r0, #0x1c]
0c0e0d8e ldr r3, [r2, #0x30]
0c0e0d96 str r3, [r2, #0x2c]
0c0e0d98 bl #0xc0e0934
0c0e093c mul r1, r2, r3
0c0e0950 vdiv.f32 s15, s14, s13
0c0e0954 vadd.f32 s15, s15, s12
0c0e0958 vcvt.s32.f32 s15, s15
"""
LITERALS = (
    (0x0C0E0CA4, 0x0C8CC0, 0x200DE27C),
    (0x0C1A4142, 0x18C1A0, 0x201364B4),
    (0x0C1A4178, 0x18C1A4, 0),
    (0x0C1ABBDA, 0x193E78, 0x2013C56C),
    (0x0C1ABBE8, 0x193E7C, 0x2013C56D),
    (0x0C1ABDC4, 0x193EA0, 0x200CE1C0),
    (0x0C1ABD92, 0x193ECC, 0x2013C588),
    (0x0C1ABDA0, 0x193ED0, 0x2013C5A8),
    (0x0C1ABE0E, 0x193ED4, 0x2013C528),
    (0x0C1ABE2E, 0x193ED8, 0x2013C590),
    (0x0C1ABE34, 0x193EDC, 0x2013C578),
    (0x0C1ABF58, 0x194028, 0x2013C5A8),
    (0x0C1ABF6A, 0x19402C, 0x200CE1C0),
    (0x0C1ABFAC, 0x194034, 0x2013C588),
)


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr):
        off = addr - VIEW
        return next(md.disasm(d[off : off + 4], addr, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        ins = inst(int(anchor, 16))
        require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")
    for addr, off, expected in LITERALS:
        src = inst(addr).operands[-1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        require(((addr + 4) & ~3) + src.mem.disp - VIEW == off, f"literal offset at {addr:#x}")
        require(unpack_from("<I", d, off)[0] == expected, f"literal word at {off:#x}")
    require(unpack_from("<f", d, 0x0C8998)[0] == 1000.0, "existing gain timing divisor")

    # Finite positive examples with exact integer quotients after division.
    steps = [int(16000 * t / 1000.0 + 0.5) for t in (7, 50)]
    require(steps == [112, 800], "conditional synthetic processor step counts")
    pending = [1, 0, 1, 0, 0, 1]
    installed = [True, True, False, False, False, True]
    calls = []
    for i, marker in enumerate(pending):
        if marker:
            pending[i] = 0
            if installed[i]:
                calls.append(i)
    require(calls == [0, 5] and not any(pending), "six local callback records")
    print(f"Normal local stream 3 / direction 0, conditional host steps {steps}, callbacks {calls}.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
