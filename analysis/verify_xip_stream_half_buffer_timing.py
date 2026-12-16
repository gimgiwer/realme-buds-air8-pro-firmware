#!/usr/bin/env python3
"""Verify the nominal XIP half-buffer period and local counter comparison."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x0C018000
LITERALS = (
    (0x0C1A4284, 0x18C308, 0x447A0000),
    (0x0C1A42B4, 0x18C308, 0x447A0000),
    (0x0C1A42D8, 0x18C30C, 0x0A7C5AC5),
    (0x0C1A42E6, 0x18C310, 0xCCCCCCCD),
    (0x0C1B5C22, 0x19DC2C, 0x002B6E89),
)
OPS = """
0c1a426c push {r3, r4, r5, lr}
0c1a426e ldrb r3, [r0, #3]
0c1a4270 mov r4, r0
0c1a4272 cmp r3, #0x10
0c1a4274 beq #0xc1a4302
0c1a4276 movs r1, #1
0c1a4278 cmp r3, #0xf
0c1a427a ldr r2, [r0, #0x1c]
0c1a427c strb r1, [r0, #0xd]
0c1a427e beq #0xc1a42f2
0c1a4280 vmov s15, r2
0c1a4284 vldr s14, [pc, #0x80]
0c1a4288 vcvt.f32.u32 s15, s15
0c1a428c ldrb.w r3, [r4, #0x25]
0c1a4290 vdiv.f32 s12, s15, s14
0c1a4294 cmp r3, #0x18
0c1a4296 beq #0xc1a42fe
0c1a4298 cmp r3, #0x20
0c1a429a ite eq
0c1a429c movs r1, #4
0c1a429e movs r1, #2
0c1a42a0 ldr r3, [r4, #0x38]
0c1a42a2 ldrb.w r2, [r4, #0x24]
0c1a42a6 lsrs r3, r3, #1
0c1a42a8 udiv r3, r3, r1
0c1a42ac udiv r3, r3, r2
0c1a42b0 vmov s15, r3
0c1a42b4 vldr s14, [pc, #0x50]
0c1a42b8 vcvt.f32.s32 s15, s15
0c1a42bc vmul.f32 s15, s15, s14
0c1a42c0 vmov.f32 s13, #5.000000e-01
0c1a42c4 vdiv.f32 s14, s15, s12
0c1a42c8 vadd.f32 s15, s14, s13
0c1a42cc vcvt.u32.f32 s15, s15
0c1a42d0 vmov r5, s15
0c1a42d4 bl #0xc1b5c20
0c1a42d8 ldr r1, [pc, #0x30]
0c1a42da lsrs r3, r0, #5
0c1a42dc umull r1, r3, r1, r3
0c1a42e0 lsrs r3, r3, #7
0c1a42e2 mul r3, r5, r3
0c1a42e6 ldr r2, [pc, #0x28]
0c1a42e8 umull r2, r3, r2, r3
0c1a42ec lsrs r3, r3, #3
0c1a42ee str r3, [r4, #4]
0c1a42f0 pop {r3, r4, r5, pc}
0c1a42f2 ldrb.w r3, [r4, #0x25]
0c1a42f6 vmov.f32 s12, #8.000000e+00
0c1a42fa cmp r3, #0x18
0c1a42fc bne #0xc1a4298
0c1a42fe movs r1, #4
0c1a4300 b #0xc1a42a0
0c1a4302 movs r3, #0
0c1a4304 strb r3, [r0, #0xd]
0c1a4306 pop {r3, r4, r5, pc}
0c1a46d8 mov r0, r5
0c1a46da add sp, #0x1c
0c1a46dc pop.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c1a46e0 b.w #0xc1a426c
0c1a4b70 add.w r8, r8, #0x18
0c1a4b74 ldm r7!, {r0, r1, r2, r3}
0c1a4b76 stm.w r8!, {r0, r1, r2, r3}
0c1a4b7a ldm r7!, {r0, r1, r2, r3}
0c1a4b7c stm.w r8!, {r0, r1, r2, r3}
0c1a4b80 ldr r3, [r7]
0c1a4b82 mov r0, r6
0c1a4b84 str.w r3, [r8]
0c1a4b88 bl #0xc1a426c
0c1a58c0 add.w r2, r2, r1, lsl #5
0c1a58c4 add.w sl, r6, r2
0c1a58c8 ldrb.w r1, [sl, #0xd]
0c1a58cc cmp r1, #0
0c1a58ce bne.w #0xc1a5a36
0c1a5a36 strd r2, r3, [sp]
0c1a5a3a bl #0xc1b6000
0c1a5a3e ldr r2, [sp]
0c1a5a40 ldr r3, [sp, #4]
0c1a5a42 ldrb r2, [r6, r2]
0c1a5a44 str r0, [sp]
0c1a5a46 cmp r2, fp
0c1a5a48 beq #0xc1a5aac
0c1a5aac ldr.w r2, [sl, #8]
0c1a5ab0 ldr.w r1, [sl, #4]
0c1a5ab4 subs r2, r0, r2
0c1a5ab6 cmp.w r2, r1, lsl #1
0c1a5aba ldrb.w r2, [sl, #0xc]
0c1a5abe bhs #0xc1a5a4e
0c1a5ac0 cmp r2, #0
0c1a5ac2 bne #0xc1a5a50
0c1a5ac4 b #0xc1a5a62
0c1b5c20 push {r0}
0c1b5c22 ldr r0, [pc, #8]
0c1b5c24 mov ip, r0
0c1b5c26 pop {r0}
0c1b5c28 bx ip
0c1b6000 push {r0}
0c1b6002 ldr r0, [pc, #8]
0c1b6004 mov ip, r0
0c1b6006 pop {r0}
0c1b6008 bx ip
"""


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def half_period(rate, lanes, width, dma_bytes, clock, thousand, c1, c2):
    bytes_per_sample = 4 if width in (24, 32) else 2
    groups = ((dma_bytes >> 1) // bytes_per_sample) // lanes
    numerator = f32(f32(groups) * thousand)
    denominator = f32(f32(rate) / thousand)
    rounded = int(f32(f32(numerator / denominator) + 0.5))
    clock_factor = ((clock >> 5) * c1) >> 39
    count = (((rounded * clock_factor) & 0xFFFFFFFF) * c2) >> 35
    return groups, rounded, count, 2 * count


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr, base=VIEW):
        off = addr - base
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

    ram1_base = 0x002B0200 - 0x0020B0
    for addr, mnem in (
        (0x002B6E88, "ldr r3, [pc, #4]"), (0x002B6E8A, "ldr r0, [r3]"),
        (0x002B6E8C, "lsrs r0, r0, #2"), (0x002B6E8E, "bx lr"),
    ):
        ins = inst(addr, ram1_base)
        require(f"{ins.mnemonic} {ins.op_str}" == mnem, f"existing RAM1 getter {addr:#x}")
    require(unpack_from("<I", d, 0x008D40)[0] == 0x200B96E8, "existing RAM1 reference pointer")
    raw_clock = unpack_from("<I", d, 0x00B598)[0]
    require(raw_clock == 24000000, "existing initialized clock word")
    require(unpack_from("<I", d, 0x19E00C)[0] == 0x002B6FBD, "existing local counter veneer")

    constants = unpack_from("<fII", d, 0x18C308)
    cases = (
        ((16000, 1, 24), (256, 16000, 96000, 192000)),
        ((16000, 1, 16), (512, 32000, 192000, 384000)),
        ((48000, 2, 24), (128, 2667, 16002, 32004)),
    )
    for args, expected in cases:
        got = half_period(*args, 2048, raw_clock >> 2, *constants)
        require(got == expected, f"synthetic configuration {args}")
    threshold = cases[0][1][-1]
    require([dt >= threshold for dt in (191999, 192000, 192001)] == [False, True, True],
            "inclusive local counter comparison")
    print("Synthetic half-buffer periods: 96000, 192000, 16002 counter units; threshold equality taken.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
