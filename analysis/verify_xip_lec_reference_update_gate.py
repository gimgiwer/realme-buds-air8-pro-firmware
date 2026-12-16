#!/usr/bin/env python3
"""Verify the finite LEC reference statistic and update decision."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, exp_model, f32

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x0C018000
CP0_VIEW = 0x00200000 - 0x01D128
OPS = """
0c1b5470 push {r0}
0c1b5472 ldr r0, [pc, #8]
0c1b5474 mov ip, r0
0c1b5476 pop {r0}
0c1b5478 bx ip
0c1b57e0 push {r0}
0c1b57e2 ldr r0, [pc, #8]
0c1b57e4 mov ip, r0
0c1b57e6 pop {r0}
0c1b57e8 bx ip
0c1b6630 push {r0}
0c1b6632 ldr r0, [pc, #8]
0c1b6634 mov ip, r0
0c1b6636 pop {r0}
0c1b6638 bx ip
002081cc b.w #0x2b9e60
0c105c50 vstr s0, [r0]
0c105c54 vstr s1, [r0, #4]
0c105c58 vstr s2, [r0, #8]
0c105c5c vstr s1, [r0, #0xc]
0c105c60 bx lr
0c105c64 push {r3, r4, r5, lr}
0c105c66 subs r4, r2, #1
0c105c68 vpush {d8, d9}
0c105c6c mov r5, r0
0c105c6e mov r2, r4
0c105c70 mov r0, r1
0c105c72 movs r1, #0
0c105c74 vldr s18, [r5, #4]
0c105c78 vldr s17, [r5, #8]
0c105c7c vldr s19, [r5]
0c105c80 bl #0xc1b57e0
0c105c84 vmov s15, r4
0c105c88 vcvt.f32.s32 s15, s15
0c105c8c vmov.f32 s16, s0
0c105c90 vadd.f32 s0, s15, s15
0c105c94 bl #0xc1b6630
0c105c98 vldr s13, [pc, #0x84]
0c105c9c vldr s14, [r5, #0xc]
0c105ca0 vdiv.f32 s15, s13, s0
0c105ca4 vmul.f32 s0, s15, s16
0c105ca8 vcmpe.f32 s0, s14
0c105cac vmrs apsr_nzcv, fpscr
0c105cb0 bpl #0xc105ce0
0c105cb2 vdiv.f32 s13, s18, s19
0c105cb6 vmov.f32 s15, #1.000000e+00
0c105cba vcmpe.f32 s13, s0
0c105cbe vsub.f32 s15, s15, s17
0c105cc2 vmrs apsr_nzcv, fpscr
0c105cc6 it pl
0c105cc8 vmov.f32 s0, s13
0c105ccc vmul.f32 s0, s0, s15
0c105cd0 vfma.f32 s0, s17, s14
0c105cd4 vstr s0, [r5, #0xc]
0c105cd8 vpop {d8, d9}
0c105cdc movs r0, #0
0c105cde pop {r3, r4, r5, pc}
0c105ce0 vmul.f32 s15, s19, s14
0c105ce4 vcmpe.f32 s15, s0
0c105ce8 vmrs apsr_nzcv, fpscr
0c105cec ble #0xc105d16
0c105cee vmul.f32 s18, s18, s19
0c105cf2 vmov.f32 s15, #1.000000e+00
0c105cf6 vcmpe.f32 s18, s0
0c105cfa vsub.f32 s15, s15, s17
0c105cfe vmrs apsr_nzcv, fpscr
0c105d02 it le
0c105d04 vmov.f32 s0, s18
0c105d08 vmul.f32 s0, s0, s15
0c105d0c vfma.f32 s0, s17, s14
0c105d10 vstr s0, [r5, #0xc]
0c105d14 b #0xc105cd8
0c105d16 vpop {d8, d9}
0c105d1a movs r0, #1
0c105d1c pop {r3, r4, r5, pc}
0c10695a vmov.f32 s14, #2.000000e+01
0c10695e vdiv.f32 s0, s15, s14
0c106962 vldr s15, [pc, #0x2c]
0c106966 vmul.f32 s0, s0, s15
0c10696a bl #0xc1b5470
0c10696e add.w r0, r5, #0x14
0c106972 vmov.f32 s1, s0
0c106976 vldr s2, [r4, #0x10]
0c10697a vldr s0, [r4, #0x14]
0c10697e bl #0xc105c50
0c1069dc ldr r7, [r4, #8]
0c1069de cmp r7, #0
0c1069e0 beq #0xc106a6a
0c1069e2 ldr.w r1, [fp, #8]
0c1069e6 mov r2, sb
0c1069e8 add.w r0, r4, #0x14
0c1069ec bl #0xc105c64
0c1069f0 ldr r3, [r4, #4]
0c1069f2 add.w r7, fp, #8
0c1069f6 strb.w r0, [r3, #0x5c]
0c1069fa add.w r8, r4, #0x34
0c1069fe cbz r0, #0xc106a18
0c106a10 mov r1, r6
0c106a12 mov r0, r7
0c106a14 bl #0xc1b64c0
0c106a18 strd sb, r5, [sp, #8]
0c106a1c add r3, sp, #0x30
0c106a1e str r3, [sp]
0c106a20 str.w sl, [sp, #4]
0c106a24 ldr r2, [r4, #0x30]
0c106a26 mov r3, r8
0c106a28 mov r1, r7
0c106a2a mov r0, r6
0c106a2c bl #0xc1b6360
00207fa0 subs r3, r2, r1
00207fa2 adds r3, #1
00207fa4 cmp r2, r1
00207fa6 vmov s0, r3
00207faa vldr s13, [pc, #0x34]
00207fae blo #0x207fd2
00207fb0 add.w r0, r0, r1, lsl #3
00207fb4 vldr s15, [r0, #4]
00207fb8 vldr s14, [r0]
00207fbc vmul.f32 s15, s15, s15
00207fc0 adds r1, #1
00207fc2 vfma.f32 s15, s14, s14
00207fc6 cmp r2, r1
00207fc8 add.w r0, r0, #8
00207fcc vadd.f32 s13, s13, s15
00207fd0 bhs #0x207fb4
00207fd2 vcvt.f32.u32 s0, s0
00207fd6 vdiv.f32 s0, s13, s0
00207fda b.w #0x2081d8
002081d8 vcmp.f32 s0, #0
002081dc vmrs apsr_nzcv, fpscr
002081e0 vmov.f32 s15, s0
002081e4 bmi #0x2081ec
002081e6 vsqrt.f32 s0, s15
002081ea bx lr
"""


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def decide(x, old, base, factor, alpha):
    if x < old:
        target = max(x, f32(base / factor))
    elif x >= f32(old * factor):
        return 1, old
    else:
        target = min(x, f32(base * factor))
    mix = f32(f32(target * f32(1 - alpha)) + alpha * old)
    return 0, mix


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr):
        off = addr - (VIEW if addr >= VIEW else CP0_VIEW)
        return next(md.disasm(d[off : off + 4], addr, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        ins = inst(int(anchor, 16))
        require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")
    for addr, off, expected in (
        (0x0C105C98, 0x0EDD20, 0x3FBAE148),
        (0x0C106936, 0x0EE98C, 0xC2C80000),
        (0x0C106962, 0x0EE990, 0x40135D8E),
        (0x0C1B5472, 0x19D47C, 0x002081CD),
        (0x0C1B57E2, 0x19D7EC, 0x00207FA1),
        (0x0C1B6632, 0x19E63C, 0x002081D9),  # existing sqrt veneer
    ):
        src = inst(addr).operands[-1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        require(((addr + 4) & ~3) + src.mem.disp - VIEW == off, f"literal offset at {addr:#x}")
        require(unpack_from("<I", d, off)[0] == expected, f"literal word at {off:#x}")
    scale = Fraction(unpack_from("<f", d, 0x0EDD20)[0])
    x, rhe, factor = unpack_from("<3f", d, 0x00A12C)
    x, rhe, factor = map(Fraction, (x, rhe, factor))
    require((x, bits_of(rhe), factor) == (-60, 0x3F733333, 2), "existing stock LEC inputs")
    ln10 = Fraction(unpack_from("<f", d, 0x0EE990)[0])
    init = exp_model(f32(f32(x / 20) * ln10))
    require(bits_of(init) == 0x3A83126E, "finite staged stock initial level")

    # Three equal real-only bins: RMS=A and sqrt(2*(N-1))=2 exactly.
    for a, old, flag, expected in (
        (Fraction(1, 2), 1, 0, 0x3F79999A),
        (Fraction(2), 1, 0, 0x3F82F1AA),
        (Fraction(4), 1, 1, 0x3F800000),
        (Fraction(4), 2, 0, 0x40000000),
    ):
        u = f32(a * f32(scale / 2))
        got, nxt = decide(u, Fraction(old), Fraction(1), factor, rhe)
        require((got, bits_of(nxt)) == (flag, expected), f"finite update decision A={a}, old={old}")
    u = f32(scale / 2)
    require(decide(u, u, Fraction(1), factor, rhe) == (0, u), "equality at old level")
    require(decide(u, u / 2, Fraction(1), factor, rhe) == (1, u / 2), "equality at high threshold")
    print("Local gate: RMS normalization, two tracking updates, exact upper equality and retain cases.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
