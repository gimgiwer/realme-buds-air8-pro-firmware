#!/usr/bin/env python3
"""Check Multi-EQ registration, selector transitions and sample blending."""

from argparse import ArgumentParser
from fractions import Fraction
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
    return unpack("<f", pack("<f", float(x)))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def transition(state, selector):
    prev, current, remaining, hold = state
    if selector != current:
        prev, current, remaining, hold = current, selector, 100, 2
    if not remaining:
        return (prev, current, remaining, hold), (current,), 0.0
    if hold:
        hold -= 1
        weight = 1.0
    else:
        weight = f32(remaining / 100)
        remaining -= 1
    return (prev, current, remaining, hold), (prev, current), weight


def blend(a, b, weight):
    base = f32(b * f32(1 - weight))
    return f32(Fraction(a) * Fraction(weight) + Fraction(base))


def blend_s16(a, a_meta, b, b_meta, weight):
    k = min(a_meta, b_meta)
    return int(blend(a >> (a_meta - k), b >> (b_meta - k), weight)), k


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ins(pc, expected):
        off = pc - XIP
        op = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(op and f"{op.mnemonic} {op.op_str}" == expected, f"{pc:#x} {expected}")
        return op

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    table, module = unpack_from("<2I", data, 0x206ED8)
    need((table, module) == (0x2C21ECC0, 0x010B00), "module descriptor prefix")
    need(unpack_from("<3I", data, table - FLASH) == (0x0C106F19, 0x0C107005, 0x0C107155),
         "three existing Multi-EQ method pointers")
    need(data[0x1A941D:0x1A9426] == b"multi_eq\0", "constructor name")
    need(unpack_from("<3I", data, 0x00A3A0) == (0x200B8288, 0x238, module), "stock preset tuple")
    need(unpack_from("<2I", data, 0x00A138) == (1, 1), "stock module and inner mix enable")
    literal(0x0C106F1E, "ldr r2, [pc, #0xdc]", 0x0EEFFC, 0x2C1C141D)
    literal(0x0C106F56, "ldr r3, [pc, #0xa8]", 0x0EF000, table)
    literal(0x0C106E02, "vldr s14, [pc, #0x104]", 0x0EEF08, 0x3E4CCCCD)
    literal(0x0C106E2E, "vldr s14, [pc, #0xe0]", 0x0EEF10, 0x3CA3D70A)
    literal(0x0C106E36, "vldr s14, [pc, #0xdc]", 0x0EEF14, 0x3F7AE148)
    checked = """
c106f2a ldrh r3, [r4, #0x12]
c106f2c ldrh r2, [r4, #0x14]
c106f30 bne #0xc106ff8
c106f38 cmp.w r5, #0x200
c106f42 movw r2, #0x403
c106f4c movs r1, #0x4c
c106f52 bl #0xc106bf8
c106f58 ldrh.w r1, [r6, #0x48]
c106f5c str r1, [r0, #0xc]
c106f60 strd r3, r6, [r0]
c106f64 strh r5, [r0, #0x10]
c106f68 lsls r1, r1, #2
c106f6c bl #0xc106ba0
c106f72 str r0, [r4, #0x28]
c106f7a bl #0xc106ba0
c106f80 str r0, [r4, #0x2c]
c106f88 bl #0xc106ba0
c106f8e str r0, [r4, #0x30]
c106f96 bl #0xc106ba0
c106f9a str r0, [r4, #0x34]
c106fdc strd r3, r3, [r4, #0x40]
c106fe0 movs r3, #0x64
c106fe2 str r3, [r4, #0x48]
c106fe4 mov.w r3, #0x3f000000
c106fe8 str r3, [r4, #0x38]
c106fea movw r3, #0x202
c106ff0 strh r3, [r4, #0x3c]
c10700a ldr r3, [r0, #8]
c107012 cbnz r3, #0xc107026
c10701a bl #0xc106d7c
c10701e movs r0, #0
c107028 ldrb.w r2, [r3, #0x5e]
c10702c cbnz r2, #0xc107074
c10702e ldrb.w r3, [r3, #0x5d]
c107032 cmp r3, #0
c107034 ite eq
c10703a ldrb.w r2, [r4, #0x3c]
c107040 cmp r2, r3
c107042 beq #0xc107054
c107044 strb.w r3, [r4, #0x3c]
c107048 ldr r3, [r4, #0x48]
c10704a str r3, [r4, #0x40]
c10704c movs r3, #2
c10704e strb.w r2, [r4, #0x3d]
c107052 str r3, [r4, #0x44]
c10705a cbnz r3, #0xc107078
c107062 ldrb.w r2, [r4, #0x3c]
c10706a bl #0xc106db8
c107070 strh r3, [r5, #0x12]
c107074 movs r3, #0
c10707c ldr r3, [r4, #0x30]
c10707e ldrb.w r2, [r4, #0x3d]
c107086 bl #0xc106db8
c10708e ldr r3, [r4, #0x34]
c107090 ldrb.w r2, [r4, #0x3c]
c107098 bl #0xc106db8
c10709c ldr r3, [r4, #0x44]
c10709e vmov.f32 s14, #1.000000e+00
c1070a2 cbz r3, #0xc1070cc
c1070a4 subs r3, #1
c1070a6 str r3, [r4, #0x44]
c1070a8 vmov.f32 s12, s14
c1070ac ldrh r3, [r4, #0x10]
c1070b0 cmp.w r3, #0x200
c1070b4 ldrd r2, r0, [r4, #0x30]
c1070b8 vsub.f32 s14, s14, s12
c1070bc beq #0xc1070e8
c1070c0 add.w r6, r2, r6, lsl #2
c1070c8 movs r3, #0
c1070ca b #0xc107070
c1070cc vldr s15, [r4, #0x40]
c1070d0 ldr r3, [r4, #0x40]
c1070d2 vcvt.f32.s32 s13, s15
c1070d6 vldr s15, [r4, #0x48]
c1070da vcvt.f32.s32 s15, s15
c1070de subs r3, #1
c1070e0 vdiv.f32 s12, s13, s15
c1070e4 str r3, [r4, #0x40]
c1070e8 ldrd r4, ip, [sp, #8]
c1070ec cmp ip, r4
c1070f0 it ge
c1070f4 strh.w lr, [r5, #0x12]
c1070fa sub.w r4, r4, lr
c1070fe sub.w ip, ip, lr
c107102 cmp r1, r6
c107106 ldrsh.w r3, [r2, r1, lsl #1]
c10710a asrs r3, r4
c107110 ldrsh.w r3, [r0, r1, lsl #1]
c107114 asr.w r3, r3, ip
c107124 vmul.f32 s15, s15, s14
c107128 vfma.f32 s15, s13, s12
c10712c vcvt.s32.f32 s15, s15
c107134 strh.w r3, [r7, r1, lsl #1]
c10713c vldmia r0!, {s15}
c107140 vldmia r3!, {s13}
c107144 vmul.f32 s15, s15, s14
c107148 vfma.f32 s15, s13, s12
c10714c vstmia r7!, {s15}
c107164 cmp.w r6, #0x238
c107170 str r3, [r4, #8]
c107174 str r3, [r4, #0x14]
c10717a str r3, [r4, #0x38]
c107192 strb.w r2, [r4, #0x3c]
c107196 strb.w r2, [r4, #0x3d]
c10719c str r2, [r4, #0x40]
c1071a2 add.w r2, r5, #8
c1071a6 bl #0xc106484
c1071b4 add.w r2, r5, #0x94
c1071b8 bl #0xc106484
c1071c6 add.w r2, r5, #0x120
c1071ca bl #0xc106484
c1071d8 add.w r2, r5, #0x1ac
c1071dc bl #0xc106484
c106dda ldr r0, [r0, #0x24]
c106de0 bl #0xc1066ac
c106dec ldr r0, [r0, #0x20]
c106df6 ldr r0, [r0, #0x1c]
c106dfc beq.w #0xc106f02
c106e0a vldr s16, [r4, #0x38]
c106e0e ldr r2, [r4, #0x28]
c106e3a vfma.f32 s15, s16, s14
c106e40 vstr s15, [r4, #0x38]
c106e4a ldr r2, [r4, #0x2c]
c106e52 ldr r0, [r4, #0x18]
c106ea8 vmul.f32 s15, s15, s12
c106eac vfma.f32 s15, s14, s16
c106eea vsub.f32 s15, s14, s16
c106ef0 vmul.f32 s15, s15, s13
c106ef8 vfma.f32 s15, s13, s16
"""
    for line in checked.strip().splitlines():
        pc, op = line.split(" ", 1)
        ins(int(pc, 16), op)

    for pc, expected in (
        (0x0C107034, ("ite eq", "moveq r3, #2", "movne r3, #1")),
        (0x0C1070F0, ("it ge", "movge lr, r4")),
    ):
        off = pc - XIP
        result = tuple(f"{op.mnemonic} {op.op_str}" for op in cs.disasm(data[off:off + 8], pc,
                                                                         count=len(expected)))
        need(result == expected, f"conditional operands {pc:#x}")
    state = (2, 2, 0, 0)
    for n in range(1, 104):
        state, renders, w = transition(state, 1)
        expect = 1.0 if n <= 3 else f32((103 - n) / 100)
        need(w == expect, f"previous-profile weight on callback {n}")
        need(renders == ((2, 1) if n < 103 else (1,)), f"renders on callback {n}")
    need((bits(f32(0.99)), bits(f32(0.01))) == (0x3F7D70A4, 0x3C23D70A), "edge weights")
    after_one = transition((2, 2, 0, 0), 1)[0]
    need(transition(after_one, 0) == ((1, 0, 100, 1), (1, 0), 1.0), "interrupted transition")
    need(blend(-4.0, 3.0, 0.75) == -2.25, "binary32 synthetic blend")
    need(blend_s16(-13, 5, 3, 3, 0.75) == (-2, 3), "s16 align, truncate and report minimum")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("Multi-EQ: registration, selector transition schedule and sample blends passed")


if __name__ == "__main__":
    main()
