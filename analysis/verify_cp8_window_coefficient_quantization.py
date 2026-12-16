#!/usr/bin/env python3
"""Check static CP8 window setup, quantization and consuming operands."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE, TEXT, END, FLASH = 0x039888, 0x00200B80, 0x042168, 0x2C018000


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def word(x):
    return unpack("<I", pack("<f", x))[0]


def setup(rate, k, ratio):
    effective_rate = 48000 if rate == 44100 else rate
    p = (effective_rate * k * ratio) >> 44
    w = 96 if rate == 44100 else (rate * 20 * ratio) >> 44
    return p, 2 * p, w


def quantize(sine32):
    t = int(f32(sine32 * 2**31))
    return max(-2**31, min(2**31 - 1, t))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    layout = unpack_from("<52I", data, 0x1C1414)
    need((layout[34] - FLASH, layout[47] - FLASH) == (FILE, END), "CP8 placement")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def of(pc):
        if TEXT <= pc <= TEXT + END - FILE - 4:
            return FILE + pc - TEXT
        if 0x002B9B20 <= pc < 0x002C8180:
            return 0x00B5A8 + pc - 0x002B9B20
        if 0x0C018000 <= pc and pc - 0x0C018000 <= len(data) - 4:
            return pc - 0x0C018000
        raise ValueError(f"Unmapped instruction {pc:#x}")

    def ins(pc, expected):
        off = of(pc)
        op = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(op and f"{op.mnemonic} {op.op_str}" == expected, f"{pc:#x} {expected}")
        return op

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(of(((pc + 4) & ~3) + ref.mem.disp) == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    # Pin instructions from setup, window emission, normal arithmetic helpers,
    # and the producer-to-consumer connection. No code or devices are run.
    checked = """
2047b0 ldrd r6, r8, [sp, #0x48]
2047ce cmp.w r8, #0x32
2047d2 beq #0x2047e0
2047d4 cmp.w r8, #0x4b
2047d8 beq #0x204802
2047da cmp.w r8, #0x64
2047de beq #0x204802
2048fc cmp.w r8, #0x32
204900 beq #0x204986
204986 movs r2, #0x60
204988 movs r1, #0x14
20498a b #0x204906
20490a movw ip, #0xac44
20492c cmp r6, ip
204940 beq #0x204a2c
204942 mul r3, r6, r1
204948 smull r1, r2, r2, r3
20494c asrs r3, r3, #0x1f
20494e rsb r2, r3, r2, asr #12
204a2c movw r6, #0xbb80
204a30 b #0x204952
204952 mul r6, r8, r6
204958 str r2, [r4, #0x28]
20495a smull r2, r3, r3, r6
20495e asrs r6, r6, #0x1f
204960 rsb r3, r6, r3, asr #12
204964 str r3, [r4, #0x24]
2049aa ldr r3, [r4, #0x24]
2049ac ldr r2, [r4, #0x28]
2049ae lsl.w r8, r3, #1
2049c2 str r2, [sp, #0x18]
2049d2 movs r1, #0x19
2049d6 mov r0, r5
2049d8 bl #0x208c70
2049de mov r7, r0
2049e6 ldrd r2, r3, [sp, #0x18]
2049f2 strd r7, ip, [sp, #0xc]
2049f6 mov r1, r8
2049fe bl #0x207040
208c70 ldr.w r0, [r0, r1, lsl #2]
208c74 bx lr
207048 mov r7, r2
207054 ldrd fp, r6, [sp, #0x70]
207064 ldrd sl, r4, [sp, #0x78]
207076 str r4, [sp, #0x18]
207088 mov sb, r1
2070a0 ldr r3, [sp, #0x18]
2070a4 str r3, [r4, #0x20]
2070a8 cmp.w sb, #3
2070ac strd sb, r7, [r4]
2070e2 str r7, [sp, #0x10]
20724c ldr r7, [sp, #0x10]
20724e cmp r7, #0
207250 ble #0x207310
207252 addw fp, pc, #0x134
207256 ldrd sl, fp, [fp]
20725e movs r6, #0
207260 vcvt.f32.s32 s19, s15
207264 vmov.f32 s18, #5.000000e-01
207270 mov r5, r6
207274 mvn r2, #0x80000000
207278 ldr r3, [r4, #0x20]
20727a adds r5, #1
20727c cmp r7, r5
20727e str r2, [r3, r6]
207280 add.w r6, r6, #4
207284 beq #0x207310
207286 vmov s15, r5
20728a vcvt.f32.s32 s15, s15
20728e vadd.f32 s15, s15, s18
207292 vmul.f32 s15, s15, s17
207296 vdiv.f32 s15, s15, s19
20729e bl #0x2bba1c
2072a2 vmov d0, r0, r1
2072a6 bl #0x209370
2072aa vmov r8, sb, d0
2072ae vmov r0, s0
2072b2 mov r2, sl
2072b4 mov r3, fp
2072b6 mov r1, sb
2072b8 bl #0x2bbacc
2072bc mov r3, sb
2072be mov r2, r8
2072c0 bl #0x2bbacc
2072c4 vmov d0, r0, r1
2072c8 bl #0x209370
2072cc vmov r0, r1, d0
2072d0 bl #0x2bc090
2072d8 vmul.f32 s15, s15, s16
2072e0 bl #0x2bc41c
2072e4 cmp.w r0, #-0x80000000
2072e8 sbcs r3, r1, #0
2072ec bge #0x207274
2072ee cmp.w r0, #-0x80000000
2072f2 sbcs r3, r1, #-1
2072fc ldr r3, [r4, #0x20]
2072fe add.w r5, r5, #1
207308 cmp r7, r5
20730a add.w r6, r6, #4
20730e bne #0x207286
209378 bx ip
c1b2e80 vmov r0, r1, d0
c1b2ee4 b.w #0xc1b6420
2bba1c lsls r2, r0, #1
2bbacc push {r4, r5, r6, lr}
2bbb0e umull ip, lr, r0, r2
2bc090 lsl.w r2, r1, #1
2bc0b0 cmp.w r2, #-0x80000000
2bc0b4 adc.w r0, r0, r3, lsl #2
2bc41c vmov s15, r0
2bc428 bmi #0x2bc42e
2bc42a b.w #0x2bc474
2bc42e vneg.f32 s15, s15
2bc43c rsbs r0, r0, #0
2bc486 bl #0x2bc050
2bc4a4 bl #0x2bc050
2bc072 lsr.w r0, r3, r2
2058c6 movs r2, #1
2058ca ldr.w r0, [fp, #0x180]
2058d6 bl #0x2073a0
2073c8 ldr r2, [r0, #0x20]
2073d4 str r2, [sp, #0x38]
207ac8 ldr r2, [sp, #0x38]
207ad2 ldr r3, [r3, #4]
207b0c ldr r2, [r0, #0x10]
207b12 smull r3, r2, r3, r2
207b16 ldr r6, [lr, #-0x10]
207b1c smlal r3, r2, r7, r6
207b20 lsrs r3, r3, #0x1f
207b22 orr.w r3, r3, r2, lsl #1
"""
    for line in checked.strip().splitlines():
        pc, op = line.split(" ", 1)
        ins(int(pc, 16), op)
    literal(0x00204946, "ldr r2, [pc, #0x118]", 0x03D768, 0x68DB8BAD)
    literal(0x00204956, "ldr r3, [pc, #0x108]", 0x03D768, 0x68DB8BAD)
    literal(0x00207268, "vldr s17, [pc, #0x130]", 0x0400A4, 0x3FC90FDB)
    literal(0x0020726C, "vldr s16, [pc, #0x128]", 0x0400A0, 0x4F000000)
    literal(0x00209372, "ldr r0, [pc, #8]", of(0x0020937C), 0x0C1B2E81)
    need(unpack_from("<Q", data, 0x040090)[0] == 0x3FF921FB60000000, "widened pi/2")
    pih = unpack_from("<f", data, 0x0400A4)[0]
    need(pih == unpack_from("<d", data, 0x040090)[0], "same value in both precisions")
    for rate, expected in (
        (44100, (240, 480, 96)), (48000, (240, 480, 96)),
        (96000, (480, 960, 192)), (192000, (960, 1920, 384)),
    ):
        p, n, w = setup(rate, 50, 0x68DB8BAD)
        need((p, n, w) == expected, f"sample lengths for rate parameter {rate}")
        need((w - 1) * 4 + 4 == w * 4, "window write extent")
    for i, expected in ((0, 0x3C060A92), (95, 0x3FC803C5)):
        a = f32(f32(f32(i + 0.5) * pih) / 96)
        need(word(a) == expected, f"synthetic inner angle {i}")
    for value, expected in ((0.0, 0), (0.5, 0x40000000), (1 - 2**-24, 0x7FFFFF80),
                            (1.0, 0x7FFFFFFF), (-1.0, -0x80000000)):
        need(quantize(value) == expected, f"synthetic quantizer {value}")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("CP8 window: checked lengths, ordered mixed-precision quantization and s32 overlap inputs")


if __name__ == "__main__":
    main()
