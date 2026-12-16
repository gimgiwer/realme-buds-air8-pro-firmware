#!/usr/bin/env python3
"""Verify the capacitive-sensor calibration phases and accumulation."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

OPS = """
10f450 cmp r1, #0
10f452 beq.w #0xc10f5ca
10f464 vldr s16, [pc, #0x174]
10f46c ldr r7, [pc, #0x170]
10f46e ldr r5, [pc, #0x174]
10f470 ldr r6, [pc, #0x174]
10f472 ldr.w sb, [pc, #0x17c]
10f47a strb.w r2, [sb]
10f482 add.w r5, r5, #0x30
10f486 add.w r6, r6, #4
10f48a add.w r8, r8, #0x24
10f492 ldrb r2, [r7], #1
10f496 cmp r2, #0
10f498 beq #0xc10f47a
10f49a cmp r2, #1
10f49c beq #0xc10f4da
10f49e cmp r2, #3
10f4a0 beq #0xc10f590
10f4a2 cmp r2, #2
10f4a4 beq #0xc10f534
10f4a6 cmp r2, #4
10f4a8 bne #0xc10f47e
10f4ae adds r3, #1
10f4b4 str r3, [r6]
10f4b8 bl #0xc10ea30
10f4bc ldr r3, [r6]
10f4c0 cmp r3, #9
10f4c2 ble #0xc10f47e
10f4c4 mov.w fp, #0
10f4c8 str.w fp, [r6]
10f4cc ldr.w r0, [r8, #0x10]
10f4d0 bl #0xc10ec5c
10f4d4 strb fp, [r7, #-0x1]
10f4da ldr.w fp, [r8, #0x10]
10f4de vmov.f32 s13, #1.000000e+01
10f4e6 vcvt.f32.u32 s12, s15
10f4ea vdiv.f32 s14, s12, s16
10f4ee vmov.f32 s15, #5.000000e+00
10f4f2 vmul.f32 s14, s14, s13
10f4f6 vcmpe.f32 s14, s15
10f4fa vmrs apsr_nzcv, fpscr
10f4fe ble #0xc10f5d4
10f500 vmov.f32 s15, #8.000000e+00
10f504 vcmpe.f32 s14, s15
10f508 vmrs apsr_nzcv, fpscr
10f50c bpl #0xc10f5d4
10f50e ldrh r0, [r5, #0x10]
10f510 bl #0xc10e09c
10f514 movs r2, #0
10f51a str r2, [r5, #0x1c]
10f51c vstr s14, [r5, #0x18]
10f520 vstr s0, [r5, #0x14]
10f524 bl #0xc10ec5c
10f528 movs r3, #3
10f52a movs r2, #0
10f52c strb r3, [r7, #-0x1]
10f530 str r2, [r6]
10f534 ldr.w r3, [r8, #0x10]
10f538 vmov.f32 s13, #1.000000e+01
10f540 vcvt.f32.u32 s12, s15
10f544 vdiv.f32 s14, s12, s16
10f548 vmov.f32 s15, #5.000000e+00
10f54c vmul.f32 s14, s14, s13
10f550 vcmpe.f32 s14, s15
10f554 vmrs apsr_nzcv, fpscr
10f558 ble #0xc10f5cc
10f55a vmov.f32 s15, #8.000000e+00
10f55e vcmpe.f32 s14, s15
10f562 vmrs apsr_nzcv, fpscr
10f566 bpl #0xc10f5cc
10f568 ldrh r0, [r5, #0x10]
10f56c bl #0xc10e09c
10f576 movs r3, #0
10f578 vstr s14, [r5, #0x18]
10f57c str r3, [r5, #0x1c]
10f57e vstr s0, [r5, #0x14]
10f582 bl #0xc10eb98
10f586 mov.w r3, #4
10f58a strb r3, [r7, #-0x1]
10f58e b #0xc10f47e
10f594 adds r3, #1
10f59a str r3, [r6]
10f59e bl #0xc10ea30
10f5a2 ldr r3, [r6]
10f5a6 cmp r3, #9
10f5a8 ble.w #0xc10f47e
10f5ac movs r3, #0
10f5ae str r3, [r6]
10f5b0 ldr.w r0, [r8, #0x10]
10f5b4 bl #0xc10eb98
10f5b8 movs r3, #2
10f5ba strb r3, [r7, #-0x1]
10f5ca bx lr
10f5ce ldr r0, [pc, #0x1c]
10f5d0 bl #0xc1b60c0
10f5d6 ldr r0, [pc, #0x14]
10f5d8 bl #0xc1b60c0
10f73c b.w #0xc10f450
10e0a2 vldr s0, [pc, #0x44]
10e0ae ldr r5, [pc, #0x3c]
10e0c2 lsl.w r3, r7, ip
10e0c6 tst r3, r6
10e0ca vldr s15, [lr]
10e0d4 vadd.f32 s0, s0, s15
10e0d8 cmp.w ip, #0xa
10e0dc add.w lr, lr, #4
10ea42 add.w r0, r4, #0xc
10ea4a bl #0xc09fa14
10ea52 cmp r5, #3
10ea56 ubfx r0, r3, #0, #0xa
10ea5a beq #0xc10eae8
10ea5c cmp r5, #4
10ea5e itt eq
10ea60 add.w r6, r6, r6, lsl #1
10ea64 adds r7, r6, #2
10ea66 bl #0xc10e09c
10ea6a add.w r0, r4, r4, lsl #3
10ea6e add.w r0, r8, r0, lsl #2
10ea72 vldr s14, [r0, #0x10]
10ea76 vldr s12, [pc, #0x78]
10ea7a vcvt.f32.u32 s14, s14
10ea7e vmov.f32 s13, #1.000000e+01
10ea82 vdiv.f32 s15, s14, s12
10ea86 vmul.f32 s15, s15, s13
10ea8e ldr r1, [pc, #0x64]
10ea90 smlabb r3, r3, r4, r0
10ea94 add.w r2, r1, r7, lsl #4
10ea98 vstr s0, [r2, #4]
10ea9c vstr s15, [r2, #8]
10eaa0 add.w r1, r1, r3, lsl #4
10eaa4 vldr s14, [r1, #4]
10eaa8 vadd.f32 s0, s0, s15
10eaac vldr s15, [r1, #8]
10eab0 vadd.f32 s15, s14, s15
10eab4 vsub.f32 s15, s15, s0
10eab8 vmul.f32 s15, s15, s12
10eabc vdiv.f32 s14, s15, s13
10eac0 vcvt.s32.f32 s14, s14
10eac8 ldr r0, [pc, #0x2c]
10eaca ldr r3, [r2, #0xc]
10eacc ldr.w r0, [r0, r4, lsl #2]
10ead0 add r1, r3
10ead2 cmp r0, #9
10ead6 it gt
10ead8 sdiv r3, r1, r0
10eadc str r1, [r2, #0xc]
10eade it gt
10eae0 str r3, [r2, #0xc]
10eae8 add.w r7, r6, r6, lsl #1
10eaec b #0xc10ea66
"""


def check(value, label):
    if not value:
        raise ValueError(f"Evidence mismatch: {label}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        suffix, mnemonic, operands = line.split(maxsplit=2)
        addr = 0x0C000000 + int(suffix, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, count=1), None)
        check(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for p, words in (
        (0x0F75DC, (0x497FFFF0, 0x200CD9DC, 0x20102F78, 0x20103104, 0x2C1C19E4, 0x201030FA)),
        (0x0F6AF0, (0x497FFFF0, 0x20102F78, 0x20103104)),
        (0x0F60E8, (0, 0x2C21F46C)),
    ):
        check(unpack_from(f"<{len(words)}I", data, p) == words, f"literal pool {p:#x}")
    coeffs = (0.14, 0.28, 0.56, 1.12, 1.12, 2.24, 4.48, 8.96, 17.92, 24.64)
    check(data[0x20746C:0x207494] == pack("<10f", *coeffs), "ten coefficient words")
    diagnostic = b"sdm initial val:%d too small or too big, exit calib_baseline_position !!!\0"
    start = 0x2C1C19E4 - 0x2C018000
    check(data[start:start+len(diagnostic)] == diagnostic, "rejection diagnostic")

    scale = unpack_from("<f", data, 0x0F75DC)[0]
    for n, wanted in ((524287, False), (524288, True), (838859, True), (838860, False)):
        x = f32(f32(f32(n)/scale)*10.0)
        check((5.0 < x < 8.0) == wanted, f"binary32 acceptance at {n}")
    print("Capsensor calibration transitions, ordered accumulation and 84 data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
