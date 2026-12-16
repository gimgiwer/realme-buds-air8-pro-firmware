#!/usr/bin/env python3
"""Check normal voice process order and the local XIP output adapter."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
CP, CP_FILE = 0x00200B80, 0x01DCA8


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def to_s16(x):
    y = f32(x * 32767)
    t = int(f32(y + (0.5 if y > 0 else -0.5)))
    return max(-32768, min(32767, t))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def fileoff(pc):
        if CP <= pc < 0x0020E290:
            return CP_FILE + pc - CP
        if XIP <= pc and pc - XIP <= len(data) - 4:
            return pc - XIP
        raise ValueError(f"Unmapped instruction {pc:#x}")

    def ins(pc, expected):
        off = fileoff(pc)
        op = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(op and f"{op.mnemonic} {op.op_str}" == expected, f"{pc:#x} {expected}")
        return op

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(fileoff(((pc + 4) & ~3) + ref.mem.disp) == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    # CP instructions below are cross-witnesses for this XIP analysis, not new annotations.
    literal(0x002077DA, "ldr r2, [pc, #0x140]", 0x024A44, 0x2C21F0B8)
    literal(0x002077DC, "ldr r0, [pc, #0x140]", 0x024A48, 0x2C21EE48)
    literal(0x0020E212, "ldr r0, [pc, #8]", fileoff(0x0020E21C), 0x0C1079ED)
    literal(0x0020E232, "ldr r0, [pc, #8]", fileoff(0x0020E23C), 0x0C107EFD)
    literal(0x0C107D4E, "ldr.w r8, [pc, #0x190]", 0x0EFEE0, 0x2C21ECD8)
    literal(0x0C107F12, "vldr s16, [pc, #0x98]", 0x0EFFAC, 0x46FFFE00)
    literal(0x0C107F16, "ldr r5, [pc, #0x98]", 0x0EFFB0, 0xFFFF8000)
    need(unpack_from("<2I", data, 0x206CD8) == (0x0C108139, 0x0C1080A5), "input instance methods")
    head, unused, ni, no, final = unpack_from("<I4H", data, 0x2070B8)
    need((head, unused, ni, no, final) == (0x2C21F0C4, 0, 5, 1, 0), "XIP boundary header")
    ordered_keys = (0x0001, 0x0002, 0x0000, 0x0101, 0x0200)
    ingress = [unpack_from("<5H", data, head - FLASH + 10 * i) for i in range(ni)]
    need(ingress == [(0, key, 0, 0x0200, 0) for key in ordered_keys], "five ingress rows in order")
    need(unpack_from("<5H", data, head - FLASH + 10 * ni) == (1, 0x1400, 0, 0x0403, 1),
         "single egress row")
    methods = []
    for p in range(0x206E48, 0x206F08, 24):
        vp, mid = unpack_from("<2I", data, p)
        callback = unpack_from("<I", data, vp - FLASH + 4)[0] if vp else None
        methods.append((mid, callback))
    need(methods == [
        (0x010C00, 0x0C107229), (0x000300, 0x0C105915), (0x010000, 0x0C108635),
        (0x020000, 0x0C106995), (0x000100, None), (0x010010, 0x0C108771),
        (0x010B00, 0x0C107005), (0x010800, 0x0C105311),
    ], "ordered XIP methods/placeholder")

    checked = """
2076d4 ldr r0, [r4]
2076d6 ldr r1, [r4, #4]
2076d8 ldr r2, [r4, #8]
2076da ldr r3, [r4, #0xc]
2076de stm r4!, {r0, r1, r2, r3}
2076e8 str r6, [sp, #0x14]
2076ea bl #0x207be8
2077e4 strd r1, r2, [sp, #8]
2077f0 movs r4, #8
2077f6 str r4, [sp, #0x14]
207c02 ldrh.w r0, [r7, #0xac]
207c12 ldr.w r3, [r7, #0xb4]
207c24 strd r2, r5, [r3]
207c2a add.w r3, r3, #0xc
207c30 mov r0, r7
207c32 bl #0x20e210
207c36 ldr.w r3, [r7, #0xa4]
207c44 mov.w sl, #0
207c4a b #0x207c66
207c4c ldr r3, [r0]
207c4e mov r1, r6
207c50 ldr r3, [r3, #4]
207c52 blx r3
207c54 cmp r0, #0
207c56 bne.w #0x207d98
207c5a ldr.w r3, [sb, #0xa4]
207c5e add.w sl, sl, #1
207c62 cmp r3, sl
207c64 bls #0x207d5e
207c66 ldr.w r3, [sb, #0xa8]
207c6a ldr.w r7, [r3, sl, lsl #2]
207c6e ldrd r0, r6, [r7, #4]
207c72 cmp r0, #0
207c74 bne #0x207c4c
207d8a mov r0, r7
207d8c bl #0x20e230
20e218 bx ip
20e238 bx ip
c107bb0 ldr r3, [r5, #0xc]
c107bb2 str r3, [sp, #8]
c107c72 add.w r8, sb, sb, lsl #1
c107c7c lsl.w r8, r8, #3
c107c84 str.w sb, [r4, #0xa4]
c107c90 str.w r0, [r4, #0x84]
c107c96 bl #0xc1b6510
c107d24 ldr r1, [sp, #8]
c107d30 bl #0xc1076dc
c107762 ldrh r1, [r5, #6]
c107784 str.w r0, [r4, #0xb0]
c1077b6 str.w r0, [r2, r8, lsl #2]
c107868 ldrh r1, [r5, #8]
c10787a str.w r0, [r4, #0xbc]
c1078e2 str r2, [sb, #4]!
c107e58 bl #0xc107a44
c107a58 lsls r1, r4, #2
c107a60 str.w r0, [r6, #0xa8]
c107a6a movs r5, #0
c107a78 add.w sl, r3, r5, lsl #2
c107a80 ldrd r1, r3, [fp]
c107a84 lsrs r2, r3, #4
c107a86 cmp r2, #0x10
c107a8a str r3, [r0]
c107a8c beq #0xc107b48
c107a96 blx r3
c107a98 str r0, [r4, #4]
c107ac0 str r0, [r4, #8]
c107b22 str.w r4, [sl]
c107b2c adds r5, #1
c107b30 add.w fp, fp, #0x18
c107b34 bne #0xc107a6e
c107b4a str r3, [r0, #4]
c107d60 str.w r8, [r4, #0x8c]
c107dcc ldr.w r3, [r8]
c107dd0 str.w r0, [r4, #0x88]
c107ddc blx r3
c107de2 str.w r0, [sb, #4]
c107e0a str.w r0, [r8, #8]
c107e10 bfi r2, r3, #0, #0x10
c107e14 bfi r2, r3, #0x10, #0x10
c107e18 str r2, [r1, #0xc]
c107e26 movs r2, #8
c107e28 movs r1, #0x18
c107e2c bl #0xc106bf8
c107e3c str.w r0, [r6, r5, lsl #2]
c107e4c str.w r1, [r6, r2, lsl #2]
c1079ec ldr.w r3, [r0, #0x88]
c1079f4 ldrh.w r8, [r3, #0xc]
c1079f8 ldr.w r5, [r0, #0xb4]
c1079fc ldr r1, [r3, #8]
c107a08 add.w r6, r1, r8, lsl #2
c107a0e ldr r0, [r7, #4]!
c107a14 movs r2, #0xc
c107a16 adds r0, #8
c107a18 bl #0xc1b6510
c107a1c ldr.w r3, [sb, #0xb0]
c107a20 ldr.w r3, [r3, r4, lsl #2]
c107a24 str r3, [r6], #4
c107a2c add.w r5, r5, #0xc
c107a30 bne #0xc107a0e
c107a36 ldr r1, [r3, #8]
c107a38 ldr r0, [r3, #4]
c107a3a ldr r3, [r0]
c107a40 ldr r3, [r3, #4]
c107a42 bx r3
c107f00 ldrh.w ip, [r0, #0xb8]
c107f04 ldr.w r4, [r0, #0xc0]
c107f10 beq #0xc107f94
c107f1c movw r6, #0x403
c107f20 ldr.w r3, [r8, #0xbc]
c107f24 ldrh r2, [r4, #8]
c107f26 ldr.w r3, [r3, r7, lsl #2]
c107f2a ldrh r1, [r3, #0x10]
c107f2c cmp r2, r1
c107f2e beq #0xc107f9c
c107f30 cmp.w r2, #0x200
c107f34 bne #0xc107f94
c107f36 cmp r1, r6
c107f38 bne #0xc107f94
c107f3a ldrd r1, r0, [r4]
c107f3e ldr r2, [r3, #8]
c107f40 cbz r0, #0xc107f8a
c107f44 add.w r0, r2, r0, lsl #2
c107f48 vmov.f32 s14, #5.000000e-01
c107f4c movw ip, #0x7fff
c107f50 vldmia r2!, {s15}
c107f54 vmul.f32 s15, s15, s16
c107f58 vcmpe.f32 s15, #0
c107f60 ite gt
c107f6a vcvt.s32.f32 s15, s15
c107f72 cmp r3, r5
c107f74 it lt
c107f78 cmp r3, ip
c107f7a it ge
c107f80 strh r3, [r1, #2]!
c107f84 bne #0xc107f50
c107f8e add.w r4, r4, #0xc
c107f92 bgt #0xc107f20
c107f9c add.w r1, r3, #8
c107fa2 bl #0xc106d7c
"""
    for line in checked.strip().splitlines():
        pc, op = line.split(" ", 1)
        ins(int(pc, 16), op)
    for pc, expected in (
        (0x0C107F60, ("ite gt", "vaddgt.f32 s15, s15, s14", "vsuble.f32 s15, s15, s14")),
        (0x0C107F74, ("it lt", "movlt r3, r5")),
        (0x0C107F7A, ("it ge", "movge r3, ip")),
    ):
        off = fileoff(pc)
        ops = tuple(f"{op.mnemonic} {op.op_str}" for op in cs.disasm(data[off:off + 12], pc,
                                                                      count=len(expected)))
        need(ops == expected, f"conditional operands {pc:#x}")
    need([to_s16(x) for x in (0.0, 0.5, -0.5, 1.0, -1.0, 1.25, -1.25)] ==
         [0, 16384, -16384, 32767, -32767, 32767, -32768], "synthetic narrowing and clipping")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("XIP voice process: input preparation, eight dispatch positions and output arithmetic passed")


if __name__ == "__main__":
    main()
