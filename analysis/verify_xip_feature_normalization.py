#!/usr/bin/env python3
"""Verify the nominal XIP FEATNORM descriptor, arithmetic, and output handoff."""
from argparse import ArgumentParser
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000

OPS = """
0c108ddc ldm.w r7, {r0, r1, r2}
0c108de8 stm.w r3, {r0, r1, r2}
0c108df0 cmp r4, #0x12
0c10a47c push {r4, r5, lr}
0c10a488 str r3, [r1, #0x44]
0c10a48c cmp.w r1, #0x200
0c10a490 beq #0xc10a49a
0c10a492 movw r3, #0x403
0c10a498 bne #0xc10a4e8
0c10a49a ldrh r3, [r4, #0x12]
0c10a49e add.w r3, r3, r3, lsl #2
0c10a4a8 cmp.w r3, #0x200
0c10a4ac bne #0xc10a4de
0c10a4ba ldr r5, [r5, #0x1c]
0c10a4c8 ldrh r1, [r5]
0c10a4ca movs r2, #0x10
0c10a4ce lsls r1, r1, #2
0c10a4d0 bl #0xc106ba0
0c10a4d6 str r3, [r4, #0x24]
0c10a4d8 movs r0, #0
0c10a4dc pop {r4, r5, pc}
0c10a4e6 b #0xc10a4da
0c10a4ee b #0xc10a4e4
0c10a0c0 ldrh r3, [r0, #0x12]
0c10a0c2 ldr r1, [r0, #0x18]
0c10a0c8 subs r3, #1
0c10a0ca add.w r3, r3, r3, lsl #2
0c10a0d0 ldr.w lr, [r0, #0x20]
0c10a0d4 ldr r4, [r1]
0c10a0da ldr r2, [r4, #0x1c]
0c10a0dc ldrh r7, [r4, #0xc]
0c10a0de ldrsh.w sl, [r2]
0c10a0e6 ldrsh.w r2, [r2, #2]
0c10a0ee ldrd ip, r5, [r0, #4]
0c10a0fa add r5, ip
0c10a0fc ldrh.w ip, [r3, #0xc]
0c10a100 ldr r0, [r3, #4]
0c10a102 ldrsh.w r3, [r3, #0x10]
0c10a108 lsr.w ip, ip, #8
0c10a10c mla r0, ip, r5, r0
0c10a114 ldr r0, [r6, #0x1c]
0c10a126 ldrsh.w r3, [r4, #0x10]
0c10a12a ldrsh.w ip, [r0, #0x10]
0c10a140 cmp.w r7, #0x200
0c10a144 beq #0xc10a18a
0c10a14c beq.w #0xc10a33c
0c10a150 movs r0, #0
0c10a158 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c10a18a ldr r0, [r0, #4]
0c10a18e rsb.w r3, r3, #0xf
0c10a192 lsls r3, r3, #1
0c10a196 lsl.w r3, r0, r3
0c10a19e ldrd r3, r1, [r1, #4]
0c10a1a2 vldr s14, [lr, #4]
0c10a1ae vmul.f32 s15, s15, s14
0c10a1b2 add.w r3, r4, r3, lsl #1
0c10a1b8 vcvt.s32.f32 s15, s15
0c10a1c0 lsl.w r1, r0, r5
0c10a1f2 vcvt.f32.s32 s16, s14
0c10a1f8 vcvt.f32.s32 s17, s15
0c10a202 lsl.w r8, sl, r0
0c10a21e movs r0, #0
0c10a220 movs r1, #0
0c10a222 ldrsh r3, [r2, #2]!
0c10a228 smlalbb r0, r1, r3, r3
0c10a22c bne #0xc10a222
0c10a22e bl #0xc1b5dc0
0c10a236 vdiv.f32 s0, s15, s16
0c10a23a vadd.f32 s0, s0, s17
0c10a23e bl #0xc1b6630
0c10a244 rsb.w r2, r3, #0xf
0c10a24e lsl.w r2, r3, r2
0c10a252 vdiv.f32 s11, s15, s0
0c10a25a ldr.w r2, [fp, #0x24]
0c10a262 cmp r6, #0
0c10a264 beq #0xc10a304
0c10a278 ldrsh r3, [r0, #2]!
0c10a286 vdiv.f32 s12, s15, s13
0c10a28a ldrsh r3, [sl, #2]!
0c10a28e vldr s15, [r1]
0c10a292 vcvt.f32.s32 s15, s15
0c10a296 vdiv.f32 s14, s15, s10
0c10a2a2 vmul.f32 s15, s15, s11
0c10a2a6 vfma.f32 s14, s15, s12
0c10a2aa vstmia r2!, {s14}
0c10a30e ldrsh r3, [r1, #2]!
0c10a31a ldrsh r3, [sl, #2]!
0c10a31e vdiv.f32 s14, s15, s13
0c10a32a vmul.f32 s15, s15, s11
0c10a32e vmul.f32 s15, s14, s15
0c10a332 vstmia r2!, {s15}
0c10a2ca ldrh r3, [r3, #0xc]
0c10a2cc strh.w r3, [sp, #0x40]
0c10a2d2 strh.w r3, [sp, #0x42]
0c10a2d8 str r4, [sp, #0x3c]
0c10a2dc str r3, [sp, #0x38]
0c10a2de ldr.w r3, [fp, #0x40]
0c10a2e2 blx r3
0c10a2ea add r5, r8
0c10a2ec add sb, r8
0c10a33c ldr r3, [r0, #4]
0c10a340 ldrd r3, r1, [r1, #4]
0c10a346 vldr s19, [lr, #4]
0c10a34e add.w lr, r4, r3, lsl #2
0c10a37c vcvt.f32.s32 s16, s15
0c10a398 ldr r3, [sp, #0x24]
0c10a3a2 lsl.w sb, r7, #2
0c10a3a8 vldmia r3!, {s15}
0c10a3ae vfma.f32 s14, s15, s15
0c10a3b2 bne #0xc10a3a8
0c10a3b4 vdiv.f32 s0, s14, s16
0c10a3b8 vadd.f32 s0, s0, s19
0c10a3bc bl #0xc1b6630
0c10a3c2 ldr.w r3, [sl, #0x24]
0c10a3c6 vdiv.f32 s12, s17, s0
0c10a3cc beq #0xc10a454
0c10a3d2 add.w r1, r2, sb
0c10a3d6 vldmia fp!, {s14}
0c10a3da vldmia r0!, {s15}
0c10a3de vldmia r1!, {s13}
0c10a3e2 vmul.f32 s14, s14, s12
0c10a3e8 vfma.f32 s15, s14, s13
0c10a3ec vstmia r3!, {s15}
0c10a40a ldrh r3, [r3, #0xc]
0c10a40c strh.w r3, [sp, #0x40]
0c10a412 strh.w r3, [sp, #0x42]
0c10a418 str r6, [sp, #0x3c]
0c10a41e str r3, [sp, #0x38]
0c10a420 ldr.w r3, [sl, #0x40]
0c10a424 blx r3
0c10a428 add r4, r3
0c10a432 add r7, r6
0c10a45e vldmia fp!, {s15}
0c10a462 vldmia r1!, {s14}
0c10a466 vmul.f32 s15, s12, s15
0c10a46a vmul.f32 s15, s15, s14
0c10a46e vstmia r3!, {s15}
0c10a476 b #0xc10a3f2
0c1b5dc4 mov ip, r0
0c1b5dc8 bx ip
0c1b6634 mov ip, r0
0c1b6638 bx ip
002081e6 vsqrt.f32 s0, s15
002bc2d8 ands r3, r1, #0x80000000
002bc326 bic r0, r0, #1
"""


def need(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(d: bytes) -> None:
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        if XIP <= addr:
            return addr - XIP
        if 0x002B9B20 <= addr < 0x002B9B20 + 0x019B88 - 0x00B5A8:
            return 0x00B5A8 + addr - 0x002B9B20
        if 0x00200B80 <= addr < 0x00200B80 + 0x02B3B8 - 0x01DCA8:
            return 0x01DCA8 + addr - 0x00200B80
        raise ValueError(f"Unmapped instruction address {addr:#x}")

    def ins(pc: int):
        p = off(pc)
        i = next(md.disasm(d[p:p + 4], pc, count=1), None)
        need(i is not None, f"{pc:#x} instruction")
        return i

    for line in OPS.strip().splitlines():
        raw, expected = line.split(maxsplit=1)
        i = ins(int(raw, 16))
        need(f"{i.mnemonic} {i.op_str}" == expected, line)

    need(unpack_from("<I", d, 0x242DF0)[0] == FLASH + 0x207364, "register-all pointer index 16")
    need(unpack_from("<3I", d, 0x207364) == (0x0200, 0x0C10A47D, 0x2C1BA750), "FEATNORM descriptor")
    need(FLASH + 0x207364 not in unpack_from("<4I", d, 0x24252C), "separate four-descriptor list")

    for pc, register, p, word in (
        (0x0C10A1D8, "s19", 0x0F2478, 0),
        (0x0C10A380, "s18", 0x0F2478, 0),
        (0x0C10A39A, "s14", 0x0F2478, 0),
        (0x0C10A480, "r3", 0x0F24F0, 0x0C10A0C1),
        (0x0C10A4DE, "r0", 0x0F24F4, 0x2C1BA720),
        (0x0C10A4E4, "r0", 0x0F24F8, 0x80000008),
        (0x0C10A4E8, "r0", 0x0F24FC, 0x2C1BA708),
        (0x0C1B5DC2, "r0", 0x19DDCC, 0x002BC2D1),
        (0x0C1B6632, "r0", 0x19E63C, 0x002081D9),
    ):
        i = ins(pc)
        dest, ptr = i.operands
        need(i.mnemonic in ("ldr", "vldr") and i.reg_name(dest.reg) == register
             and ptr.type == ARM_OP_MEM and ptr.mem.base == ARM_REG_PC
             and ((pc + 4) & ~3) + ptr.mem.disp - XIP == p
             and unpack_from("<I", d, p)[0] == word, f"literal at {pc:#x}")

    for p, label in ((0x1A2708, b"invalid input dtype %d\n\0"),
                     (0x1A2720, b"featnorm layer output data type is not int16!\n\0"),
                     (0x1A2750, b"FEATNORM\0")):
        need(d[p:p + len(label)] == label, f"exact string at {p:#x}")

    # The synthetic dyadic cases model nominal binary32 steps, not firmware.
    def f32(x: float) -> float:
        return unpack("<f", pack("<f", x))[0]

    def word(x: float) -> int:
        return unpack("<I", pack("<f", x))[0]

    for row, multiplier, expected in (((3, 4), (2, 1), (0x40200000, 0)),
                                      ((0, -5), (8, 2), (0x3F800000, 0xC0600000))):
        inv = f32(1 / f32(sqrt(f32(sum(v*v for v in row) / 2 + 3.5))))
        result = tuple(word(f32(f32(x * inv) * s + bias))
                       for x, s, bias in zip(row, multiplier, (1, -1)))
        need(result == expected, "float row normalization and shared addend")

    i16_row, multiplier_i16, bias_i32 = (1, 5), (3, 2), (-3, 4)
    epsilon_i32 = int(f32(0.9375 * (1 << (2 * (15 - 14)))))
    need(epsilon_i32 == 3, "epsilon conversion truncates 3.75 toward zero")
    inv = f32(1 / f32(sqrt(f32(f32(float(sum(v*v for v in i16_row)) / 2) + float(epsilon_i32)))))
    result = tuple(word(f32(f32(x * inv) * f32(s / 2) + f32(bias / 4)))
                   for x, s, bias in zip(i16_row, multiplier_i16, bias_i32))
    need(result == (0xBEC00000, 0x40100000), "halfword row, integer epsilon and scaled addend")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: FEATNORM registration, float and signed row reductions, and scratch output handoff")


if __name__ == "__main__":
    main()
