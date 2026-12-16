#!/usr/bin/env python3
"""Check the compiled FC constructor, packed CP0 dot products and finite examples."""

import argparse
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import error, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
CP, CP_FILE = 0x00200B80, 0x01DCA8
DATA = (
    (0x0F1EFC, 0x0F1F0C), (0x0F20B8, 0x0F20C0), (0x19D89C, 0x19D8A0),
    (0x1A26E8, 0x1A2701), (0x20734C, 0x207357),
)
BLOCKS = (
    (0x0C109E9C, 0x0C109EFC), (0x0C109F0C, 0x0C10A0B6),
    (0x00200ECC, 0x00200F70), (0x0020137C, 0x002014BC), (0x0020135C, 0x0020136A),
)
OPS = """
0c109e9e ldr r3, [r1, #0x20]
0c109ea2 ldrh r5, [r3, #2]
0c109ea4 ldrh r3, [r3, #4]
0c109eae str r2, [r1, #0x44]
0c109eb0 mul r5, r3, r5
0c109ec8 movs r2, #0x10
0c109eca lsls r1, r5, #2
0c109ece bl #0xc106ba0
0c109ed2 ldr r3, [r4, #0x1c]
0c109ed4 str r0, [r4, #0x28]
0c109ed6 ldrh r3, [r3, #0x14]
0c109ed8 sub.w r1, r3, #0x100
0c109edc movs r2, #0
0c109ede cmp.w r1, #0x100
0c109ee2 str r2, [r4, #0x24]
0c109ee4 it ls
0c109ee6 movls r0, r2
0c109ee8 bhi #0xc109eee
0c109eec pop {r4, r5, pc}
0c109ef4 bl #0xc1b54b0
0c109efa b #0xc109eea
0c109f0c ldrh r3, [r0, #0x12]
0c109f0e ldr.w ip, [r0, #0x18]
0c109f12 subs r3, #1
0c109f18 add.w r3, r3, r3, lsl #2
0c109f1c ldr.w lr, [ip]
0c109f20 ldr.w r3, [ip, r3, lsl #2]
0c109f24 ldr r7, [r0, #0x1c]
0c109f26 ldr r5, [r0, #0x20]
0c109f28 ldrh r6, [r3, #0xc]
0c109f2a ldrsh.w r3, [lr, #0x10]
0c109f2e ldrsh.w r2, [r7, #0x10]
0c109f32 ldrh.w r8, [r7, #0xc]
0c109f36 ldr r1, [r7, #4]
0c109f3a ldrd r0, ip, [ip, #4]
0c109f40 rsb.w r3, r3, #0x1e
0c109f44 add ip, r0
0c109f46 subs r3, r3, r2
0c109f48 ldrh.w r0, [lr, #0xc]
0c109f4c ldr r2, [r7, #0x24]
0c109f4e ldr.w lr, [lr, #4]
0c109f52 str.w r8, [sp, #0x10]
0c109f56 ldrh r7, [r7, #0x14]
0c109f58 str r7, [sp, #0xc]
0c109f5a ldrh r7, [r5, #4]
0c109f5c str r7, [sp, #8]
0c109f5e movs r7, #1
0c109f60 lsl.w r3, r7, r3
0c109f64 vmov s0, r3
0c109f68 ldrh r3, [r5, #2]
0c109f6a str r3, [sp, #4]
0c109f6c ldrh r3, [r5]
0c109f6e str r3, [sp]
0c109f70 vcvt.f32.u32 s0, s0
0c109f74 vmov.f32 s15, #1.000000e+00
0c109f78 lsrs r0, r0, #8
0c109f7a vdiv.f32 s0, s15, s0
0c109f7e ldr r3, [r4, #0x28]
0c109f80 mla r0, r0, ip, lr
0c109f84 bl #0xc1b5890
0c109f88 ldrh r1, [r4, #0xe]
0c109f8a cbnz r1, #0xc109fd0
0c109f8c cmp.w r6, #0x200
0c109f90 beq #0xc10a052
0c109f92 movw r3, #0x403
0c109f96 cmp r6, r3
0c109f98 bne.w #0xc10a0aa
0c109fae ldrd r3, r2, [r2, #4]
0c109fb2 ldrh r1, [r0, #0xc]
0c109fb4 ldr r0, [r0, #4]
0c109fb6 add r3, r2
0c109fb8 ldrh r2, [r5, #2]
0c109fba lsrs r1, r1, #8
0c109fbc mla r0, r1, r3, r0
0c109fc0 lsls r2, r2, #2
0c109fc2 ldr r1, [r4, #0x28]
0c109fc4 bl #0xc1b6510
0c109fc8 movs r0, #0
0c109fcc pop.w {r4, r5, r6, r7, r8, pc}
0c10a056 ldr r0, [r4, #0x28]
0c10a058 ldrh r2, [r5, #2]
0c10a068 ldrsh.w r1, [r4, #0x10]
0c10a06c rsb.w r1, r1, #0xf
0c10a070 lsl.w r1, r7, r1
0c10a074 vmov s0, r1
0c10a078 ldrd r1, r3, [r3, #4]
0c10a07c add r3, r1
0c10a07e ldrh r1, [r4, #0xc]
0c10a080 ldr r4, [r4, #4]
0c10a082 lsrs r1, r1, #8
0c10a084 vcvt.f32.s32 s0, s0
0c10a088 mla r1, r1, r3, r4
0c10a08c bl #0xc1b6550
0c10a090 b #0xc109fc8
0c10a0ae bl #0xc1b54b0
0c10a0b4 b #0xc109fca
00200ecc push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
00200ed0 sub sp, #0x6c
00200ed8 mov fp, r2
00200edc ldrh.w r2, [sp, #0xa0]
00200ee0 ldr r5, [sp, #0x90]
00200ee2 ldrd r1, r4, [sp, #0x94]
00200ee6 cmp.w r2, #0x200
00200eea str r4, [sp, #0x54]
00200eec ldrh.w r4, [sp, #0x9c]
00200ef0 bne.w #0x20135c
00200ef4 movw r2, #0x10d
00200ef8 cmp r4, r2
00200efa bne #0x200f60
00200efc adds r2, r5, #3
00200f02 asr.w sb, r2, #2
00200f06 ldr r2, [sp, #0x54]
00200f08 cmp r2, #1
00200f0a beq.w #0x20137c
00200f6c b.w #0x2b2a70
0020137c cmp r1, #0
00201384 asrs r2, r2, #2
00201386 subs r5, r2, #1
0020138a beq.w #0x2014d6
0020138e adds r0, #0x10
0020139e lsl.w r2, sb, #5
002013a2 add.w r8, fp, #0x10
002013b0 mov r3, r6
002013b4 cmp r7, #0
002013bc strd r7, r8, [sp, #4]
002013c0 add.w ip, r3, #8
002013c4 add.w r1, sb, #0x20
002013c8 mov lr, r7
002013ca mov r0, r2
002013cc mov r6, r2
002013ce mov r5, r2
002013d0 mov r8, r3
002013d2 ldrd r3, r4, [ip, #-0x8]
002013d6 ldr r7, [r1, #-0x20]
002013da smuad r7, r3, r7
002013de qadd r7, r7, r5
002013e2 ldr r5, [r1, #-0x1c]
002013e6 smuad r5, r4, r5
002013ea qadd r5, r5, r7
002013ee ldr r7, [r1, #-0x18]
002013f2 smuad r7, r3, r7
002013f6 qadd r7, r7, r6
002013fa ldr r6, [r1, #-0x14]
002013fe smuad r6, r4, r6
00201402 qadd r6, r6, r7
00201406 ldr r7, [r1, #-0x10]
0020140a smuad r7, r3, r7
0020140e qadd r7, r7, r0
00201412 ldr r0, [r1, #-0xc]
00201416 smuad r0, r4, r0
0020141a qadd r0, r0, r7
0020141e ldr r7, [r1, #-0x8]
00201422 smuad r3, r3, r7
00201426 qadd r3, r3, r2
0020142a ldr r2, [r1, #-0x4]
0020142e smuad r4, r4, r2
00201432 subs.w lr, lr, #1
00201436 add.w ip, ip, #8
0020143a add.w r1, r1, #0x20
0020143e qadd r2, r4, r3
00201442 bne #0x2013d2
00201448 vcvt.f32.s32 s13, s15
00201450 vcvt.f32.s32 s12, s15
00201458 vcvt.f32.s32 s14, s15
00201466 vcvt.f32.s32 s15, s15
0020146e add sb, r2
00201470 vldr s8, [r8, #-0xc]
00201474 vldr s9, [r8, #-0x10]
00201478 vldr s10, [r8, #-8]
0020147c vldr s11, [r8, #-4]
00201480 vfma.f32 s8, s0, s12
00201490 vfma.f32 s12, s0, s13
0020149c vfma.f32 s13, s0, s14
002014a4 vfma.f32 s14, s0, s15
002014a8 vstr s8, [sl, #-0x1c]
002014ac vstr s12, [sl, #-0x20]
002014b0 vstr s13, [sl, #-0x18]
002014b4 vstr s14, [sl, #-0x14]
002014b8 bne.w #0x2013b4
00201366 b.w #0x2b2a70
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def synthetic():
    def rn(q):
        y = float(q)
        require(Fraction(y) == q, "synthetic intermediate representable in binary64")
        return Fraction(unpack("<f", pack("<f", y))[0])

    def add32(a, b):
        return min(0x7FFFFFFF, max(-0x80000000, a+b))

    def pairs(xs, packed):
        acc = [0]*4
        for t in range(len(xs)//4):
            x = xs[4*t:4*t+4]
            for lane in range(4):
                first = 16*t+4*lane
                c = packed[first:first+4]
                acc[lane] = add32(acc[lane], x[0]*c[0]+x[1]*c[1])
                acc[lane] = add32(acc[lane], x[2]*c[2]+x[3]*c[3])
        return acc

    x = (1, 2, -3, 4)
    packed = (1, 1, 1, 1, 0, 0, 1, 0, 2, -1, 0, 1, 0, 1, 1, 0)
    acc = pairs(x, packed)
    require(acc == [4, -3, 4, -1], "four packed output lanes")
    scale = rn(Fraction(1, 1 << (30-14-14)))
    bias = (Fraction(1, 2), Fraction(-1, 4), Fraction(0), Fraction(1, 4))
    scratch = [rn(rn(Fraction(a)) * scale + b) for a,b in zip(acc, bias, strict=True)]
    require(scratch == [Fraction(3, 2), -1, 1, 0], "float bias and fused scale")
    quant = [int(rn(y + (Fraction(1, 2) if y > 0 else Fraction(-1, 2)))) for y in scratch]
    require(quant == [2, -1, 1, 0], "finite signed output")
    sat = pairs((30000,)*6+(0,0), (30000,)*4+(0,)*12+(-30000,-30000,0,0)+(0,)*12)
    require(sat == [347483647, 0, 0, 0], "saturate after each pair, not after total sum")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", data, 0x1C1414)
    require((directory[26]-FLASH, directory[39]-FLASH) == (CP_FILE, 0x02B3B8),
            "slot-0 code mapping")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if XIP <= addr < XIP+len(data):
            return addr-XIP
        if CP <= addr < CP + 0x02B3B8 - CP_FILE:
            return CP_FILE+addr-CP
        raise ValueError(f"Unmapped witness {addr:#x}")

    def ins(pc):
        p = off(pc)
        i = next(md.disasm(data[p:p+4], pc, count=1), None)
        require(i is not None, f"instruction {pc:#x}")
        return i

    by_pc = {
        i.address: f"{i.mnemonic} {i.op_str}"
        for lo, hi in BLOCKS
        for i in md.disasm(data[off(lo):off(hi)], lo)
    }
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        require(by_pc.get(int(p, 16)) == expected, line)

    require(unpack_from("<I", data, 0x242DCC)[0] == FLASH+0x207358, "register-all entry seven")
    require(unpack_from("<3I", data, 0x207358) == (0x0006, 0x0C109E9D, 0x2C1BA704),
            "FC descriptor already mapped")
    require(FLASH+0x207358 not in unpack_from("<4I", data, 0x24252C), "distinct stock four-entry list")
    for pc, register, p, word in (
        (0x0C109EA0, "r2", 0x0F1EFC, 0x0C109F0D),
        (0x0C109EF0, "r1", 0x0F1F00, 0x2C21F34C),
        (0x0C109EF2, "r0", 0x0F1F04, 0x2C1BA608),
        (0x0C109EF8, "r0", 0x0F1F08, 0x80000008),
        (0x0C10A0AA, "r0", 0x0F20B8, 0x2C1BA6E8),
        (0x0C10A0B2, "r0", 0x0F20BC, 0x80000010),
        (0x0C1B5892, "r0", 0x19D89C, 0x00200ECD),
        (0x0C1B6512, "r0", 0x19E51C, 0x002B3015),
        (0x0C1B6552, "r0", 0x19E55C, 0x00201B45),
    ):
        i = ins(pc)
        o = i.operands[1]
        require(i.mnemonic == "ldr" and i.reg_name(i.operands[0].reg) == register
                and o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC
                and off(((pc+4)&~3) + o.mem.disp) == p
                and unpack_from("<I", data, p)[0] == word, f"literal at {pc:#x}")
    for pc, expected in ((0x0C1B5890, "push {r0}"), (0x0C1B5894, "mov ip, r0"),
                         (0x0C1B5896, "pop {r0}"), (0x0C1B5898, "bx ip")):
        i = ins(pc)
        require(f"{i.mnemonic} {i.op_str}" == expected, f"packed helper veneer at {pc:#x}")

    for p, label in ((0x1A26E8, b"invalid output dtype %x\n\0"), (0x20734C, b"op_fc_init\0")):
        require(data[p:p+len(label)] == label, f"local diagnostic at {p:#x}")

    previous_end = 0
    for first, last in DATA:
        require(previous_end <= first < last, "disjoint spans")
        previous_end = last
    require(sum(last-first for first,last in DATA) == 64, "typed-byte count")
    synthetic()
    print("OK: FC packed signed dot path, fused bias and output; 5 spans / 64 bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
