#!/usr/bin/env python3
"""Check the shared CP0 CONV1 setup, row packing and packed float output."""

import argparse
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import error, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, CP, CP_FILE = 0x2C018000, 0x00200B80, 0x01DCA8
DATA = ((0x01EA30, 0x01EA40), (0x025C84, 0x025C94), (0x025D70, 0x025D98))
BLOCKS = (
    (0x00208AE8, 0x00208B5C), (0x00208B6C, 0x00208C48), (0x00208C70, 0x00208D1C),
    (0x00208D1C, 0x00208EEC), (0x002015F0, 0x00201906),
)
OPS = """
00208aec ldr.w r8, [r0]
00208af0 ldr.w r3, [r8, #0x1c]
00208af4 ldrsh.w lr, [r8, #0x10]
00208af8 ldrh r6, [r3]
00208afa ldrh r7, [r3, #2]
00208afc cmp r1, #1
00208b06 ldrsh.w r4, [r5, #0x10]
00208b0a cmp lr, r4
00208b0c bne #0x208b4a
00208b10 cmp r1, r3
00208b14 ldr r5, [r0, #0x14]
00208b16 ldr r4, [r5, #0x1c]
00208b18 ldrh.w ip, [r4]
00208b1c ldrh r4, [r4, #2]
00208b1e cmp r7, r4
00208b20 add.w r0, r0, #0x14
00208b24 add r6, ip
00208b26 beq #0x208b06
00208b34 bl #0x2b2a70
00208b42 str r6, [r2]
00208b56 bl #0x2b2a70
00208b5a b #0x208b38
00208b70 ldr r5, [r1, #0x20]
00208b78 str r3, [r1, #0x44]
00208b82 ldrh r1, [r5, #2]
00208b84 ldrh r3, [r5, #4]
00208b86 mul r1, r3, r1
00208b8a lsls r1, r1, #2
00208b8c movs r2, #0x10
00208b90 bl #0x20e280
00208b94 ldrh r1, [r4, #0x12]
00208b96 str r0, [r4, #0x28]
00208b98 cmp r1, #2
00208b9a bhi #0x208be0
00208b9c movs r3, #0
00208b9e str r3, [r4, #0x24]
00208ba4 ldrh r3, [r3, #0xc]
00208ba6 cmp.w r3, #0x200
00208baa bne #0x208c14
00208bae ldrh r3, [r3, #0x14]
00208bb0 sub.w r2, r3, #0x100
00208bb4 cmp.w r2, #0x100
00208bb8 bhi #0x208c30
00208bba ldrh r3, [r4, #0xe]
00208bbc ldrh r5, [r4, #0x14]
00208bbe cmp r3, #7
00208bc0 beq #0x208bcc
00208bc2 cmp r5, #2
00208bc4 bne #0x208bd0
00208bc6 movs r0, #0
00208bca pop {r4, r5, pc}
00208bcc cmp r5, #3
00208bce beq #0x208bc6
00208be4 subs r1, #1
00208be6 bl #0x208ae8
00208bec ldrh r5, [r5]
00208bee ldr r3, [sp, #8]
00208bf0 cmp r5, r3
00208bf2 bne #0x208c20
00208bf8 ldrh r1, [r3, #0xc]
00208bfc ldrh r3, [r3, #2]
00208bfe lsrs r1, r1, #8
00208c00 mul r1, r3, r1
00208c06 movs r2, #0x10
00208c08 mul r1, r5, r1
00208c0c bl #0x20e280
00208c10 str r0, [r4, #0x24]
00208c12 b #0x208ba0
00208c78 ldrh.w ip, [r3]
00208c7c ldrh.w sb, [r3, #2]
00208c86 mov r8, ip
00208c96 ldr r0, [r3, #0x14]!
00208c9a ldr r0, [r0, #0x1c]
00208c9c ldrh r0, [r0]
00208ca0 add r8, r0
00208ca2 bne #0x208c96
00208ca4 cmp.w sb, #0
00208cb4 lsl.w r8, r8, #1
00208cb8 mov sl, fp
00208cba ldrd r4, r2, [r3]
00208cbe ldr r1, [r3, #8]
00208cc0 ldrh r5, [r4, #0xc]
00208cc2 ldr r4, [r4, #4]
00208cc4 add r2, r1
00208cc6 lsrs r1, r5, #8
00208cc8 mla r4, r1, r2, r4
00208cce lsl.w r7, ip, #1
00208cd8 add.w r6, r2, sl, lsl #1
00208ce2 mov r1, r7
00208ce4 mov r0, r6
00208ce6 mov r2, r4
00208cea bl #0x2b3014
00208cee cmp sb, r5
00208cf0 add r6, r8
00208cf2 add r7, r4
00208cf4 bne #0x208ce2
00208cfc add.w fp, fp, #1
00208d00 cmp r2, fp
00208d02 add sl, ip
00208d06 ldr r2, [r3, #0x14]!
00208d0a ldr r2, [r2, #0x1c]
00208d0c ldrh.w ip, [r2]
00208d10 b #0x208cba
00208d22 ldrd r0, r3, [r0, #0x18]
00208d28 ldrsh.w r2, [r3, #0x10]
00208d2c ldrsh.w r1, [r6, #0x10]
00208d30 ldr r5, [r4, #0x20]
00208d32 ldr.w r8, [r3, #4]
00208d36 ldr.w sb, [r3, #0x24]
00208d3a ldrh.w sl, [r3, #0x14]
00208d3e ldrh.w fp, [r3, #0xc]
00208d42 rsb.w r1, r1, #0x1e
00208d46 subs r1, r1, r2
00208d48 movs r2, #1
00208d4a lsls r2, r1
00208d54 ldrh r1, [r4, #0x12]
00208d56 vcvt.f32.u32 s15, s15
00208d5a vmov.f32 s14, #1.000000e+00
00208d5e cmp r1, #2
00208d60 vdiv.f32 s16, s14, s15
00208d66 bhi.w #0x208e90
00208d6a ldrd r3, r2, [r0, #4]
00208d6e add r3, r2
00208d70 ldrh r2, [r6, #0xc]
00208d72 ldr r6, [r6, #4]
00208d74 lsrs r2, r2, #8
00208d76 mla r6, r2, r3, r6
00208d7a ldrh r7, [r5, #0xc]
00208d82 cmp r7, #0
00208d84 bne #0x208e3e
00208d86 ldrh r3, [r4, #0xe]
00208d88 cmp r3, #0
00208d8a bne #0x208e3a
00208da6 lsrs r7, r7, #8
00208daa mla r3, r7, r2, r3
00208dae strd sl, fp, [sp, #0x10]
00208db2 str r1, [sp, #0xc]
00208db4 mov r0, r6
00208db6 ldrh r6, [r5, #2]
00208db8 str r6, [sp, #8]
00208dba ldrh r6, [r5]
00208dbc mul r6, ip, r6
00208dc0 str r6, [sp, #4]
00208dc2 ldrh r6, [r5, #8]
00208dc4 str r6, [sp]
00208dc6 mov r1, r8
00208dc8 vmov.f32 s0, s16
00208dcc mov r2, sb
00208dce bl #0x2015f0
00208dd2 ldrh r1, [r4, #0xe]
00208dd4 cbz r1, #0x208e2e
00208e1e ldr r5, [r4, #0x40]
00208e2c blx r5
00208e2e movs r0, #0
00208e3a ldr r3, [r4, #0x28]
00208e3c b #0x208dae
00208e56 bl #0x2b3010
00208e84 bl #0x2b3010
00208e90 ldr r2, [r4, #0x24]
00208e92 subs r1, #1
00208e94 bl #0x208c70
00208e98 ldr r6, [r4, #0x24]
00208e9a b #0x208d7a
002015f6 mov r8, r3
002015f8 ldrh.w r3, [sp, #0x7c]
002015fe cmp.w r3, #0x200
0020160e ldrh.w r2, [sp, #0x78]
00201612 bne.w #0x2018dc
00201616 movw r3, #0x10d
0020161a cmp r2, r3
0020161c bne.w #0x2017ca
00201654 vldr s7, [pc, #0x2b0]
002016b2 ldrd r3, r4, [ip, #-0x8]
002016b6 ldr r7, [r1, #-0x20]
002016ba smuad r7, r3, r7
002016be qadd r5, r7, r5
002016c2 ldr r7, [r1, #-0x1c]
002016c6 smuad r7, r4, r7
002016ca qadd r5, r7, r5
002016ce ldr r7, [r1, #-0x18]
002016d2 smuad r7, r3, r7
002016d6 qadd r6, r7, r6
002016da ldr r7, [r1, #-0x14]
002016de smuad r7, r4, r7
002016e2 qadd r6, r7, r6
002016e6 ldr r7, [r1, #-0x10]
002016ea smuad r7, r3, r7
002016ee qadd r0, r7, r0
002016f2 ldr r7, [r1, #-0xc]
002016f6 smuad r7, r4, r7
002016fa qadd r0, r7, r0
002016fe ldr r7, [r1, #-0x8]
00201702 smuad r3, r3, r7
00201706 qadd r3, r3, r2
0020170a ldr r2, [r1, #-0x4]
0020170e smuad r4, r4, r2
00201716 add.w ip, ip, #8
0020171a add.w r1, r1, #0x20
0020171e qadd r2, r4, r3
00201722 bne #0x2016b2
00201728 vcvt.f32.s32 s13, s15
00201730 vcvt.f32.s32 s12, s15
00201738 vcvt.f32.s32 s14, s15
0020174c vcvt.f32.s32 s15, s15
00201752 vldr s8, [r8, #-0xc]
00201756 vldr s9, [r8, #-0x10]
0020175a vldr s10, [r8, #-8]
0020175e vldr s11, [r8, #-4]
00201762 vfma.f32 s8, s0, s12
00201772 vfma.f32 s12, s0, s13
0020177e vfma.f32 s13, s0, s14
00201786 vfma.f32 s14, s0, s15
0020178a vstr s8, [sb, #-0x1c]
0020178e vstr s12, [sb, #-0x20]
00201792 vstr s13, [sb, #-0x18]
00201796 vstr s14, [sb, #-0x14]
002017d4 b.w #0x2b2a70
002018e8 b.w #0x2b2a70
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def synthetic():
    # Flatten the sources so the kernel-style strides are independent of Python row nesting.
    views = ((2, 2, (1, 2, 3, 4)), (1, 2, (7, 8)))
    widths = sum(w for w, _, _ in views)
    packed = [-1] * (widths * views[0][1])
    col = 0
    for width, rows, src in views:
        for i in range(rows):
            p = i*widths+col
            packed[p:p+width] = src[i*width:(i+1)*width]
        col += width
    require(packed == [1, 2, 7, 3, 4, 8], "rowwise input packing")

    acc = 0
    for pair in (12, -8):
        acc = min(0x7FFFFFFF, max(-0x80000000, acc+pair))
    scale = Fraction(1, 1 << (30-14-14))
    value = Fraction(acc)*scale + Fraction(1, 2)
    require(Fraction(float(value)) == value
            and unpack("<I", pack("<f", float(value)))[0] == 0x3FC00000, "finite scale and bias")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", data, 0x1C1414)
    require((directory[26]-FLASH, directory[39]-FLASH) == (CP_FILE, 0x02B3B8),
            "slot-0 code mapping")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if CP <= addr < CP+0x02B3B8-CP_FILE:
            return CP_FILE+addr-CP
        raise ValueError(f"Unmapped witness {addr:#x}")

    by_pc = {
        i.address: f"{i.mnemonic} {i.op_str}"
        for lo, hi in BLOCKS
        for i in md.disasm(data[off(lo):off(hi)], lo)
    }
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        require(by_pc.get(int(p, 16)) == expected, line)

    require(unpack_from("<2I", data, 0x242DB0) == (FLASH+0x207300, FLASH+0x2072F4),
            "register-all first two records")
    short = unpack_from("<4I", data, 0x24252C)
    require(FLASH+0x207300 in short and FLASH+0x2072F4 not in short, "separate stock registration")
    require(unpack_from("<3I", data, 0x207300) == (2, 0x00208B6D, 0x2C1BA678)
            and unpack_from("<3I", data, 0x2072F4) == (3, 0x00208B6D, 0x2C1BA670),
            "shared constructor, distinct descriptors")

    for pc, register, p, word in (
        (0x00201654, "s7", 0x01EA30, 0),
        (0x002017CA, "r1", 0x01EA34, 0x2001DF3C),
        (0x002017CC, "r0", 0x01EA38, 0x2001DF10),
        (0x002018DE, "r0", 0x01EA3C, 0x2001DEF0),
        (0x00208B2C, "r1", 0x025C84, 0x2C21F2D0),
        (0x00208B2E, "r0", 0x025C88, 0x2C1BA500),
        (0x00208B38, "r0", 0x025C8C, 0x80000010),
        (0x00208B50, "r0", 0x025C90, 0x2C1BA53C),
        (0x00208B6E, "r3", 0x025D70, 0x00208D1D),
        (0x00208B72, "r2", 0x025D74, 0x2C1BA578),
        (0x00208BD2, "r1", 0x025D78, 0x2C21F2E4),
        (0x00208BD4, "r0", 0x025D7C, 0x2C1BA630),
        (0x00208BDC, "r0", 0x025D80, 0x80000008),
        (0x00208C18, "r0", 0x025D84, 0x2C1BA5E8),
        (0x00208C24, "r0", 0x025D88, 0x2C1BA5A4),
        (0x00208C2C, "r0", 0x025D8C, 0x80000010),
        (0x00208C34, "r0", 0x025D90, 0x2C1BA608),
        (0x00208C40, "r0", 0x025D94, 0x2C1BA580),
    ):
        start = off(pc)
        i = next(md.disasm(data[start:start+4], pc, count=1), None)
        require(i is not None and i.mnemonic in ("ldr", "vldr"), f"literal load at {pc:#x}")
        o = i.operands[1]
        require(i.reg_name(i.operands[0].reg) == register and o.type == ARM_OP_MEM
                and o.mem.base == ARM_REG_PC and off(((pc+4)&~3) + o.mem.disp) == p
                and unpack_from("<I", data, p)[0] == word, f"literal at {pc:#x}")

    previous_end = 0
    for first, last in DATA:
        require(previous_end <= first < last, "disjoint spans")
        previous_end = last
    require(sum(last-first for first,last in DATA) == 72, "typed-byte count")
    synthetic()
    print("OK: shared CONV1 constructor, row packing, packed backend; 3 spans / 72 bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
