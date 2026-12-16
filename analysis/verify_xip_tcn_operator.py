#!/usr/bin/env python3
"""Verify the nominal TCN wrapper and four-lane fixed-point projection."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CP = 0x00200B80 - 0x01DCA8

OPS = """
0c10abfa ldr r2, [r1, #0x20]
0c10abfc ldr r3, [pc, #0x48]
0c10abfe ldrh r5, [r2, #2]
0c10ac08 str r3, [r1, #0x44]
0c10ac1e movs r2, #0x10
0c10ac20 lsls r1, r5, #2
0c10ac24 bl #0xc106ba0
0c10ac2a str r0, [r4, #0x28]
0c10ac3e bl #0xc1b54b0
0c10ac64 ldr r5, [r0, #0x20]
0c10ac66 ldrsh.w ip, [r8, #0x10]
0c10ac6a ldrsh.w r2, [r3, #0x10]
0c10ac6e ldrh.w sb, [r3, #0xc]
0c10ac72 ldr r1, [r3, #4]
0c10ac76 ldrd r7, r0, [r6, #4]
0c10ac7c rsb.w ip, ip, #0x1e
0c10ac80 add.w lr, r7, r0
0c10ac84 sub.w ip, ip, r2
0c10ac88 ldrh.w r7, [r8, #0xc]
0c10ac8c ldr r2, [r3, #0x24]
0c10ac8e ldr.w r0, [r8, #4]
0c10ac92 str.w sb, [sp, #0x14]
0c10ac96 ldrh r3, [r3, #0x14]
0c10ac98 str r3, [sp, #0x10]
0c10ac9a ldrh r3, [r5, #2]
0c10ac9c str r3, [sp, #0xc]
0c10ac9e ldrh r3, [r5]
0c10aca0 str r3, [sp, #8]
0c10aca2 ldrsh.w r3, [r5, #6]
0c10aca6 ldr r6, [r6, #0x10]
0c10aca8 mul r3, r6, r3
0c10acac str r3, [sp, #4]
0c10acae movs r3, #1
0c10acb0 lsl.w r3, r3, ip
0c10acb4 vmov s0, r3
0c10acb8 ldrh r3, [r5, #4]
0c10acba str r3, [sp]
0c10acbc vcvt.f32.u32 s0, s0
0c10acc0 vmov.f32 s15, #1.000000e+00
0c10acc4 lsrs r7, r7, #8
0c10acc6 ldr r3, [r4, #0x28]
0c10acc8 mla r0, r7, lr, r0
0c10accc vdiv.f32 s0, s15, s0
0c10acd0 bl #0xc1b55c0
0c10acd4 ldrh r3, [r4, #0x12]
0c10acd6 ldr r2, [r4, #0x18]
0c10acd8 ldrh r5, [r5, #2]
0c10acda subs r3, #1
0c10acdc movw r1, #0x403
0c10ace0 add.w r3, r3, r3, lsl #2
0c10ace4 str r1, [sp, #0x24]
0c10ace6 ldr r1, [r4, #0x28]
0c10ace8 ldr.w r0, [r2, r3, lsl #2]
0c10acec add.w r3, r2, r3, lsl #2
0c10acf0 strd r1, r5, [sp, #0x1c]
0c10acf4 ldrd r1, r3, [r3, #4]
0c10acf8 ldrh r2, [r0, #0xc]
0c10acfa add r1, r3
0c10acfc ldr r3, [r0, #4]
0c10acfe strh.w r2, [sp, #0x30]
0c10ad02 lsrs r2, r2, #8
0c10ad04 mla r3, r2, r1, r3
0c10ad08 ldrh r2, [r4, #0xe]
0c10ad0a ldrsh.w r0, [r0, #0x10]
0c10ad0e strh.w r0, [sp, #0x32]
0c10ad12 cmp r2, #7
0c10ad14 strd r3, r5, [sp, #0x28]
0c10ad18 ldr r3, [r4, #0x40]
0c10ad1a beq #0xc10ad2c
0c10ad1c movs r2, #0
0c10ad1e add r1, sp, #0x28
0c10ad20 add r0, sp, #0x1c
0c10ad22 blx r3
0c10ad24 movs r0, #0
0c10ad28 pop.w {r4, r5, r6, r7, r8, sb, pc}
0c10ad2c ldr r2, [r4, #0x1c]
0c10ad2e strh.w r5, [sp, #0x34]
0c10ad32 ldrh.w r0, [r2, #0x4c]
0c10ad36 ldrh.w r1, [r2, #0x50]
0c10ad3a ldr r2, [r2, #0x44]
0c10ad3c strh.w r0, [sp, #0x36]
0c10ad40 strh.w r1, [sp, #0x38]
0c10ad44 str r2, [sp, #0x3c]
0c10ad46 add r1, sp, #0x28
0c10ad48 add r2, sp, #0x34
0c10ad4a add r0, sp, #0x1c
0c10ad4c blx r3
0c10ad4e movs r0, #0
0c10ad52 pop.w {r4, r5, r6, r7, r8, sb, pc}
0c1b55c2 ldr r0, [pc, #8]
0c1b55c4 mov ip, r0
0c1b55c8 bx ip
0020191e mov sl, r1
00201920 mov r1, r2
00201922 ldrd r2, r5, [sp, #0x54]
00201926 str r0, [sp, #0x24]
00201928 mov r0, r3
0020192a ldr r3, [sp, #0x5c]
0020192c ldr.w fp, [sp, #0x50]
00201938 asr.w sb, r4, #2
00201942 asrs r4, r4, #2
00201946 vmov.f32 s11, s0
0020194a str r4, [sp, #0x20]
0020194e lsls r3, r2, #1
00201952 add.w r2, sb, #-1
00201956 lsl.w r2, r2, #5
00201962 adds r2, #0x20
00201968 vldr s6, [pc, #0x17c]
00201970 adds r1, #0x10
0020197c cmp r3, #0
0020197e ble.w #0x201ad6
00201982 ldr.w sl, [sp, #0x24]
00201996 add sl, r4
002019a2 vmov s15, r0
002019a6 vcvt.f32.s32 s14, s15
002019ae vcvt.f32.s32 s13, s15
002019b6 vcvt.f32.s32 s12, s15
002019be vcvt.f32.s32 s15, s15
002019c2 vldr s8, [r1, #-0xc]
002019c6 vldr s9, [r1, #-8]
002019ca vldr s10, [r1, #-4]
002019ce vldr s7, [r1, #-0x10]
002019d4 vfma.f32 s8, s11, s13
002019dc vfma.f32 s7, s11, s14
002019e0 add.w r1, r1, #0x10
002019e4 add.w r6, r6, #0x10
002019f0 vfma.f32 s13, s11, s12
002019f4 vfma.f32 s14, s11, s15
002019f8 vstr s7, [r6, #-0x20]
002019fc vstr s8, [r6, #-0x1c]
00201a00 vstr s13, [r6, #-0x18]
00201a04 vstr s14, [r6, #-0x14]
00201a08 blt #0x20197c
00201a0c pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
00201a2c add.w r6, sl, #8
00201a30 add.w r1, fp, #0x20
00201a3a ldrd r3, r0, [r6, #-0x8]
00201a3e ldr r4, [r1, #-0x20]
00201a42 smuad r4, r3, r4
00201a46 ldr r7, [r1, #-0x1c]
00201a4a qadd r4, r4, r8
00201a4e smuad r7, r0, r7
00201a52 qadd r8, r7, r4
00201a56 ldr r7, [r1, #-0x18]
00201a5a smuad r7, r3, r7
00201a5e ldr r4, [r1, #-0x14]
00201a62 qadd r7, r7, r5
00201a66 smuad r4, r0, r4
00201a6a qadd r5, r4, r7
00201a6e ldr r7, [r1, #-0x10]
00201a72 smuad r7, r3, r7
00201a76 ldr r4, [r1, #-0xc]
00201a7a qadd r7, r7, lr
00201a7e smuad r4, r0, r4
00201a82 qadd lr, r4, r7
00201a86 ldr r4, [r1, #-0x8]
00201a8a smuad r3, r3, r4
00201a8e qadd r3, r3, r2
00201a92 ldr r2, [r1, #-0x4]
00201a96 smuad r0, r0, r2
00201a9e cmp sb, ip
00201aa0 add.w r6, r6, #8
00201aa4 add.w r1, r1, #0x20
00201aa8 qadd r2, r0, r3
00201aac bgt #0x201a3a
00201aae ldr r3, [sp, #0x10]
00201aba add fp, r3
00201ac0 add sl, r3
00201ac2 bne #0x201a28
00201ad4 b #0x2019a2
00201ad6 vmov.f32 s15, s6
00201ae6 b #0x2019c2
00201aee ldrh.w ip, [sp, #0x28]
00201af6 ldrh.w lr, [sp, #0x24]
00201afa cmp.w ip, #0x200
00201b04 movw ip, #0x10d
00201b08 cmp lr, ip
00201b0a beq #0x201b1a
00201b16 b.w #0x2b2a70
00201b26 b.w #0x201918
00201b34 b.w #0x2b2a70
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def sat32(v):
    return min(max(v, -(1 << 31)), (1 << 31) - 1)


def project(x, bank, add, *, segments, hop, length, f_in, f_bank):
    """Nominal positive dimensions, exact products for the chosen test vectors."""
    group_count = (length + 3) // 4
    scale = f32(1 / (1 << (30 - f_in - f_bank)))
    out = []
    pos = 0
    for g in range(len(add) // 4):
        acc = [0] * 4
        for k in range(segments):
            for t in range(group_count):
                src = k * hop + 4 * t
                for j in range(4):
                    w = pos + 4 * j
                    d0 = x[src] * bank[w] + x[src+1] * bank[w+1]
                    d1 = x[src+2] * bank[w+2] + x[src+3] * bank[w+3]
                    acc[j] = sat32(sat32(acc[j] + d0) + d1)
                pos += 16
        out.extend(f32(add[4*g+j] + scale * f32(v)) for j, v in enumerate(acc))
    return out


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - (XIP if addr >= XIP else CP)
        inst = next(md.disasm(data[p:p+4], addr, count=1), None)
        need(inst is not None and (inst.mnemonic, inst.op_str) == (mnemonic, operands), line)

    for offset, words in (
        (0x207420, (4, 0x0C10ABF9, 0x2C1BA924)),
        (0x242DBC, (0x2C21F420,)),
        (0x0F2C48, (0x0C10AC59, 0x2C21F414, 0x2C1BA8F0, 0x80000008)),
        (0x19D5CC, (0x00201AED,)),
        (0x01EC10, (0,)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")
    need(0x2C21F420 not in unpack_from("<4I", data, 0x24252C), "separate four-descriptor list")

    x = (1, 2, 3, 4, 99, 5, 6, 7, 8)
    bank = (
        1, 0, 0, 0,  0, 0, 1, 0,  1, 1, 1, 1,  0, 0, 0, 0,
        0, 1, 0, 0,  0, 0, 0, -1, 0, 0, 0, 0,  0, 1, 1, 0,
    )
    kwargs = {"segments": 2, "hop": 5, "length": 4, "f_in": 14, "f_bank": 14}
    need(project(x, bank, (0, 0.5, -1, 2), **kwargs) == [1.75, -0.75, 1.5, 5.25],
         "nominal quarter-scale output group and source step")
    need(project(x, bank + (0,) * 32, (0, 0.5, -1, 2, 4, 3, 2, 1), **kwargs)
         == [1.75, -0.75, 1.5, 5.25, 4, 3, 2, 1], "second output group restarts source")
    need(project((2, 3, 4, 5, 6, 7, 8, 9), (0,) * 16 + (1,) * 16, (0,) * 4,
                 segments=1, hop=8, length=8, f_in=15, f_bank=15) == [30] * 4,
         "adjacent packed four-halfword groups")
    print("TCN XIP scratch handoff, CP0 projection, output continuation and 24 data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
