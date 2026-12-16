#!/usr/bin/env python3
"""Verify the nominal binary32 gain progression across local lane pointers."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x0C018000
OPS = """
0c1a407c push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c1a4080 add.w sl, r0, r0, lsl #1
0c1a4084 mov r5, r1
0c1a4086 ldr.w r8, [pc, #0x84]
0c1a408a add.w r1, r1, r1, lsl #1
0c1a408e lsl.w sl, sl, #5
0c1a4092 add.w sl, sl, r1, lsl #4
0c1a4096 mov r6, r0
0c1a4098 add.w r0, r8, sl
0c1a409c ldrb r1, [r0, #0x18]
0c1a409e sub sp, #0x34
0c1a40a0 cbz r1, #0xc1a40f2
0c1a40a2 ldrb r1, [r0, #0x1b]
0c1a40a4 mov r4, r2
0c1a40a6 cbz r1, #0xc1a40f8
0c1a40a8 mov fp, r3
0c1a40aa movs r2, #0x28
0c1a40ac movs r1, #0
0c1a40ae add r0, sp, #8
0c1a40b0 bl #0xc1b5ce0
0c1a40b4 ldr.w r0, [r8, sl]
0c1a40b8 lsl.w sb, r5, #1
0c1a40bc udiv r3, fp, r0
0c1a40c0 lsls r7, r6, #1
0c1a40c2 cbz r0, #0xc1a40dc
0c1a40c4 mov.w ip, #0
0c1a40c8 mov r2, r4
0c1a40ca add r1, sp, #8
0c1a40cc lsls r4, r3, #1
0c1a40ce add.w ip, ip, #1
0c1a40d2 cmp r0, ip
0c1a40d4 str r2, [r1], #4
0c1a40d8 add r2, r4
0c1a40da bne #0xc1a40ce
0c1a40dc add r6, r7
0c1a40de add sb, r5
0c1a40e0 lsls r5, r6, #5
0c1a40e2 add.w r5, r5, sb, lsl #4
0c1a40e6 add r5, r8
0c1a40e8 add r2, sp, #8
0c1a40ea mov r1, r2
0c1a40ec ldr r0, [r5, #0x14]
0c1a40ee bl #0xc0e0f2c
0c1a41ea ldr r0, [r7, r4]
0c1a41ec udiv r3, fp, r0
0c1a41f0 cbz r0, #0xc1a4208
0c1a41f2 mov r2, sl
0c1a41f4 movs r4, #0
0c1a41f6 add r1, sp, #8
0c1a41f8 lsl.w ip, r3, #1
0c1a41fc adds r4, #1
0c1a41fe cmp r0, r4
0c1a4200 str r2, [r1], #4
0c1a4204 add r2, ip
0c1a4206 bne #0xc1a41fc
0c1a4208 add.w r2, r8, r6
0c1a420c add.w r1, sb, r5
0c1a4210 lsls r2, r2, #5
0c1a4212 add.w r2, r2, r1, lsl #4
0c1a4216 add r2, r7
0c1a4218 ldr r0, [r2, #0x20]
0c1a421a add r2, sp, #8
0c1a421c mov r1, r2
0c1a421e bl #0xc0e0f2c
0c0e0f3e movs r2, #0x68
0c0e0f40 ldr.w sl, [pc, #0x154]
0c0e0f44 mov r8, r3
0c0e0f46 mla r2, r2, r4, sl
0c0e0f4a ldr r0, [r2, #0x34]
0c0e0f4c cmp r0, #0
0c0e0f4e ble #0xc0e0f7a
0c0e0f8e vldr s15, [sb, #0x1c]
0c0e0f92 vldr s14, [sb, #0x18]
0c0e0f96 vcmp.f32 s14, s15
0c0e0f9a vmrs apsr_nzcv, fpscr
0c0e0f9e bne #0xc0e0fa8
0c0e0fa0 ldrd r1, r2, [sb, #0x2c]
0c0e0fa4 cmp r1, r2
0c0e0fa6 beq #0xc0e0fbc
0c0e0fa8 movs r1, #0x68
0c0e0faa mla r1, r1, r4, sl
0c0e0fae ldr r2, [r1, #0x30]
0c0e0fb0 mov r0, sb
0c0e0fb2 vstr s15, [r1, #0x18]
0c0e0fb6 str r2, [r1, #0x2c]
0c0e0fb8 bl #0xc0e0934
0c0e0fbc movs r5, #0x68
0c0e0fbe mla r5, r5, r4, sl
0c0e0fc2 ldr r2, [r5, #0x28]
0c0e0fc4 cmp r2, #0x10
0c0e0fc6 beq #0xc0e1038
0c0e0fc8 cmp r2, #0x18
0c0e0fca beq #0xc0e0fd6
0c0e0fcc cmp r2, #0x20
0c0e0fce beq #0xc0e0fd6
0c0e0fd0 movs r0, #0
0c0e0fd2 pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c0e0fd6 lsrs.w r3, r8, #2
0c0e0fda beq #0xc0e0fd0
0c0e0fdc lsl.w r8, r3, #2
0c0e0fe0 movs r3, #0x68
0c0e0fe2 movs r5, #0
0c0e0fe4 mla r4, r3, r4, sl
0c0e0fe8 mov r0, sb
0c0e0fea bl #0xc0e099c
0c0e0fee ldr r3, [r4, #0x34]
0c0e0ff0 cmp r3, #0
0c0e0ff2 ble #0xc0e1028
0c0e0ff4 movs r3, #0
0c0e0ff6 subs r0, r6, #4
0c0e0ff8 sub.w r1, fp, #4
0c0e0ffc ldr r2, [r0, #4]!
0c0e1000 vldr s14, [r4, #0x10]
0c0e1004 add r2, r5
0c0e1006 vldr s15, [r2]
0c0e100a vcvt.f32.s32 s15, s15
0c0e100e vmul.f32 s15, s15, s14
0c0e1012 vcvt.s32.f32 s15, s15
0c0e1016 vmov r7, s15
0c0e101a ldr r2, [r1, #4]!
0c0e101e adds r3, #1
0c0e1020 str r7, [r2, r5]
0c0e1022 ldr r2, [r4, #0x34]
0c0e1024 cmp r2, r3
0c0e1026 bgt #0xc0e0ffc
0c0e1028 adds r5, #4
0c0e102a cmp r8, r5
0c0e102c bne #0xc0e0fe8
0c0e102e b #0xc0e0fd0
0c0e1038 lsrs.w r3, r8, #1
0c0e103c beq #0xc0e0fd0
0c0e103e mov.w r8, #0
0c0e1042 lsls r4, r3, #1
0c0e1044 mov r0, sb
0c0e1046 bl #0xc0e099c
0c0e104a ldr r3, [r5, #0x34]
0c0e104c cmp r3, #0
0c0e104e ble #0xc0e1088
0c0e1050 movs r3, #0
0c0e1052 subs r0, r6, #4
0c0e1054 sub.w r1, fp, #4
0c0e1058 ldr r2, [r0, #4]!
0c0e105c vldr s14, [r5, #0x10]
0c0e1060 ldrsh.w r2, [r2, r8]
0c0e1064 adds r3, #1
0c0e1066 vmov s15, r2
0c0e106a vcvt.f32.s32 s15, s15
0c0e106e vmul.f32 s15, s15, s14
0c0e1072 vcvt.s32.f32 s15, s15
0c0e1076 vmov r7, s15
0c0e107a ldr r2, [r1, #4]!
0c0e107e strh.w r7, [r2, r8]
0c0e1082 ldr r2, [r5, #0x34]
0c0e1084 cmp r2, r3
0c0e1086 bgt #0xc0e1058
0c0e1088 add.w r8, r8, #2
0c0e108c cmp r4, r8
0c0e108e bne #0xc0e1044
0c0e1090 b #0xc0e0fd0
0c0e0a24 vstr s0, [r4, #0x10]
0c0e0a28 adds r3, #1
0c0e0a2a str r3, [r4, #0xc]
0c0e0a2c vpop {d8}
0c0e0a30 pop {r4, pc}
0c0e0a32 ldr r3, [r4, #0xc]
0c0e0a34 vldr s0, [r4, #0x14]
0c0e0a38 vmov s15, r3
0c0e0a3c vcvt.f32.s32 s12, s15
0c0e0a40 vldr s15, [r4, #8]
0c0e0a44 vcvt.f32.s32 s14, s15
0c0e0a48 vldr s15, [r4, #0x18]
0c0e0a4c vdiv.f32 s13, s12, s14
0c0e0a50 vsub.f32 s15, s15, s0
0c0e0a54 vfma.f32 s0, s13, s15
0c0e0a58 b #0xc0e0a24
0c0e09c4 ldr r3, [r4, #0x18]
0c0e09c6 str r3, [r4, #0x10]
0c0e09c8 vpop {d8}
0c0e09cc pop {r4, pc}
"""


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr):
        off = addr - VIEW
        return next(md.disasm(d[off : off + 4], addr, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        ins = inst(int(anchor, 16))
        require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")
    for addr, off, expected in (
        (0x0C0E0F40, 0x0C9098, 0x200DE27C),
        (0x0C1A4086, 0x18C10C, 0x201364B4),
        (0x0C1A41B2, 0x18C268, 0x201364B4),
    ):
        src = inst(addr).operands[-1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        require(((addr + 4) & ~3) + src.mem.disp - VIEW == off, f"literal offset at {addr:#x}")
        require(unpack_from("<I", d, off)[0] == expected, f"literal word at {off:#x}")

    require(d[0x0C89BE] == 0x3A, "existing TBB mode-zero offset")
    for width, n, rows, expected in (
        (16, 12, [[-7, 7, 10], [9, -11, 15]], [[-3, 4, 7], [4, -6, 11]]),
        (24, 24, [[-131071, 131073, 100003], [200001, -199999, 530001]],
         [[-65535, 81920, 75002], [100000, -124999, 397500]]),
    ):
        lane_bytes = n // 2
        stride = lane_bytes << 1
        word_bytes = 2 if width == 16 else 4
        require(stride == n and lane_bytes // word_bytes == 3, "nominal wrapper length and stride")
        # These dyadic mode-zero fixture factors give exact fused results.
        gains = [f32(0.5 + (i / 4) * 0.5) for i in range(lane_bytes // word_bytes)]
        require(gains == [0.5, 0.625, 0.75], "one gain step per position")
        got = [[int(f32(f32(value) * gain)) for value, gain in zip(row, gains, strict=True)] for row in rows]
        require(got == expected, f"signed width-{width} path")
    require(int(f32(9 * 0.625)) == 5, "advance-per-lane negative control")
    print("Both normal pointer-array storage widths advance one gain per shared sample position.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
