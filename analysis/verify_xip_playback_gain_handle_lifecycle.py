#!/usr/bin/env python3
"""Verify normal direction-zero playback gain-slot creation and release."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x0C018000
OPS = """
0c1a4f56 cmp r3, #0xf
0c1a4f58 beq #0xc1a4f72
0c1a4f5a movs r3, #2
0c1a4f5c str r3, [sp, #8]
0c1a4f5e ldrb r3, [r4, #0x15]
0c1a4f60 mov r1, r5
0c1a4f62 str r3, [sp, #4]
0c1a4f64 ldrb r3, [r4, #0xd]
0c1a4f66 mov r0, r6
0c1a4f68 str r3, [sp]
0c1a4f6a ldrb r3, [r4, #0xc]
0c1a4f6c ldr r2, [r4, #4]
0c1a4f6e bl #0xc1a3cc0
0c1a3cc0 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c1a3cc4 sub sp, #0x24
0c1a3cc6 ldrb.w r4, [sp, #0x4c]
0c1a3cca cmp r1, #1
0c1a3ccc ldrb.w fp, [sp, #0x50]
0c1a3cd0 str r4, [sp]
0c1a3cd2 beq #0xc1a3d8a
0c1a3cd4 mov r8, r2
0c1a3cd6 mov r6, r3
0c1a3cd8 movs r5, #0
0c1a3cda mov.w sb, #0x14
0c1a3cde add.w r0, r0, r0, lsl #1
0c1a3ce2 add.w r1, r1, r1, lsl #1
0c1a3ce6 lsls r4, r0, #5
0c1a3ce8 ldr.w sl, [pc, #0xb4]
0c1a3cec add.w r4, r4, r1, lsl #4
0c1a3cf0 add.w r7, sl, r4
0c1a3cf4 mov.w r1, #-1
0c1a3cf8 ldr r0, [r7, #0x2c]
0c1a3cfa bl #0xc1acb04
0c1a3cfe ldr r3, [sp, #0x48]
0c1a3d00 add r0, sp, #8
0c1a3d02 str r5, [sp, #0x1c]
0c1a3d04 strd r3, r6, [sp, #0xc]
0c1a3d08 strd sb, r5, [sp, #0x14]
0c1a3d0c str.w r8, [sp, #8]
0c1a3d10 strb.w fp, [sp, #0x1c]
0c1a3d14 bl #0xc0e0b04
0c1a3d18 subs r2, r0, #0
0c1a3d1a ble #0xc1a3d92
0c1a3d1c vldr s14, [r7, #0xc]
0c1a3d20 vldr s15, [r7, #8]
0c1a3d24 vldr s0, [r7, #0x10]
0c1a3d28 vmul.f32 s15, s15, s14
0c1a3d2c vcmp.f32 s15, s0
0c1a3d30 vmrs apsr_nzcv, fpscr
0c1a3d34 vselgt.f32 s0, s0, s15
0c1a3d38 str r2, [sp, #4]
0c1a3d3a bl #0xc0e0c4c
0c1a3d3e ldr r2, [sp, #4]
0c1a3d40 ldr r3, [sp, #0x48]
0c1a3d42 str r2, [r7, #0x14]
0c1a3d44 mov.w r2, #0x3f800000
0c1a3d48 str r2, [sp, #0x18]
0c1a3d4a movs r2, #2
0c1a3d4c add r0, sp, #8
0c1a3d4e str.w r8, [sp, #8]
0c1a3d52 str r3, [sp, #0xc]
0c1a3d54 str.w sb, [sp, #0x14]
0c1a3d58 str r6, [sp, #0x10]
0c1a3d5a strb.w r2, [sp, #0x1c]
0c1a3d5e bl #0xc0e0b04
0c1a3d62 cmp r0, #0
0c1a3d64 ble #0xc1a3d92
0c1a3d66 movs r2, #1
0c1a3d68 ldr r3, [sp]
0c1a3d6a str r0, [r7, #0x20]
0c1a3d6c str r5, [r7, #0x24]
0c1a3d6e ldr r0, [r7, #0x2c]
0c1a3d70 strb.w r5, [r7, #0x28]
0c1a3d74 strb r3, [r7, #0x1b]
0c1a3d76 strb r5, [r7, #0x1a]
0c1a3d78 strb r2, [r7, #0x18]
0c1a3d7a str.w r6, [sl, r4]
0c1a3d7e bl #0xc1acb28
0c1a3d82 mov r0, r5
0c1a3d84 add sp, #0x24
0c1a3d86 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c0e0b26 movs r3, #0
0c0e0b28 ldr r6, [pc, #0xec]
0c0e0b2a mov r4, r3
0c0e0b2c b #0xc0e0b34
0c0e0b2e adds r4, #1
0c0e0b30 cmp r4, #0x14
0c0e0b32 beq #0xc0e0bd4
0c0e0b34 ldr.w r1, [r6, r3, lsl #2]
0c0e0b38 adds r3, #0x1a
0c0e0b3a cmp r1, #0
0c0e0b3c bne #0xc0e0b2e
0c0e0b3e movs r2, #0x68
0c0e0b40 mul r7, r2, r4
0c0e0b44 adds r3, r6, r7
0c0e0b46 mov r0, r3
0c0e0b48 bl #0xc1b5ce0
0c0e0b4c movs r2, #1
0c0e0b4e str r2, [r6, r7]
0c0e0b50 ldrb r2, [r5, #0x14]
0c0e0b52 vldr s13, [pc, #0xc8]
0c0e0b56 strb r2, [r0, #4]
0c0e0b58 ldr r2, [r5, #0x10]
0c0e0b5a vmov.f32 s12, #5.000000e-01
0c0e0b5e str r2, [r0, #0x10]
0c0e0b60 str r2, [r0, #0x14]
0c0e0b62 ldr r2, [r5, #0x10]
0c0e0b64 mov r3, r0
0c0e0b66 str r2, [r0, #0x18]
0c0e0b68 str r2, [r0, #0x1c]
0c0e0b6a ldr r1, [r5]
0c0e0b6c str r1, [r0, #0x24]
0c0e0b6e ldr r2, [r5, #4]
0c0e0b70 str r2, [r0, #0x28]
0c0e0b72 ldr r2, [r5, #0xc]
0c0e0b74 strd r2, r2, [r0, #0x2c]
0c0e0b78 ldr r2, [r5, #8]
0c0e0b7a str r2, [r0, #0x34]
0c0e0b7c ldr r2, [r5, #0xc]
0c0e0b7e mul r2, r1, r2
0c0e0b82 vmov s15, r2
0c0e0b86 vcvt.f32.s32 s14, s15
0c0e0b8a vdiv.f32 s15, s14, s13
0c0e0b8e vadd.f32 s15, s15, s12
0c0e0b92 vcvt.s32.f32 s15, s15
0c0e0b96 vmov r2, s15
0c0e0b9a strd r2, r2, [r0, #8]
0c0e0b9e ldrb r2, [r5, #0x14]
0c0e0ba0 cmp r2, #3
0c0e0ba2 beq #0xc0e0bda
0c0e0ba4 cmp r2, #4
0c0e0ba6 beq #0xc0e0bac
0c0e0ba8 adds r0, r4, #1
0c0e0baa pop {r3, r4, r5, r6, r7, pc}
0c1a5626 cmp r3, #0xf
0c1a5628 str r3, [sp, #4]
0c1a562a beq #0xc1a567a
0c1a562c mov r1, r4
0c1a562e mov r0, r5
0c1a5630 bl #0xc1a3da4
0c1a3da4 push.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c1a3da8 add.w r3, r0, r0, lsl #1
0c1a3dac ldr.w r8, [pc, #0xa0]
0c1a3db0 add.w r4, r1, r1, lsl #1
0c1a3db4 lsls r3, r3, #5
0c1a3db6 add.w r4, r3, r4, lsl #4
0c1a3dba add r4, r8
0c1a3dbc ldrb r2, [r4, #0x18]
0c1a3dbe cbnz r2, #0xc1a3dc4
0c1a3dc0 pop.w {r4, r5, r6, r7, r8, sb, sl, pc}
0c1a3dc4 cmp r1, #1
0c1a3dc6 mov r5, r1
0c1a3dc8 beq #0xc1a3e14
0c1a3dca mov.w sl, #0
0c1a3dce mov r6, r0
0c1a3dd0 lsl.w sb, r1, #1
0c1a3dd4 lsls r7, r0, #1
0c1a3dd6 mov.w r1, #-1
0c1a3dda ldr r0, [r4, #0x2c]
0c1a3ddc bl #0xc1acb04
0c1a3de0 ldr r0, [r4, #0x14]
0c1a3de2 strh.w sl, [r4, #0x18]
0c1a3de6 strb.w sl, [r4, #0x1a]
0c1a3dea bl #0xc0e0c34
0c1a3dee ldr r0, [r4, #0x20]
0c1a3df0 str.w sl, [r4, #0x14]
0c1a3df4 strb.w sl, [r4, #0x28]
0c1a3df8 str.w sl, [r4, #0x24]
0c1a3dfc cbnz r0, #0xc1a3e46
0c1a3dfe adds r3, r7, r6
0c1a3e00 add r5, sb
0c1a3e02 lsls r3, r3, #5
0c1a3e04 add.w r3, r3, r5, lsl #4
0c1a3e08 add r3, r8
0c1a3e0a ldr r0, [r3, #0x2c]
0c1a3e0c pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c1a3e10 b.w #0xc1acb28
0c1a3e46 bl #0xc0e0c34
0c1a3e4a strd sl, sl, [r4, #0x1c]
0c1a3e4e b #0xc1a3dfe
0c0e0c34 subs r0, #1
0c0e0c36 cmp r0, #0x13
0c0e0c38 bhi #0xc0e0c46
0c0e0c3a movs r1, #0x68
0c0e0c3c movs r2, #0
0c0e0c3e mul r0, r1, r0
0c0e0c42 ldr r3, [pc, #4]
0c0e0c44 str r2, [r3, r0]
0c0e0c46 bx lr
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
        (0x0C0E0B28, 0x0C8C18, 0x200DE27C),
        (0x0C0E0C42, 0x0C8C48, 0x200DE27C),
        (0x0C1A3CE8, 0x18BDA0, 0x201364B4),
        (0x0C1A3DAC, 0x18BE50, 0x201364B4),
        (0x0C0E0B52, 0x0C8C1C, 0x447A0000),
    ):
        src = inst(addr).operands[-1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        require(((addr + 4) & ~3) + src.mem.disp - VIEW == off, f"literal offset at {addr:#x}")
        require(unpack_from("<I", d, off)[0] == expected, f"literal word at {off:#x}")

    # Normal synthetic occupancy, no allocation failure or invalid entries.
    used = [1, 0, 1, 0] + [0] * 16
    handles = []
    for _ in range(2):
        i = used.index(0)
        used[i] = 1
        handles.append(i + 1)
    require(handles == [2, 4], "first free slot selection in constructor order")

    default_period = int(f32(f32(f32(16000 * 20) / 1000.0) + 0.5))
    target = min(f32(f32(0.75) * f32(0.75)), f32(0.5))
    # (current, start, active target, requested target, limit, position)
    primary = (0.0, 0.0, 0.0, target, default_period, default_period)
    aux = (1.0, 1.0, 1.0, 1.0, default_period, default_period)
    require(primary == (0.0, 0.0, 0.0, 0.5, 320, 320)
            and aux == (1.0, 1.0, 1.0, 1.0, 320, 320), "nominal installed gain records")
    for handle in handles:
        used[handle - 1] = 0
    require(used[:4] == [1, 0, 1, 0], "release the two selected records only")
    print("Ordinary gain setup: distinct first-free handles 2 and 4, limit=position=320; release in setup order.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
