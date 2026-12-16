#!/usr/bin/env python3
"""Check paired local clock arithmetic and the handoff to playback difference history."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C125F20, 0x0C126128),
    (0x0C12624C, 0x0C12627A),
    (0x0C126294, 0x0C12629A),
    (0x0C1263FA, 0x0C126410),
    (0x0C1265B8, 0x0C1265D8),
    (0x0C1265E0, 0x0C1265E8),
    (0x0C127174, 0x0C1271A4),
    (0x0C0ACBB0, 0x0C0ACBF0),
    (0x0C12621E, 0x0C12624C),
    (0x0C126194, 0x0C1261A6),
]
EXPECTED = """
0c125f20 push.w {r4, r5, r6, r7, r8, sb, lr}
0c125f24 mov r4, r0
0c125f26 ldr.w r8, [pc, #0x264]
0c125f2a sub sp, #0x2c
0c125f2c mov r5, r1
0c125f2e ldr.w r0, [r8]
0c125f32 mov.w r1, #-1
0c125f36 bl #0xc1acb04
0c125f3a add.w r0, r4, #0x26
0c125f3e bl #0xc129c0c
0c125f42 cbnz r0, #0xc125f54
0c125f44 ldr.w r0, [r8]
0c125f48 bl #0xc1acb28
0c125f4c movs r0, #0
0c125f4e add sp, #0x2c
0c125f50 pop.w {r4, r5, r6, r7, r8, sb, pc}
0c125f54 bl #0xc1521bc
0c125f58 mov r6, r0
0c125f5a bl #0xc1265e0
0c125f5e cbz r0, #0xc125f7e
0c125f60 ldr r7, [pc, #0x1c4]
0c125f62 ldrb r3, [r7]
0c125f64 cbz r3, #0xc125f7e
0c125f66 movs r2, #0
0c125f68 ldrsb.w r1, [r5, #0x24]
0c125f6c ldrsb.w r3, [r4, #0x24]
0c125f70 ldr r0, [pc, #0x1b8]
0c125f72 str r1, [sp]
0c125f74 ldr r1, [pc, #0x1b8]
0c125f76 strb r2, [r7]
0c125f78 bl #0xc1435a8
0c125f7c b #0xc125f44
0c125f7e movw r1, #0xffff
0c125f82 ldrh r2, [r4, #0xc]
0c125f84 ldrh r3, [r5, #0xc]
0c125f86 cmp r2, r1
0c125f88 beq #0xc12602a
0c125f8a cmp r3, r1
0c125f8c beq #0xc12602a
0c125f8e ldrb r1, [r6, #0xc]
0c125f90 lsls r1, r1, #0x19
0c125f92 bpl #0xc125fa6
0c125f94 ldr r1, [pc, #0x19c]
0c125f96 ldr.w r1, [r1, #0xb0]
0c125f9a cmp r1, #0
0c125f9c bne #0xc126034
0c125f9e cmp r2, r3
0c125fa0 bne #0xc125faa
0c125fa2 ldrb r2, [r4, #0x10]
0c125fa4 ldrb r3, [r5, #0x10]
0c125fa6 cmp r2, r3
0c125fa8 beq #0xc126034
0c125faa ldr r1, [pc, #0x18c]
0c125fac ldr r0, [pc, #0x18c]
0c125fae bl #0xc1435a8
0c125fb2 ldrh r3, [r5, #0xc]
0c125fb4 ldrh r2, [r4, #0xc]
0c125fb6 ldr r1, [pc, #0x188]
0c125fb8 ldr r0, [pc, #0x188]
0c125fba bl #0xc1435a8
0c125fbe ldr r3, [r5]
0c125fc0 ldr r2, [r4]
0c125fc2 ldr r1, [pc, #0x184]
0c125fc4 ldr r0, [pc, #0x184]
0c125fc6 bl #0xc1435a8
0c125fca ldrb r3, [r5, #0x10]
0c125fcc ldrb r2, [r4, #0x10]
0c125fce ldr r1, [pc, #0x180]
0c125fd0 ldr r0, [pc, #0x180]
0c125fd2 bl #0xc1435a8
0c125fd6 ldrb r3, [r5, #0x11]
0c125fd8 ldrb r2, [r4, #0x11]
0c125fda ldr r1, [pc, #0x17c]
0c125fdc ldr r0, [pc, #0x17c]
0c125fde bl #0xc1435a8
0c125fe2 ldrh r3, [r5, #0xe]
0c125fe4 ldrh r2, [r4, #0xe]
0c125fe6 ldr r1, [pc, #0x178]
0c125fe8 ldr r0, [pc, #0x178]
0c125fea bl #0xc1435a8
0c125fee ldrb r3, [r6, #0xc]
0c125ff0 lsls r3, r3, #0x19
0c125ff2 bpl #0xc12601e
0c125ff4 bl #0xc102330
0c125ff8 cmp r0, #0
0c125ffa bne #0xc125f44
0c125ffc ldrh r3, [r4, #0xc]
0c125ffe ldrh r2, [r5, #0xc]
0c126000 ldrb r1, [r4, #0x11]
0c126002 subs r3, r3, r2
0c126004 uxtb r3, r3
0c126006 cmp r1, #0
0c126008 bne.w #0xc126118
0c12600c ldr r1, [pc, #0x158]
0c12600e ldrb r2, [r1]
0c126010 add r2, r3
0c126012 sxtb r2, r2
0c126014 adds r3, #2
0c126016 uxtb r3, r3
0c126018 cmp r3, #4
0c12601a strb r2, [r1]
0c12601c bls #0xc125f44
0c12601e movs r0, #8
0c126020 bl #0xc150798
0c126024 bl #0xc125e84
0c126028 b #0xc125f44
0c12602a ldr r1, [pc, #0x140]
0c12602c ldr r0, [pc, #0x140]
0c12602e bl #0xc1435a8
0c126032 b #0xc125f44
0c126034 movs r0, #0
0c126036 str r0, [sp, #0x24]
0c126038 strh.w r0, [sp, #0x22]
0c12603c bl #0xc127174
0c126040 ldrb r3, [r5, #0x14]
0c126042 ldr r1, [pc, #0x130]
0c126044 str r3, [sp, #0x1c]
0c126046 ldrb r3, [r4, #0x14]
0c126048 ldr r0, [pc, #0x12c]
0c12604a str r3, [sp, #0x18]
0c12604c ldrb r3, [r5, #0x13]
0c12604e add.w r7, sp, #0x22
0c126052 str r3, [sp, #0x14]
0c126054 ldrb r3, [r4, #0x13]
0c126056 add r6, sp, #0x24
0c126058 str r3, [sp, #0x10]
0c12605a ldrb r3, [r5, #0x12]
0c12605c ldr.w sb, [pc, #0x130]
0c126060 str r3, [sp, #0xc]
0c126062 ldrb r3, [r4, #0x12]
0c126064 str r3, [sp, #8]
0c126066 ldrb r3, [r5, #0x15]
0c126068 str r3, [sp, #4]
0c12606a ldrb r3, [r4, #0x15]
0c12606c str r3, [sp]
0c12606e ldrh r2, [r4, #0xc]
0c126070 ldrh r3, [r5, #0xc]
0c126072 bl #0xc1435a8
0c126076 strd r6, r7, [sp]
0c12607a ldrsh.w r1, [r4, #0x18]
0c12607e ldrsh.w r3, [r5, #0x18]
0c126082 ldr.w r2, [r5, #0x1a]
0c126086 ldr.w r0, [r4, #0x1a]
0c12608a bl #0xc0acbb0
0c12608e ldr r3, [sp, #0x24]
0c126090 strd r6, r7, [sp]
0c126094 str.w r3, [sb]
0c126098 ldrh.w r3, [sp, #0x22]
0c12609c str.w r0, [sb, #8]
0c1260a0 strh.w r3, [sb, #4]
0c1260a4 ldrsh.w r3, [r5, #0x16]
0c1260a8 ldr.w r2, [r5, #0x1e]
0c1260ac ldrsh.w r1, [r4, #0x16]
0c1260b0 ldr.w r0, [r4, #0x1e]
0c1260b4 bl #0xc0acbb0
0c1260b8 ldr.w r2, [sb, #0x14]
0c1260bc mov r4, r0
0c1260be subs r3, r0, r2
0c1260c0 cmp r3, #0
0c1260c2 it lt
0c1260c4 rsblt r3, r3, #0
0c1260c6 cmp.w r3, #0x320
0c1260ca bge #0xc12610c
0c1260cc movw r3, #0x5dc
0c1260d0 ldr r1, [sp, #0x24]
0c1260d2 eor.w r2, r4, r4, asr #31
0c1260d6 sub.w r2, r2, r4, asr #31
0c1260da str.w r1, [sb, #0xc]
0c1260de ldrh.w r1, [sp, #0x22]
0c1260e2 cmp r2, r3
0c1260e4 str.w r4, [sb, #0x14]
0c1260e8 strh.w r1, [sb, #0x10]
0c1260ec ble #0xc126104
0c1260ee mov r2, r4
0c1260f0 ldr r1, [pc, #0x88]
0c1260f2 ldr r0, [pc, #0x8c]
0c1260f4 bl #0xc1435a8
0c1260f8 movs r0, #5
0c1260fa bl #0xc150798
0c1260fe bl #0xc125e84
0c126102 b #0xc125f44
0c126104 movs r0, #2
0c126106 bl #0xc1265b8
0c12610a b #0xc125f44
0c12610c mov r3, r0
0c12610e ldr r1, [pc, #0x74]
0c126110 ldr r0, [pc, #0x74]
0c126112 bl #0xc1435a8
0c126116 b #0xc1260cc
0c126118 ldrb r2, [r4, #0x10]
0c12611a ldrb r0, [r5, #0x10]
0c12611c subs r2, r2, r0
0c12611e mla r2, r3, r1, r2
0c126122 ldr r1, [pc, #0x44]
0c126124 sxtb r2, r2
0c126126 b #0xc126014
0c12624c ldrb.w r3, [r6, #0x25]
0c126250 cbz r3, #0xc126294
0c126252 ldr r5, [pc, #0x234]
0c126254 ldrb.w r3, [r5, #0x25]
0c126258 cbz r3, #0xc126294
0c12625a ldr r7, [pc, #0x230]
0c12625c ldrh r3, [r5, #0x22]
0c12625e ldrh r2, [r7]
0c126260 ldr r1, [pc, #0x22c]
0c126262 str r2, [sp]
0c126264 ldrh r2, [r6, #0x22]
0c126266 ldr r0, [pc, #0x22c]
0c126268 bl #0xc1435a8
0c12626c ldrh r2, [r6, #0x22]
0c12626e ldrh r3, [r5, #0x22]
0c126270 cmp r2, r3
0c126272 beq.w #0xc1263fa
0c126276 bls.w #0xc126410
0c126294 mov r0, sl
0c126296 bl #0xc126b58
0c1263fa mov r1, r5
0c1263fc mov r0, r6
0c1263fe bl #0xc125f20
0c126402 movs r3, #0
0c126404 strb.w r3, [r6, #0x25]
0c126408 strb.w r3, [r5, #0x25]
0c12640c strh r3, [r7]
0c12640e b #0xc126294
0c1265b8 push {r3, r4, r5, lr}
0c1265ba mov r4, r0
0c1265bc ldr r5, [pc, #0x18]
0c1265be mov.w r1, #-1
0c1265c2 ldr r0, [r5]
0c1265c4 bl #0xc1acb04
0c1265c8 ldr r3, [pc, #0x10]
0c1265ca ldr r0, [r5]
0c1265cc str.w r4, [r3, #0x90]
0c1265d0 bl #0xc1acb28
0c1265d4 movs r0, #0
0c1265d6 pop {r3, r4, r5, pc}
0c1265e0 ldr r3, [pc, #4]
0c1265e2 ldrb.w r0, [r3, #0x89]
0c1265e6 bx lr
0c127174 push {r3, lr}
0c127176 ldr r3, [pc, #0x2c]
0c127178 ldrb r3, [r3]
0c12717a cbz r3, #0xc127186
0c12717c cmp r3, #3
0c12717e beq #0xc127186
0c127180 cbz r0, #0xc12718a
0c127182 cmp r3, #1
0c127184 beq #0xc127194
0c127186 movs r0, #0
0c127188 pop {r3, pc}
0c12718a movs r0, #1
0c12718c bl #0xc1264bc
0c127190 movs r0, #0
0c127192 pop {r3, pc}
0c127194 movs r0, #2
0c127196 bl #0xc1264bc
0c12719a bl #0xc1a0a1c
0c12719e bl #0xc10444c
0c1271a2 b #0xc127186
0c0acbb0 subs r3, r1, r3
0c0acbb2 sxth.w ip, r3
0c0acbb6 cmp.w ip, #0
0c0acbba sub.w r0, r0, r2
0c0acbbe ldr r2, [sp]
0c0acbc0 it ge
0c0acbc2 addge.w r0, r0, #-1
0c0acbc6 str r0, [r2]
0c0acbc8 movw r2, #0x271
0c0acbcc uxth r3, r3
0c0acbce ittt lt
0c0acbd0 addwlt ip, r3, #0x271
0c0acbd4 uxthlt.w r3, ip
0c0acbd8 sxthlt.w ip, ip
0c0acbdc sub.w ip, r2, ip
0c0acbe0 mla r0, r2, r0, ip
0c0acbe4 ldr r1, [sp, #4]
0c0acbe6 add.w r0, r0, r0, lsr #31
0c0acbea strh r3, [r1]
0c0acbec asrs r0, r0, #1
0c0acbee bx lr
0c12621e bl #0xc125884
0c126222 ldr r3, [pc, #0x25c]
0c126224 ldr r6, [pc, #0x25c]
0c126226 ldr r2, [r3]
0c126228 ldr r0, [r4]
0c12622a cmp r2, #0
0c12622c it eq
0c12622e moveq r2, #0x19
0c126230 str.w r0, [r6, #0x26]
0c126234 ldrh.w r3, [r8]
0c126238 ldrh r1, [r4, #4]
0c12623a strh r1, [r6, #0x2a]
0c12623c adds r1, r3, #1
0c12623e strh.w r1, [r8]
0c126242 udiv r1, r3, r2
0c126246 mls r3, r2, r1, r3
0c12624a cbz r3, #0xc1262a8
0c126194 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c126198 movs r6, #0
0c12619a ldr.w r8, [pc, #0x314]
0c12619e sub sp, #0x7c
0c1261a0 mov r5, r0
0c1261a2 ldrh.w sl, [r8]
"""
POOLS = [
    (
        0x10E128,
        (
            0x201051DE,
            0x0009E902,
            0xFFC070A0,
            0x201002D8,
            0xFFC070F4,
            0x000A0D02,
            0xFFC07104,
            0x000A1102,
            0xFFC07114,
            0x000A1502,
            0xFFC07128,
            0x000A1902,
            0xFFC0713C,
            0x000A1D02,
            0xFFC07154,
            0x000A2102,
            0x201051DC,
            0xFFC070D0,
            0x0009F902,
            0xFFC0716C,
            0x000AA102,
            0xFFC071EC,
            0x000B9902,
            0xFFC071BC,
            0x000B5902,
            0x201051D4,
            0x201051B8,
        ),
    ),
    (
        0x10E480,
        (
            0x200CDA44,
            0x20105160,
            0x2010518C,
            0x201051EE,
            0xFFC07284,
            0x000E0102,
        ),
    ),
    (0x10E4B0, (0x2010515C,)),
    (
        0x10E5D8,
        (
            0x20105524,
            0x20105558,
        ),
    ),
    (0x10E5E8, (0x20105558,)),
    (0x10F1A4, (0x201055F0,)),
    (0x2439C8, (0x00000019,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


def trunc_half(x):
    return (x + int(x < 0)) >> 1


def clock_pair(coarse_a, fine_a, coarse_b, fine_b):
    # Finite examples: 0..624 fine words, and a small signed coarse difference.
    delta = fine_a - fine_b
    coarse = coarse_a - coarse_b
    if delta >= 0:
        coarse -= 1
    else:
        delta += 625
    value = 625 * coarse + (625 - delta)
    return coarse, delta, trunc_half(value)


def test():
    # The simplified scalar and the emitted pair must both be correct.
    for a in range(625):
        for b in range(625):
            z = (a + b) % 11 - 5
            c, f, v = clock_pair(10 + z, a, 10, b)
            raw = 625 * z - (a - b)
            need(0 <= f < 625 and 625 * (c + 1) - f == raw, "stored pair")
            need(v == int(raw / 2), "truncation toward zero")
    need(clock_pair(10, 100, 10, 100) == (-1, 0, 0), "equal fields")
    need(clock_pair(10, 102, 10, 99) == (-1, 3, -1), "negative odd")
    need(clock_pair(10, 99, 10, 102) == (0, 622, 1), "positive odd")
    need(clock_pair(12, 101, 10, 100) == (1, 1, 624), "two steps")
    for d, previous, log_only, submit in (
        (800, 0, True, True),
        (1500, 1400, False, True),
        (-1501, -1500, False, False),
        (-410, 410, True, True),
    ):
        need(
            (abs(d - previous) >= 800) == log_only and (abs(d) <= 1500) == submit,
            "two distinct gates",
        )
    print("Checked all 625 x 625 fine-word pairs and independent 800/1500 conditions.")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    actual = []
    words = {}
    for lo, hi in BLOCKS:
        pc = lo
        for item in md.disasm(d[lo - BASE : hi - BASE], lo):
            need(item.address == pc, "linear witness")
            pc += item.size
            actual.append(f"{item.address:08x} {item.mnemonic} {item.op_str}")
            for op in item.operands:
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    offset = ((item.address + 4) & ~3) + op.mem.disp - BASE
                    words[offset] = unpack_from("<I", d, offset)[0]
        need(pc == hi, f"last instruction of {lo:#x}")
    need(actual == EXPECTED.strip().splitlines(), "ordered paired-clock data flow")
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    initialized = 0x23E104 + (words[0x10E480] - 0x200C8180)
    need(initialized == 0x2439C8, "stored visit divisor offset")
    need(
        words == {k: v for k, v in wanted.items() if k != initialized} and len(words) == 38,
        "38 directly addressed words",
    )
    raw = unpack_from("<I", d, initialized)[0]
    need(raw == wanted[initialized] == 25, "initialized divisor")
    need([n for n in range(51) if n % raw == 0] == [0, 25, 50], "previous-count cadence")
    test()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
