#!/usr/bin/env python3
"""Check playback difference history, mode-specific PID inputs and independent holdoff."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

import verify_cp0_tail as terminal
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C102BCC, 0x0C102C0C),
    (0x0C125564, 0x0C125568),
    (0x0C12556C, 0x0C125570),
    (0x0C125574, 0x0C125578),
    (0x0C126600, 0x0C12668C),
    (0x0C126B58, 0x0C126DC0),
    (0x0C126DC0, 0x0C126E54),
    (0x0C126E54, 0x0C126E5A),
    (0x0C126F8C, 0x0C126FB4),
    (0x0C126FF2, 0x0C127028),
    (0x0C1276C8, 0x0C1276E4),
    (0x0C1276F4, 0x0C1276FA),
    (0x0C127700, 0x0C127712),
    (0x0C126294, 0x0C12629A),
    (0x0C1012DC, 0x0C1012EE),
    (0x0C1037C6, 0x0C1037D6),
    (0x0C1261EE, 0x0C1261F2),
    (0x0C126EA8, 0x0C126F8C),
    (0x0C126FB4, 0x0C126FF2),
    (0x0C1B60C0, 0x0C1B60CA),
]
EXPECTED = """
0c102bcc push {r4, lr}
0c102bce ldr r4, [pc, #0x3c]
0c102bd0 ldr r2, [r4]
0c102bd2 cbz r2, #0xc102bf8
0c102bd4 movs r0, #1
0c102bd6 ldr r3, [pc, #0x38]
0c102bd8 ldr r1, [pc, #0x38]
0c102bda ldrb r2, [r3]
0c102bdc strb r0, [r1]
0c102bde cmp r2, #2
0c102be0 beq #0xc102bea
0c102be2 movs r2, #2
0c102be4 strb r2, [r3]
0c102be6 bl #0xc1025d0
0c102bea ldr r0, [r4]
0c102bec movw r1, #0x2710
0c102bf0 pop.w {r4, lr}
0c102bf4 b.w #0xc1ad398
0c102bf8 mov r1, r2
0c102bfa ldr r0, [pc, #0x1c]
0c102bfc bl #0xc1accd8
0c102c00 str r0, [r4]
0c102c02 cmp r0, #0
0c102c04 bne #0xc102bd4
0c102c06 ldr r0, [pc, #0x14]
0c102c08 bl #0xc1b60c0
0c125564 ldr r0, [pc, #0]
0c125566 bx lr
0c12556c ldr r0, [pc, #0]
0c12556e bx lr
0c125574 ldr r0, [pc, #0]
0c125576 bx lr
0c126600 push {r4, lr}
0c126602 ldr r4, [pc, #0x88]
0c126604 ldr r3, [r4, #0x78]
0c126606 ldrb.w r0, [r4, #0x20]
0c12660a cmp r3, #9
0c12660c ble #0xc126616
0c12660e cmp r0, #1
0c126610 beq #0xc126654
0c126612 cmp r0, #2
0c126614 beq #0xc126618
0c126616 pop {r4, pc}
0c126618 ldr.w r3, [r4, #0x80]
0c12661c cmp r3, #0
0c12661e it lt
0c126620 rsblt r3, r3, #0
0c126622 cmp r3, #0x3b
0c126624 ble #0xc126616
0c126626 movs r3, #1
0c126628 ldr r2, [pc, #0x64]
0c12662a ldr r1, [pc, #0x68]
0c12662c ldr r0, [pc, #0x68]
0c12662e bl #0xc1435a8
0c126632 ldrb.w r3, [r4, #0x20]
0c126636 mov.w r1, #0x3e800000
0c12663a cmp r3, #1
0c12663c it ne
0c12663e movne r3, #1
0c126640 ldr r2, [pc, #0x58]
0c126642 it ne
0c126644 strbne.w r3, [r4, #0x20]
0c126648 ldr r3, [pc, #0x54]
0c12664a movs r0, #1
0c12664c str r1, [r4, #0x24]
0c12664e str r2, [r4, #0x28]
0c126650 str r3, [r4, #0x2c]
0c126652 pop {r4, pc}
0c126654 ldr.w r3, [r4, #0x80]
0c126658 adds r3, #0x1e
0c12665a cmp r3, #0x3c
0c12665c bhi #0xc126616
0c12665e movs r3, #2
0c126660 ldr r2, [pc, #0x2c]
0c126662 ldr r1, [pc, #0x30]
0c126664 ldr r0, [pc, #0x30]
0c126666 bl #0xc1435a8
0c12666a ldrb.w r3, [r4, #0x20]
0c12666e mov.w r1, #0x3e800000
0c126672 cmp r3, #2
0c126674 it ne
0c126676 movne r3, #2
0c126678 ldr r2, [pc, #0x20]
0c12667a it ne
0c12667c strbne.w r3, [r4, #0x20]
0c126680 ldr r3, [pc, #0x1c]
0c126682 movs r0, #2
0c126684 str r1, [r4, #0x24]
0c126686 str r2, [r4, #0x28]
0c126688 str r3, [r4, #0x2c]
0c12668a pop {r4, pc}
0c126b58 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c126b5c vpush {d8}
0c126b60 ldr r5, [pc, #0x2f8]
0c126b62 ldr.w sl, [pc, #0x334]
0c126b66 mov r6, r0
0c126b68 mov.w r1, #-1
0c126b6c ldr r0, [r5]
0c126b6e sub sp, #0x2c
0c126b70 bl #0xc1acb04
0c126b74 ldr.w r3, [sl, #4]
0c126b78 cmp r3, #0
0c126b7a bne.w #0xc126dae
0c126b7e ldr r4, [pc, #0x2e0]
0c126b80 mov.w r1, #-1
0c126b84 ldr r0, [r5]
0c126b86 bl #0xc1acb04
0c126b8a ldr.w r7, [r4, #0x90]
0c126b8e ldr r0, [r5]
0c126b90 bl #0xc1acb28
0c126b94 lsls r3, r7, #0x1e
0c126b96 bmi #0xc126bc4
0c126b98 ldr r3, [pc, #0x2c8]
0c126b9a ldr r2, [r3, #0xc]
0c126b9c cbz r2, #0xc126ba4
0c126b9e ldrh r2, [r3, #4]
0c126ba0 cmp r6, r2
0c126ba2 bhs #0xc126bb6
0c126ba4 ldr r0, [r5]
0c126ba6 bl #0xc1acb28
0c126baa movs r0, #0
0c126bac add sp, #0x2c
0c126bae vpop {d8}
0c126bb2 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c126bb6 movs r2, #0
0c126bb8 vldr s0, [r3]
0c126bbc str r2, [r3, #0xc]
0c126bbe bl #0xc1266a4
0c126bc2 b #0xc126ba4
0c126bc4 bl #0xc125564
0c126bc8 mov r7, r0
0c126bca bl #0xc12556c
0c126bce mov sb, r0
0c126bd0 bl #0xc125574
0c126bd4 mov.w fp, #0
0c126bd8 mov.w r1, #-1
0c126bdc mov r8, r0
0c126bde ldr r0, [r5]
0c126be0 bl #0xc1acb04
0c126be4 ldr r0, [r5]
0c126be6 str.w fp, [r4, #0x90]
0c126bea bl #0xc1acb28
0c126bee movs r2, #1
0c126bf0 ldrb.w r3, [r4, #0x88]
0c126bf4 strb.w r2, [r4, #0x89]
0c126bf8 cmp r3, #0
0c126bfa beq.w #0xc126dd0
0c126bfe ldr r2, [r7, #0x14]
0c126c00 ldr r1, [r4, #0x7c]
0c126c02 eor.w r3, r2, r2, asr #31
0c126c06 sub.w r3, r3, r2, asr #31
0c126c0a subs r3, r3, r1
0c126c0c cmp r3, #0
0c126c0e it lt
0c126c10 rsblt r3, r3, #0
0c126c12 cmp.w r3, #0x320
0c126c16 bge.w #0xc126f8c
0c126c1a ldr r2, [r4, #0x78]
0c126c1c ldr r1, [pc, #0x248]
0c126c1e str.w fp, [r4, #0x84]
0c126c22 smull r3, r1, r1, r2
0c126c26 asrs r3, r2, #0x1f
0c126c28 rsb r3, r3, r1, asr #2
0c126c2c add.w r3, r3, r3, lsl #2
0c126c30 sub.w r3, r2, r3, lsl #1
0c126c34 adds r2, #1
0c126c36 str r2, [r4, #0x78]
0c126c38 cmp r2, #0xa
0c126c3a ldr r1, [r7, #0x14]
0c126c3c add.w r3, r4, r3, lsl #2
0c126c40 mov ip, r2
0c126c42 it ge
0c126c44 movge.w ip, #0xa
0c126c48 cmp r2, #0
0c126c4a str r1, [r3, #0x50]
0c126c4c mov r3, fp
0c126c4e ble.w #0xc127024
0c126c52 mov r0, fp
0c126c54 mov r2, fp
0c126c56 mov r1, fp
0c126c58 add.w r1, r4, r1, lsl #2
0c126c5c ldr r1, [r1, #0x50]
0c126c5e adds r3, #1
0c126c60 cmp r1, #0
0c126c62 uxtb r3, r3
0c126c64 add r0, r1
0c126c66 it lt
0c126c68 rsblt r1, r1, #0
0c126c6a cmp ip, r3
0c126c6c add r2, r1
0c126c6e mov r1, r3
0c126c70 bgt #0xc126c58
0c126c72 udiv r2, r2, ip
0c126c76 sdiv r3, r0, ip
0c126c7a strd r2, r3, [r4, #0x7c]
0c126c7e ldr r1, [r7, #0x14]
0c126c80 ldr r0, [pc, #0x1e8]
0c126c82 str r1, [sp]
0c126c84 ldr r1, [pc, #0x1e8]
0c126c86 bl #0xc1435a8
0c126c8a bl #0xc126600
0c126c8e cmp r0, #1
0c126c90 beq.w #0xc127018
0c126c94 cmp r0, #2
0c126c96 bne.w #0xc126b98
0c126c9a ldr.w r2, [r8, #4]
0c126c9e ldr r3, [r4, #0x48]
0c126ca0 subs r3, r2, r3
0c126ca2 cmp r3, #0xc7
0c126ca4 str r3, [sp, #0x1c]
0c126ca6 bls.w #0xc126b98
0c126caa ldrb.w r3, [sb, #0x11]
0c126cae cmp r3, #0
0c126cb0 beq.w #0xc126e54
0c126cb4 ldrb.w fp, [r8, #0x11]
0c126cb8 ldr r2, [r7, #0x14]
0c126cba ldrb.w r3, [r8, #0x10]
0c126cbe ldrh.w sl, [r8, #0xe]
0c126cc2 str r2, [sp, #0x14]
0c126cc4 ldr.w r2, [sb, #8]
0c126cc8 strh.w r3, [r4, #0x40]
0c126ccc ldrb.w r3, [r8, #0x11]
0c126cd0 str r2, [sp, #0x18]
0c126cd2 strh.w r3, [r4, #0x42]
0c126cd6 ldrh.w r3, [r8, #0xe]
0c126cda add.w r0, sb, #0x26
0c126cde strh.w r3, [r4, #0x44]
0c126ce2 ldr.w r3, [r8, #4]
0c126ce6 str r3, [r4, #0x48]
0c126ce8 ldr.w r3, [r8, #8]
0c126cec str r3, [r4, #0x4c]
0c126cee bl #0xc129c0c
0c126cf2 cmp r0, #0
0c126cf4 beq.w #0xc126b98
0c126cf8 bl #0xc131174
0c126cfc cmp r0, #0
0c126cfe beq.w #0xc126b98
0c126d02 vldr s15, [sp, #0x14]
0c126d06 vldr s13, [pc, #0x16c]
0c126d0a vldr s14, [sp, #0x18]
0c126d0e vcvt.f32.s32 s15, s15
0c126d12 mul sl, fp, sl
0c126d16 ldr r3, [sp, #0x1c]
0c126d18 vcvt.f32.u32 s14, s14
0c126d1c mul r3, r3, sl
0c126d20 vmul.f32 s15, s15, s13
0c126d24 vmov s0, r3
0c126d28 vmul.f32 s15, s15, s14
0c126d2c vcvt.f32.u32 s0, s0
0c126d30 ldr r0, [pc, #0x144]
0c126d32 vdiv.f32 s0, s15, s0
0c126d36 bl #0xc10174c
0c126d3a vldr s13, [r4, #0x8c]
0c126d3e vldr s11, [r4, #0x3c]
0c126d42 vmov.f32 s12, #5.000000e-01
0c126d46 vldr s14, [r4]
0c126d4a vldr s15, [r4, #4]
0c126d4e vfma.f32 s13, s11, s12
0c126d52 vadd.f32 s15, s14, s15
0c126d56 vcmpe.f32 s13, s15
0c126d5a vmrs apsr_nzcv, fpscr
0c126d5e vstr s13, [r4, #0x8c]
0c126d62 ble.w #0xc126fc8
0c126d66 vstr s15, [r4, #0x8c]
0c126d6a vldr s13, [pc, #0x138]
0c126d6e vmul.f32 s15, s15, s13
0c126d72 vmul.f32 s14, s14, s13
0c126d76 vcvt.s32.f32 s15, s15
0c126d7a vcvt.s32.f32 s14, s14
0c126d7e ldr r1, [sp, #0x1c]
0c126d80 ldr r3, [r7, #0x14]
0c126d82 ldr r2, [r7, #8]
0c126d84 ldr r0, [pc, #0xf4]
0c126d86 vstr s15, [sp, #0xc]
0c126d8a vstr s14, [sp, #8]
0c126d8e strd sl, r1, [sp]
0c126d92 ldr r1, [pc, #0xec]
0c126d94 bl #0xc1435a8
0c126d98 ldr.w r0, [r4, #0x8c]
0c126d9c bl #0xc1b5690
0c126da0 vmov d0, r0, r1
0c126da4 bl #0xc101638
0c126da8 bl #0xc125c98
0c126dac b #0xc126b98
0c126dae ldr.w r2, [sl]
0c126db2 mov r3, r6
0c126db4 str r2, [sp]
0c126db6 ldr r1, [pc, #0xcc]
0c126db8 ldr r2, [pc, #0xcc]
0c126dba ldr r0, [pc, #0xd0]
0c126dbc bl #0xc1435a8
0c126dc0 ldr.w r3, [sl]
0c126dc4 cmp r6, r3
0c126dc6 blo.w #0xc126b7e
0c126dca bl #0xc126504
0c126dce b #0xc126b7e
0c126dd0 strb.w r2, [r4, #0x88]
0c126dd4 mov r2, r4
0c126dd6 str r3, [r4, #0x78]
0c126dd8 str.w r3, [r4, #0x84]
0c126ddc ldr r3, [r7, #0x14]
0c126dde add.w r1, r4, #0x74
0c126de2 cmp r3, #0
0c126de4 it lt
0c126de6 rsblt r3, r3, #0
0c126de8 str r3, [r4, #0x7c]
0c126dea ldr r3, [r7, #0x14]
0c126dec str.w r3, [r4, #0x80]
0c126df0 ldrb.w r3, [r8, #0x10]
0c126df4 strh.w r3, [r4, #0x40]
0c126df8 ldrb.w r3, [r8, #0x11]
0c126dfc strh.w r3, [r4, #0x42]
0c126e00 ldrh.w r3, [r8, #0xe]
0c126e04 strh.w r3, [r4, #0x44]
0c126e08 ldr.w r3, [r8, #4]
0c126e0c str r3, [r4, #0x48]
0c126e0e ldr.w r3, [r8, #8]
0c126e12 str r3, [r2, #0x4c]!
0c126e16 ldr r3, [r7, #0x14]
0c126e18 str r3, [r2, #4]!
0c126e1c cmp r1, r2
0c126e1e bne #0xc126e16
0c126e20 mov.w r8, #0
0c126e24 ldr r2, [r7, #8]
0c126e26 ldr r1, [pc, #0x68]
0c126e28 ldr r0, [pc, #0x68]
0c126e2a bl #0xc1435a8
0c126e2e ldr r3, [r7, #0x14]
0c126e30 str.w r8, [sp, #0x24]
0c126e34 cmp r3, #0
0c126e36 it lt
0c126e38 rsblt r3, r3, #0
0c126e3a cmp r3, #0x32
0c126e3c strh.w r8, [sp, #0x22]
0c126e40 bgt #0xc126ea8
0c126e42 ldr.w r3, [sl, #4]
0c126e46 cmp r3, #0
0c126e48 beq.w #0xc126b98
0c126e4c movs r3, #0
0c126e4e strb.w r3, [r4, #0x88]
0c126e52 b #0xc126b98
0c126e54 mov.w fp, #1
0c126e58 b #0xc126cb8
0c126f8c ldr r3, [r7, #8]
0c126f8e ldr.w r1, [r4, #0x80]
0c126f92 str r2, [sp]
0c126f94 ldr.w r2, [r4, #0x84]
0c126f98 str r1, [sp, #4]
0c126f9a ldr r0, [pc, #0x94]
0c126f9c ldr r1, [pc, #0x94]
0c126f9e str r2, [sp, #8]
0c126fa0 bl #0xc1435a8
0c126fa4 ldr.w r3, [r4, #0x84]
0c126fa8 adds r3, #1
0c126faa cmp r3, #3
0c126fac bhi #0xc126ff2
0c126fae str.w r3, [r4, #0x84]
0c126fb2 b #0xc126b98
0c126ff2 ldr r1, [pc, #0x44]
0c126ff4 ldr r0, [pc, #0x44]
0c126ff6 str.w fp, [r4, #0x84]
0c126ffa bl #0xc1435a8
0c126ffe ldr r3, [pc, #0x40]
0c127000 ldrb r3, [r3]
0c127002 cmp r3, #1
0c127004 bne.w #0xc126b98
0c127008 movs r0, #2
0c12700a bl #0xc1264bc
0c12700e bl #0xc1a0a1c
0c127012 bl #0xc10444c
0c127016 b #0xc126b98
0c127018 ldr.w r2, [r8, #4]
0c12701c ldr r3, [r4, #0x48]
0c12701e subs r3, r2, r3
0c127020 str r3, [sp, #0x1c]
0c127022 b #0xc126caa
0c127024 mov r2, fp
0c127026 b #0xc126c7a
0c1276c8 push {r4, r5, lr}
0c1276ca mov r4, r0
0c1276cc ldr r5, [pc, #0x14]
0c1276ce sub sp, #0xc
0c1276d0 ldr r2, [pc, #0x14]
0c1276d2 ldr r3, [r5]
0c1276d4 ldr r1, [pc, #0x14]
0c1276d6 ldr r0, [pc, #0x18]
0c1276d8 str r4, [sp]
0c1276da bl #0xc1435a8
0c1276de str r4, [r5]
0c1276e0 add sp, #0xc
0c1276e2 pop {r4, r5, pc}
0c1276f4 ldr r3, [pc, #4]
0c1276f6 ldr r0, [r3]
0c1276f8 bx lr
0c127700 ldr r2, [pc, #0x10]
0c127702 movs r0, #0
0c127704 ldr r3, [r2]
0c127706 cmp r3, #0
0c127708 itt gt
0c12770a addgt.w r3, r3, #-1
0c12770e strgt r3, [r2]
0c127710 bx lr
0c126294 mov r0, sl
0c126296 bl #0xc126b58
0c1012dc bl #0xc1276f4
0c1012e0 cbz r0, #0xc1012ee
0c1012e2 ldr r3, [pc, #0x20]
0c1012e4 mov.w r0, #-1
0c1012e8 ldr r3, [r3, #0x10]
0c1012ea str r3, [r5]
0c1012ec b #0xc101296
0c1037c6 movs r0, #0x32
0c1037c8 bl #0xc1276c8
0c1037cc b #0xc1036fa
0c1037ce movs r0, #0x32
0c1037d0 bl #0xc1276c8
0c1037d4 b #0xc103782
0c1261ee bl #0xc127700
0c126ea8 mov r1, r8
0c126eaa mov r0, r8
0c126eac bl #0xc1a5c7c
0c126eb0 mov r2, r0
0c126eb2 mov r1, r8
0c126eb4 mov r0, r8
0c126eb6 mov r8, r2
0c126eb8 bl #0xc1a5c28
0c126ebc cmp.w r8, #0xff
0c126ec0 bne.w #0xc126fe2
0c126ec4 movs r3, #1
0c126ec6 str.w r3, [sl, #4]
0c126eca ldr r3, [sp, #0x24]
0c126ecc str.w r3, [sl, #8]
0c126ed0 ldrh.w r3, [sp, #0x22]
0c126ed4 strh.w r3, [sl, #0xc]
0c126ed8 add.w r3, r6, #0xc
0c126edc str.w r3, [sl]
0c126ee0 bl #0xc1a84ec
0c126ee4 ldr.w r3, [sb, #8]
0c126ee8 vldr s13, [r4]
0c126eec vmov s12, r3
0c126ef0 vcvt.f32.u32 s12, s12
0c126ef4 bic r3, r0, #1
0c126ef8 add.w r0, r3, r0, lsr #1
0c126efc lsls r0, r0, #2
0c126efe vmov s14, r0
0c126f02 vldr s9, [pc, #-0x68]
0c126f06 vmul.f32 s12, s12, s13
0c126f0a vcvt.f32.u32 s11, s14
0c126f0e vldr s15, [r7, #0x14]
0c126f12 vdiv.f32 s14, s9, s12
0c126f16 vcvt.f32.s32 s15, s15
0c126f1a vmul.f32 s14, s14, s11
0c126f1e vsub.f32 s15, s14, s15
0c126f22 vldr s10, [pc, #-0x84]
0c126f26 vdiv.f32 s11, s14, s15
0c126f2a vadd.f32 s16, s13, s10
0c126f2e vmul.f32 s11, s11, s13
0c126f32 vcmpe.f32 s11, s16
0c126f36 vmrs apsr_nzcv, fpscr
0c126f3a ble #0xc126fb4
0c126f3c vldr s11, [pc, #-0x9c]
0c126f40 vcvt.s32.f32 s15, s15
0c126f44 vmul.f32 s13, s13, s11
0c126f48 vmov r7, s15
0c126f4c vstr s15, [sp, #8]
0c126f50 vcvt.s32.f32 s15, s12
0c126f54 vcvt.s32.f32 s14, s14
0c126f58 vmov r2, s15
0c126f5c vcvt.s32.f32 s15, s13
0c126f60 vstr s14, [sp, #4]
0c126f64 vmov r3, s15
0c126f68 ldr r1, [pc, #0xbc]
0c126f6a str r0, [sp]
0c126f6c ldr r0, [pc, #0xbc]
0c126f6e bl #0xc1435a8
0c126f72 vmov r0, s16
0c126f76 bl #0xc1b5690
0c126f7a vmov d0, r0, r1
0c126f7e bl #0xc101638
0c126f82 bl #0xc125c98
0c126f86 str.w r7, [sl, #0x10]
0c126f8a b #0xc126e42
0c126fb4 vsub.f32 s16, s13, s10
0c126fb8 vcmpe.f32 s11, s16
0c126fbc vmrs apsr_nzcv, fpscr
0c126fc0 it pl
0c126fc2 vmovpl.f32 s16, s11
0c126fc6 b #0xc126f3c
0c126fc8 vldr s15, [r4, #8]
0c126fcc vadd.f32 s15, s14, s15
0c126fd0 vcmpe.f32 s13, s15
0c126fd4 vmrs apsr_nzcv, fpscr
0c126fd8 bmi.w #0xc126d66
0c126fdc vmov.f32 s15, s13
0c126fe0 b #0xc126d6a
0c126fe2 mov r3, r0
0c126fe4 mov r2, r8
0c126fe6 add.w r1, sp, #0x22
0c126fea add r0, sp, #0x24
0c126fec bl #0xc0a7ee0
0c126ff0 b #0xc126ec4
0c1b60c0 push {r0}
0c1b60c2 ldr r0, [pc, #8]
0c1b60c4 mov ip, r0
0c1b60c6 pop {r0}
0c1b60c8 bx ip
"""
POOLS = [
    (0x0E9304, (0x201002D8,)),
    (
        0x0EAC0C,
        (
            0x20100404,
            0x200CC39E,
            0x20100250,
            0x2C21E598,
            0x2C1C0D58,
        ),
    ),
    (0x10D568, (0x201051B8,)),
    (0x10D570, (0x20105160,)),
    (0x10D578, (0x2010518C,)),
    (
        0x10E68C,
        (
            0x20105558,
            0x2C1C2664,
            0xFFC072F0,
            0x00031502,
            0x3B03126F,
            0x3ECCCCCD,
        ),
    ),
    (
        0x10EE5C,
        (
            0x20105524,
            0x20105558,
            0x20105540,
            0x66666667,
            0x000A0102,
            0xFFC0747C,
            0x358637BD,
            0x2010557C,
            0x000B2902,
            0xFFC074B8,
            0xFFC07380,
            0x2C1C2700,
            0x00079102,
            0xFFC073B8,
            0x00096502,
            0x20105528,
            0x49742400,
            0x3BC49BA6,
            0x4B189680,
        ),
    ),
    (
        0x10F028,
        (
            0xFFC07334,
            0x00071D02,
            0x00098102,
            0xFFC073EC,
            0xFFC07450,
            0x0009A502,
            0x201055F0,
        ),
    ),
    (
        0x10F6E4,
        (
            0x200CDA48,
            0x2C1C26D4,
            0xFFC072E0,
            0x0010A502,
        ),
    ),
    (0x10F6FC, (0x200CDA48,)),
    (0x10F714, (0x200CDA48,)),
    (0x19E0CC, (0x002B4A49,)),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def mode_after(mode, count, signed):
    if count >= 10:
        if mode == 1 and -30 <= signed <= 30:
            return 2
        if mode == 2 and abs(signed) > 59:
            return 1
    return mode


def pid_input(scale, d, rate, m0, m1, span, delta):
    # Finite positive nominal inputs only.
    den = ((m1 if m0 else 1) * span * delta) & 0xFFFFFFFF
    need(den > 0, "positive denominator in example")
    return f32(f32(f32(f32(d) * scale) * f32(rate)) / f32(den))


def ordinary(s, x):
    # Already primed, nonnegative count, small differences and sums.
    if abs(abs(x) - s["magnitude"]) >= 800:
        s["streak"] += 1
        if s["streak"] > 3:
            s["streak"] = 0
            return "fourth"
        return "skip"
    s["streak"] = 0
    i = s["count"]
    s["values"][i % 10] = x
    s["count"] = i + 1
    used = s["values"][: min(i + 1, 10)]
    total = sum(used)
    s["magnitude"] = sum(map(abs, used)) // len(used)
    s["signed"] = (-1 if total < 0 else 1) * (abs(total) // len(used))
    s["mode"] = mode_after(s["mode"], s["count"], s["signed"])
    return "accepted"


def synthetic(scale):
    state = {"count": 0, "streak": 0, "values": [19] * 10, "magnitude": 19, "signed": 19, "mode": 1}
    for x in [-61, 60] * 5:
        need(ordinary(state, x) == "accepted", "accepted series")
    need((state["magnitude"], state["signed"], state["mode"]) == (60, 0, 2), "signed truncation")
    for x in [860, -860, 860]:
        need(ordinary(state, x) == "skip", "threshold equality")
    need(
        ordinary(state, -860) == "fourth" and state["count"] == 10 and state["streak"] == 0,
        "fourth without external action",
    )
    need(ordinary(state, 859) == "accepted" and state["values"][0] == 859, "modulo ten")
    need((state["magnitude"], state["signed"], state["mode"]) == (140, 91, 1), "replacement")
    need([mode_after(1, 10, v) for v in (-31, -30, 30, 31)] == [1, 2, 2, 1], "enter band")
    need([mode_after(2, 10, v) for v in (-60, -59, 59, 60)] == [1, 2, 2, 1], "exit band")
    need(mode_after(1, 9, 0) == 1, "no early switch")
    for mode, step, passes in ((1, 199, True), (2, 199, False), (2, 200, True)):
        need((mode == 1 or (mode == 2 and step > 199)) == passes, "interval gate")
    need(
        [bits(pid_input(scale, -75, 48000, m, 2, 240, 200)) for m in (0, 1)]
        == [0xB89D4951, 0xB81D4951],
        "selector and scale",
    )
    print("After 10: magnitudes 60, signed 0, mode 2. After replacement: 140, 91, mode 1.")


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
    need(actual == EXPECTED.strip().splitlines(), "ordered playback data flow")
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(words == wanted and len(words) == 48, "all 48 directly addressed words")
    need(words[0x19E0CC] == 0x002B4A49, "terminal veneer")
    terminal.verify(d)
    scale = unpack_from("<f", d, 0x10EE74)[0]
    need(scale == f32(1e-6), "sample scale")
    need(words[0x10EE68] == 0x66666667, "signed quotient reciprocal")
    for k in (0, 1, 9, 10, 11, 101, 2**31 - 1):
        need((k * words[0x10EE68]) >> 34 == k // 10, "nominal quotient")
    synthetic(scale)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
