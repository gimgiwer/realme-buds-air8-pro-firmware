#!/usr/bin/env python3
"""Check the CP8 15+15 merges and their shared sequence of fifteen Q31 rotations."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path

import verify_cp8_r240_twiddle_replay as factory
import verify_cp8_radix5_input_normalization as prep
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
OPS = """
00201940 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
00201944 ldr r3, [r0]
00201946 sub sp, #0x84
00201948 cmp r3, #0xf0
0020194a str r0, [sp, #0xc]
0020194c str r1, [sp, #0x70]
0020194e beq #0x201964
00201950 cmp.w r3, #0x1e0
00201954 beq.w #0x203084
00201958 cmp r3, #0x78
0020195a beq.w #0x2025b6
002025b6 ldr r3, [pc, #0x18]
002025b8 sub.w r7, r2, #0x50
002025bc str r3, [sp, #0x38]
002025be sub.w r3, r2, #0x48
002025c2 str r3, [sp, #0x44]
002025c4 movs r3, #0
002025c6 str r7, [sp, #4]
002025c8 strd r3, r3, [sp, #0x78]
002025cc str r3, [sp, #0x34]
002025ce b #0x2025fc
002025d4 ldr r3, [sp, #0x78]
002025d6 cmp r3, #2
002025d8 beq.w #0x202df6
002025dc ldr r3, [sp, #0x7c]
002025de cmp r3, #4
002025e0 beq.w #0x202e9c
002025e4 ldr r3, [sp, #4]
002025e6 adds r3, #0x28
002025e8 str r3, [sp, #4]
002025ea ldr r3, [sp, #0x44]
002025ec adds r3, #0x28
002025ee str r3, [sp, #0x44]
002025f0 ldr r3, [sp, #0x38]
002025f2 mov r2, r3
002025f4 ldr r3, [pc, #0x35c]
002025f6 cmp r2, r3
002025f8 beq.w #0x20195e
002025fc ldr r3, [sp, #0x34]
002025fe ldr r2, [sp, #0x38]
00202600 adds r3, #1
00202602 str r3, [sp, #0x34]
00202604 ldr r3, [sp, #4]
00202606 ldrb r1, [r2, #1]!
0020260a mov r5, r3
0020260c str r2, [sp, #0x38]
00202b68 ldr r3, [sp, #0x34]
00202b6a subs r2, r7, r2
00202b6c sub.w r4, lr, r4
00202b70 cmp r3, #3
00202b72 str r6, [r0, #0x58]
00202b74 str r1, [r0, #0x5c]
00202b76 str r5, [r0, #0x74]
00202b78 str r2, [r0, #0x68]
00202b7a str r4, [r0, #0x6c]
00202b7c bne.w #0x2025d4
00202de0 bne.w #0x202baa
00202de4 ldr r3, [sp, #0x78]
00202de6 adds r3, #1
00202de8 str r3, [sp, #0x78]
00202dea movs r3, #0
00202dec str r3, [sp, #0x34]
00202dee ldr r3, [sp, #0x78]
00202df0 cmp r3, #2
00202df2 bne.w #0x2025dc
00202df6 ldr r3, [sp, #0xc]
00202df8 ldr r2, [sp, #0x44]
00202dfa ldr.w r7, [r3, #0x108]
00202dfe add.w r6, r7, #0x20
00202e02 add.w r7, r7, #0x200
00202e06 ldr r5, [r2, #-0x4]
00202e0a ldr r4, [r2, #-0x80]
00202e0e ldr r0, [r2, #-0x7c]
00202e12 ldr r3, [r2, #-0x8]
00202e16 asr.w lr, r5, #1
00202e1a asrs r4, r4, #1
00202e1c asrs r0, r0, #1
00202e1e asrs r3, r3, #1
00202e20 str r3, [r2, #-0x8]
00202e24 str lr, [r2, #-0x4]
00202e28 str r4, [r2, #-0x80]
00202e2c str r0, [r2, #-0x7c]
00202e30 ldrd r5, r8, [r6, #-0x20]
00202e34 smull r1, ip, r5, lr
00202e38 smlal r1, ip, r3, r8
00202e3c smull r3, r5, r3, r5
00202e40 smull lr, r8, lr, r8
00202e44 subs.w r3, r3, lr
00202e48 sbc.w r5, r5, r8
00202e4c adds.w r3, r3, #0x40000000
00202e50 adc r5, r5, #0
00202e54 lsrs r3, r3, #0x1f
00202e56 adds.w r1, r1, #0x40000000
00202e5a orr.w r3, r3, r5, lsl #1
00202e5e adc ip, ip, #0
00202e62 lsrs r1, r1, #0x1f
00202e64 adds r2, #8
00202e66 orr.w r1, r1, ip, lsl #1
00202e6a subs r5, r4, r3
00202e6c adds r6, #0x20
00202e6e add r3, r4
00202e70 str r3, [r2, #-0x88]
00202e74 cmp r7, r6
00202e76 sub.w r3, r0, r1
00202e7a add r1, r0
00202e7c str r5, [r2, #-0x10]
00202e80 str r3, [r2, #-0xc]
00202e84 str r1, [r2, #-0x84]
00202e88 bne #0x202e06
00202e8a ldr r3, [sp, #0x7c]
00202e8c adds r3, #1
00202e8e str r3, [sp, #0x7c]
00202e90 movs r3, #0
00202e92 str r3, [sp, #0x78]
00202e94 ldr r3, [sp, #0x7c]
00202e96 cmp r3, #4
00202e98 bne.w #0x2025e4
00203084 ldr r3, [pc, #0x18]
00203086 str r3, [sp, #0x34]
00203088 sub.w r3, r2, #0x50
0020308c str r3, [sp]
0020308e sub.w r3, r2, #0x48
00203092 str r3, [sp, #0x48]
00203094 movs r3, #0
00203096 strd r3, r3, [sp, #0x78]
0020309a str r3, [sp, #0x74]
0020309c str r3, [sp, #0x28]
0020309e b #0x2030d4
002030a4 ldr r3, [sp, #0x74]
002030a6 cmp r3, #2
002030a8 beq.w #0x2038d0
002030ac ldr r3, [sp, #0x78]
002030ae cmp r3, #4
002030b0 beq.w #0x203974
002030b4 ldr r3, [sp, #0x7c]
002030b6 cmp r3, #4
002030b8 beq.w #0x203b5e
002030bc ldr r3, [sp]
002030be adds r3, #0x28
002030c0 str r3, [sp]
002030c2 ldr r3, [sp, #0x48]
002030c4 adds r3, #0x28
002030c6 str r3, [sp, #0x48]
002030c8 ldr r3, [sp, #0x34]
002030ca mov r2, r3
002030cc ldr r3, [pc, #0x35c]
002030ce cmp r2, r3
002030d0 beq.w #0x20195e
002030d4 ldr r3, [sp, #0x28]
002030d6 ldr r2, [sp, #0x34]
002030d8 adds r3, #1
002030da str r3, [sp, #0x28]
002030dc ldr r3, [sp]
002030de ldrb r1, [r2, #1]!
002030e2 mov r4, r3
002030e4 str r2, [sp, #0x34]
0020365a ldr r3, [sp, #0x28]
0020365c sub.w r1, lr, r1
00203660 sub.w r6, ip, r6
00203664 cmp r3, #3
00203666 str r4, [r0, #0x58]
00203668 str r2, [r0, #0x5c]
0020366a str r5, [r0, #0x74]
0020366c str r1, [r0, #0x68]
0020366e str r6, [r0, #0x6c]
00203670 bne.w #0x2030a4
002038ba bne.w #0x20368c
002038be ldr r3, [sp, #0x74]
002038c0 adds r3, #1
002038c2 str r3, [sp, #0x74]
002038c4 movs r3, #0
002038c6 str r3, [sp, #0x28]
002038c8 ldr r3, [sp, #0x74]
002038ca cmp r3, #2
002038cc bne.w #0x2030ac
002038d0 ldr r3, [sp, #0xc]
002038d2 ldr r2, [sp, #0x48]
002038d4 ldr.w r7, [r3, #0x108]
002038d8 add.w r6, r7, #0x80
002038dc add.w r7, r7, #0x800
002038e0 ldr r1, [r2, #-0x4]
002038e4 ldr r5, [r2, #-0x80]
002038e8 ldr r4, [r2, #-0x7c]
002038ec ldr r3, [r2, #-0x8]
002038f0 asr.w r8, r1, #1
002038f4 asrs r5, r5, #1
002038f6 asrs r4, r4, #1
002038f8 asrs r3, r3, #1
002038fa str r3, [r2, #-0x8]
002038fe str r8, [r2, #-0x4]
00203902 str r5, [r2, #-0x80]
00203906 str r4, [r2, #-0x7c]
0020390a ldrd r1, sb, [r6, #-0x80]
0020390e smull r0, ip, r1, r8
00203912 smlal r0, ip, r3, sb
00203916 smull r3, lr, r3, r1
0020391a smull r1, r8, r8, sb
0020391e subs r1, r3, r1
00203920 sbc.w lr, lr, r8
00203924 adds.w r1, r1, #0x40000000
00203928 adc lr, lr, #0
0020392c lsrs r1, r1, #0x1f
0020392e adds.w r3, r0, #0x40000000
00203932 orr.w r1, r1, lr, lsl #1
00203936 adc ip, ip, #0
0020393a lsrs r3, r3, #0x1f
0020393c adds r2, #8
0020393e orr.w r3, r3, ip, lsl #1
00203942 subs r0, r5, r1
00203944 adds r6, #0x80
00203946 add r1, r5
00203948 str r1, [r2, #-0x88]
0020394c cmp r7, r6
0020394e sub.w r1, r4, r3
00203952 add r3, r4
00203954 str r0, [r2, #-0x10]
00203958 str r1, [r2, #-0xc]
0020395c str r3, [r2, #-0x84]
00203960 bne #0x2038e0
00203962 ldr r3, [sp, #0x78]
00203964 adds r3, #1
00203966 str r3, [sp, #0x78]
00203968 movs r3, #0
0020396a str r3, [sp, #0x74]
0020396c ldr r3, [sp, #0x78]
0020396e cmp r3, #4
00203970 bne.w #0x2030b4
"""


def need(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def butterfly(left, right, root):
    """Signed halves, one rounding per complex component and wrapping sums."""
    a = tuple(x >> 1 for x in left)
    b = prep.multiply(tuple(x >> 1 for x in right), root)
    return tuple(tuple(prep.s32(x + sign*y) for x, y in zip(a, b, strict=True))
                 for sign in (1, -1))


def merge(work, roots, stride):
    for k in range(15):
        work[k], work[15+k] = butterfly(work[k], work[15+k], roots[stride*k])


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        at, text = line.split(" ", 1)
        pc = int(at, 16)
        ins = next(md.disasm(data[pc-VIEW:pc-VIEW+4], pc, count=1), None)
        need(ins is not None and f"{ins.mnemonic} {ins.op_str}" == text, line)
    common = []
    for size, step, end in ((120, 0x20, 0x200), (480, 0x80, 0x800)):
        # After each gather, compare with three and then with two groups.
        # The saved work cursor advances 40 bytes only on the next gather.
        seen = []
        inner = outer = 0
        for g in range(size//5):
            inner += 1
            if inner == 3:
                inner = 0
                outer += 1
                if outer == 2:
                    outer = 0
                    cursor = -0x48 + 40*g
                    for k, ptr in enumerate(range(step, end, step)):
                        p = cursor + k*8
                        seen.extend((p-0x80, p-8))
                        need((ptr-step)//8 == k*(size//30), "rotation index")
                        need((p+8-0x88, p+8-0x10) == (p-0x80, p-8), "same-slot writes")
        need(inner == outer == 0 and sorted(seen) == list(range(0, 8*size, 8)), "merge census")
        tw, _ = factory.roots(data, size)
        need(factory.signature(tw) == factory.CHECKS[size][1], "reconstructed rotation table")
        short = tw[0:15*(step//8):step//8]
        common.append(short)
        x = [(-3, -1)] * 15 + [(215, -465)] * 15
        merge(x, tw, step//8)
        need(x[0] == (105, -234) and x[15] == (-109, 232), "signed halves")
        need(x[7] == (-223, -132) and x[22] == (219, 130), "rotated sum and difference")
        need(x[14] == (-155, 205) and x[29] == (151, -207), "last pair")
        for k, (c, s) in enumerate(short):
            # Independent signed integer arithmetic for this small host example.
            u = (107*c + 233*s + (1 << 30)) // (1 << 31)
            v = (107*s - 233*c + (1 << 30)) // (1 << 31)
            need(x[k] == (-2+u, -1+v) and x[k+15] == (-2-u, -1-v), "signed reference")
        print(f"R={size}: {size//30} blocks of 30 pairs; table stride {step//8}")
    need(common[0] == common[1] and len(common[0]) == 15, "common local roots")
    need(common[0][7] == (224473078, -2135719516), "local k=7 pair")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
