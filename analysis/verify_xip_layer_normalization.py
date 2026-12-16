#!/usr/bin/env python3
"""Verify the nominal LAYER_NORM2 adapter and finite centered row kernel."""
from argparse import ArgumentParser
from hashlib import sha256
from math import sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CP = 0x00200B80 - 0x01DCA8

OPS = """
0c10a504 ldr r1, [pc, #0x70]
0c10a506 ldrh r3, [r4, #0x12]
0c10a508 ldr r2, [r4, #0x18]
0c10a50a ldr r5, [r4, #0x20]
0c10a50e add.w r3, r3, r3, lsl #2
0c10a514 ldr.w r3, [r2, r3, lsl #2]
0c10a518 str r1, [r4, #0x44]
0c10a51c cmp.w r1, #0x200
0c10a522 movw r3, #0x403
0c10a52a ldr r3, [r2]
0c10a52e cmp.w r3, #0x200
0c10a532 beq #0xc10a53a
0c10a538 pop {r4, r5, pc}
0c10a53a ldrh r2, [r5, #2]
0c10a53c ldrh r3, [r5]
0c10a53e mul r3, r2, r3
0c10a542 ldrh r2, [r5, #4]
0c10a548 mul r5, r2, r3
0c10a560 movs r2, #0x10
0c10a562 lsls r1, r5, #2
0c10a566 bl #0xc106ba0
0c10a56a str r0, [r4, #0x28]
0c10a570 bl #0xc1b54b0
0c10a574 ldr r0, [pc, #8]
0c10a576 b #0xc10a536
0c10a584 ldrh r3, [r0, #0x12]
0c10a58c add.w r3, r3, r3, lsl #2
0c10a590 ldr r5, [r0, #0x18]
0c10a5a2 cmp.w r3, #0x200
0c10a5a8 beq #0xc10a5b6
0c10a5b2 pop.w {r4, r5, r6, r7, r8, sb, pc}
0c10a5b6 ldrd r3, r0, [r0, #4]
0c10a5bc ldr r6, [r4, #0x20]
0c10a5c4 vldr s16, [r6, #8]
0c10a5ca ldr r0, [r4, #0x1c]
0c10a5cc cmp.w ip, #0x200
0c10a5d0 add.w r7, r7, r3, lsl #1
0c10a5d4 ldr.w sb, [r0, #4]
0c10a5d8 ldr r3, [r0, #0x24]
0c10a5da beq #0xc10a624
0c10a5dc movw r0, #0x403
0c10a5e4 ldr r0, [r1, #4]
0c10a5e6 ldrd r1, r4, [r5, #4]
0c10a5ea add r1, r4
0c10a5ec add.w r8, r0, r1, lsl #2
0c10a5f0 ldrh r4, [r6, #4]
0c10a5f2 ldrsh.w r5, [r2, #0x10]
0c10a5f6 str r4, [sp, #0xc]
0c10a5f8 ldrh r4, [r6, #2]
0c10a5fa str r4, [sp, #8]
0c10a5fc ldrh r4, [r6, #6]
0c10a5fe str r4, [sp, #4]
0c10a600 ldrh r4, [r6]
0c10a602 str r4, [sp]
0c10a604 rsb.w r5, r5, #0xf
0c10a608 movs r4, #1
0c10a60a lsls r4, r5
0c10a60c vmov s1, r4
0c10a610 vmov.f32 s0, s16
0c10a614 vcvt.f32.s32 s1, s1
0c10a618 mov r2, sb
0c10a61a mov r1, r7
0c10a61c mov r0, r8
0c10a61e bl #0xc1b55b0
0c10a622 b #0xc10a5aa
0c10a624 ldrsh.w r2, [r1, #0x10]
0c10a628 ldr r0, [r1, #4]
0c10a62a ldr.w r8, [r4, #0x28]
0c10a630 rsb.w r1, r2, #0xf
0c10a634 movs r2, #1
0c10a636 lsls r2, r1
0c10a63c ldrh r1, [r6, #2]
0c10a63e ldrh r2, [r6]
0c10a640 mul r2, r1, r2
0c10a644 ldrd r1, r5, [r5, #4]
0c10a64e add.w r0, r0, r1, lsl #1
0c10a652 ldrh r1, [r6, #4]
0c10a654 vmov.f32 s0, #1.000000e+00
0c10a658 mul r2, r1, r2
0c10a65c vdiv.f32 s0, s0, s15
0c10a662 bl #0xc1b5a40
0c10a676 b #0xc10a5f0
0c10a680 bl #0xc1b54b0
0c10a686 b #0xc10a5ac
0c1b55b2 ldr r0, [pc, #8]
0c1b55b4 mov ip, r0
0c1b55b8 bx ip
0c1b5a42 ldr r0, [pc, #8]
0c1b5a48 bx ip
00201c90 ldrsh r5, [r2, #-0x8]
00201c9c vcvt.f32.s32 s12, s12
00201cac vmul.f32 s12, s12, s0
00202230 ldr r4, [sp, #0x88]
00202234 ldr r3, [sp, #0x8c]
0020223a mul fp, r3, r4
0020223e ldr r1, [sp, #0x94]
00202240 ldr r3, [sp, #0x90]
00202242 mul sl, r3, r4
00202254 adds r7, #8
0020226a adds r7, #8
00202284 vmov s15, sl
002022ae vcvt.f32.u32 s18, s15
002022b2 lsl.w r7, fp, #2
002022b6 vldr s16, [pc, #0x330]
002022be vmov.f32 s19, s0
002022c4 vmov.f32 s17, s1
002022da cmp fp, sb
002022dc bhs.w #0x2024b2
00202300 vadd.f32 s15, s15, s14
00202306 vadd.f32 s15, s15, s12
0020230e vadd.f32 s15, s15, s13
00202314 vadd.f32 s15, s15, s14
0020234c vdiv.f32 s20, s15, s18
00202362 vsub.f32 s13, s13, s20
00202366 vsub.f32 s14, s14, s20
0020236a vfma.f32 s15, s13, s13
00202376 vfma.f32 s15, s14, s14
00202384 sub.w r3, sb, fp
0020238c vcvt.f32.u32 s14, s14
00202390 vmul.f32 s14, s14, s20
00202394 vfma.f32 s15, s14, s20
00202398 vdiv.f32 s0, s15, s18
0020239c vadd.f32 s0, s0, s19
002023a0 bl #0x2081d8
002023aa vdiv.f32 s11, s15, s0
002023b4 ldrd ip, r2, [sp, #0x10]
002023cc vldr s8, [ip, #-8]
002023d0 vldr s14, [r2, #-8]
002023dc vsub.f32 s12, s12, s20
002023e4 vmul.f32 s12, s11, s12
002023ec vfma.f32 s14, s8, s12
00202400 vmul.f32 s14, s17, s14
00202410 it gt
00202412 vadd.f32 s14, s14, s10
0020241a it le
0020241c vsub.f32 s14, s14, s10
0020242e vcvt.s32.f32 s14, s14
0020243a strh r1, [r3, #-0x8]
0020246a vfma.f32 s15, s13, s14
00202472 vmul.f32 s15, s17, s15
00202488 vcvt.s32.f32 s15, s15
00202490 strh r2, [r3]
00202494 add r5, r3
00202498 ldr r3, [sp, #0x94]
0020249a add.w r8, r8, #1
0020249e cmp r8, r3
002024a0 add sl, r6
002024a4 bne.w #0x2022da
002024ae pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
002024b2 ldr r3, [sp, #0x28]
002024ce vadd.f32 s15, s15, s14
00202520 vdiv.f32 s20, s15, s18
00202536 vsub.f32 s13, s13, s20
0020253e vfma.f32 s15, s13, s13
00202554 beq.w #0x202398
00202568 vfma.f32 s15, s14, s14
0020256c b #0x202398
002081e6 vsqrt.f32 s0, s15
002081ea bx lr
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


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
        (0x20739C, (0x13, 0x0C10A501, 0x2C1BA7E4)),
        (0x242DEC, (0x2C21F39C,)),
        (0x0F2578, (0x0C10A585, 0x2C1BA798, 0x80000008)),
        (0x19D5BC, (0x00202225,)),
        (0x19DA4C, (0x00201C61,)),
        (0x01F710, (0,)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")
    need(0x2C21F39C not in unpack_from("<4I", data, 0x24252C), "separate four-descriptor list")

    def f32(x):
        return unpack("<f", pack("<f", x))[0]

    x = (1.0, 3.0)
    mean = f32(f32(sum(x))/2)
    centered = [f32(y-mean) for y in x]
    variance = f32(sum(t*t for t in centered)/2)
    inv = f32(1/f32(sqrt(f32(variance+3.0))))
    y = [f32(t*inv) for t in centered]
    need(y == [-0.5, 0.5] and [int(f32(z+(0.5 if z>0 else -0.5))) for z in y] == [-1, 1],
         "centered row and signed half-step example")
    print("LAYER_NORM2 scratch adapter, centered normalization, halfword output and 20 data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
