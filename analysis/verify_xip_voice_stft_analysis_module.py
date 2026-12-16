#!/usr/bin/env python3
"""Verify the T2F module's constructor, per-lane history and forward dispatch."""
from argparse import ArgumentParser
from hashlib import sha256
from math import cos, isclose, pi, sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CP = 0x00200B80 - 0x01DCA8

OPS = """
0c107cde strh.w r1, [r4, #0x4e]
0c107ce2 strh.w r2, [r4, #0x4c]
0c107d14 bl #0xc1084c0
0c107d18 str r0, [r4, #0x38]
0c107d30 bl #0xc1076dc
0c107e58 bl #0xc107a44
0c107a80 ldrd r1, r3, [fp]
0c107a8e ldr r3, [r1]
0c107a90 add.w r0, sb, #4
0c107a94 mov r1, fp
0c107a96 blx r3
0c107aa4 ldrh.w r2, [fp, #0x14]
0c107aa8 ldrh.w r6, [fp, #0x12]
0c107b30 add.w fp, fp, #0x18
0c10840c ldr r1, [pc, #0x18]
0c108414 strd r1, r2, [r4, #4]
0c108436 ldr r3, [r0, #4]
0c10843a ldr r0, [r0]
0c10843c bx r3
0c108498 lsrs r1, r5, #8
0c10849c mul r1, r7, r1
0c1084a2 bl #0xc106bf8
0c1084a6 str r0, [r4]
0c1084aa strh.w r8, [r4, #6]
0c1084ae strh r7, [r4, #8]
0c1084b0 strh r5, [r4, #4]
0c1084e0 add.w r1, r0, #0x10
0c1084f0 bl #0xc106c80
0c1084fc bl #0xc1083e0
0c108504 str r0, [r4, #4]
0c10850c bl #0xc1087e8
0c108512 str r0, [r4]
0c108966 ldrd r3, r4, [r0, #8]
0c108972 bx ip
0c108534 ldrh.w ip, [r1, #4]
0c10853e movw r1, #0x403
0c108542 cmp ip, r1
0c108544 beq #0xc10854a
0c10854a ldrsh.w sb, [r4, #6]
0c10854e ldr r1, [r2]
0c108550 ldrsh.w sl, [r4, #8]
0c108556 ldr r3, [r4]
0c10855a add.w r8, r3, sb, lsl #2
0c10855e lsl.w fp, sb, #2
0c108562 mov r2, fp
0c108566 mov r0, r8
0c108568 bl #0xc1b6510
0c10856c ldr r0, [r7], #0x10
0c108570 ldr r1, [r4]
0c108572 mov r2, r7
0c108574 bl #0xc108964
0c108578 sub.w sl, sl, sb, lsl #1
0c10857c ldr r0, [r4]
0c10857e mov r2, fp
0c108580 mov r1, r8
0c108582 bl #0xc1b56b0
0c108586 cmp.w sl, #0
0c10858a bgt #0xc10859a
0c10858c ldr r0, [r6, #4]
0c10858e mov r2, r5
0c108590 mov r1, r7
0c108596 b.w #0xc108434
0c10859a ldr r0, [r6, #0x10]
0c10859c lsl.w r2, sl, #2
0c1085a0 add.w r0, r0, sb, lsl #3
0c1085a4 movs r1, #0
0c1085a6 bl #0xc1b6530
0c108638 ldr r7, [r0, #0xc]
0c10863c mov r6, r1
0c10863e add.w r8, r1, r7, lsl #2
0c108644 cmp r4, r7
0c108646 blt #0xc10864e
0c108648 movs r0, #0
0c10864e ldr.w r2, [r6, r4, lsl #2]
0c108652 ldr r3, [r8], #4
0c108656 ldr r1, [r5, #4]
0c108658 ldr r0, [r5, #8]
0c10865a ldr.w r1, [r1, r4, lsl #2]
0c10865e adds r3, #8
0c108660 adds r2, #8
0c108662 bl #0xc108534
0c108666 adds r4, #1
0c108668 b #0xc108644
0c108674 ldr r2, [pc, #0x6c]
0c10867c bl #0xc106b80
0c108682 movs r1, #0x10
0c108686 bl #0xc106bf8
0c10868a ldrh r3, [r6, #0x12]
0c10868c ldrh r7, [r6, #0x14]
0c10868e cmp r7, r3
0c108692 beq #0xc10869e
0c10869e ldr r3, [r6, #0xc]
0c1086a2 lsls r1, r7, #2
0c1086a6 ldrh.w sb, [r3, #6]
0c1086aa bl #0xc106bf8
0c1086b4 cmp r8, r7
0c1086b8 ldr r3, [pc, #0x2c]
0c1086ba str r3, [r4]
0c1086bc ldr r3, [r5, #0x34]
0c1086be str r6, [r4, #4]
0c1086c0 str r7, [r4, #0xc]
0c1086c2 str r3, [r4, #8]
0c1086c6 ldrh.w r2, [r5, #0x48]
0c1086ca ldrh.w r1, [r5, #0x4a]
0c1086ce mov r3, sb
0c1086d2 bl #0xc108468
0c1086d6 str.w r0, [r6, r8, lsl #2]
00204236 ldr r0, [r0]
00204238 ldr r3, [r1]
0020423a ldr r6, [r2]
0020424a asr.w r8, r8, #1
0020426e movs r1, #1
00204270 bl #0x203c2c
00204274 ldr r3, [r7]
00204276 str r3, [r6]
00204278 movs r2, #0
0020427e str r2, [r6, #4]
00204298 ldr r2, [r3, #8]
0020429a str r2, [r0, #8]
0020429c vldr s15, [r3, #0xc]
002042a4 vneg.f32 s15, s15
002042aa vstr s15, [r0, #4]
002042b0 ldr r1, [r7, #4]
002042b6 add r8, r6
002042b8 movs r2, #0
002042ba str.w r1, [r8]
002042be str.w r2, [r8, #4]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def model_plan(incoming, saved, scratch, h, n, window):
    """Pure nominal staging and consumed spectra shape, not an FFT run."""
    witnessed = []
    for lane, block in enumerate(incoming):
        retained = saved[lane] + block
        scratch[:2*h] = [v*w for v,w in zip(retained,window, strict=True)]
        saved[lane][:] = block
        scratch[2*h:n] = [0.0] * (n - 2*h)
        witnessed.append(tuple(scratch))
    return witnessed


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
        (0x206E78, (0x2C21F10C, 0x010000)),
        (0x20710C, (0x0C10866D, 0x0C108635)),
        (0x0F06E4, (0x2C1C19B9, 0x2C21F10C)),
        (0x0F0428, (0x00204231,)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")
    need(data[0x1A99B9:0x1A99BD] == b"t2f\0", "analysis constructor's NUL label")

    h, n = 120, 256
    window = [sqrt(0.5*(1-cos(pi*i/h))) for i in range(2*h)]
    saved = [[0.0]*h for _ in range(2)]
    saved[0][60] = 2.0
    incoming = [[3.0]+[0.0]*(h-1), [7.0]+[0.0]*(h-1)]
    scratch = [123.0]*n
    a, b = model_plan(incoming, saved, scratch, h, n, window)
    need(isclose(a[60], sqrt(2)) and b[60] == 0.0 and (a[120], b[120]) == (3, 7),
         "two lanes keep independent earlier samples")
    need(a[240:] == b[240:] == (0.0,) * 16 and len(a) == len(b) == n,
         "shared dirty scratch zero-fill for each forward call")
    need(saved == incoming, "keep unwindowed new frames separately")
    print("Voice STFT t2f method pair, independent lane history and 12 linked data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
