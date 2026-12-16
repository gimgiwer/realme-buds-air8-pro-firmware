#!/usr/bin/env python3
"""Verify the nominal signed-halfword CONCAT layouts and selected callbacks."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

OPS = """
109908 ldr r3, [r1, #0x20]
10990a ldrh r3, [r3]
109910 cbnz r3, #0xc10991a
109912 ldr r3, [pc, #0x18]
109914 str r3, [r1, #0x44]
109916 movs r0, #0
109918 pop {r4, pc}
10991c bl #0xc109854
109920 cbnz r0, #0xc109928
109922 ldr r3, [pc, #0xc]
109924 str r3, [r4, #0x44]
109926 b #0xc109916
109928 ldr r0, [pc, #8]
10992a pop {r4, pc}
109856 ldrh.w lr, [r0, #0x12]
109864 ldr r4, [r0, #0x18]
109872 ldr r1, [r3, #0x14]
10987c add.w r3, r3, #0x14
109882 ldrh r0, [r1]
109888 add ip, r0
109890 ldr.w r4, [r4, lr, lsl #2]
109896 ldrh r3, [r0]
109898 cmp r3, ip
10989c ldrh r2, [r1, #2]
10989e ldrh r3, [r0, #2]
1098a0 cmp r2, r3
1098a4 ldrh r2, [r4, #0xc]
1098a6 cmp.w r2, #0x200
1098b0 pop {r3, r4, r5, pc}
1098b8 bl #0xc1b54b0
1098bc ldr r0, [pc, #0x34]
1098be pop {r3, r4, r5, pc}
1098c4 bl #0xc1b54b0
1098c8 b #0xc1098bc
1098d0 bl #0xc1b54b0
1098d4 b #0xc1098bc
1098da bl #0xc1b54b0
1098de b #0xc1098bc
1098e6 bl #0xc1b54b0
1098ea b #0xc1098bc
109698 ldrh r3, [r0, #0x12]
10969e subs r1, r3, #1
1096a0 ldr r5, [r0, #0x18]
1096a2 add.w r2, r1, r1, lsl #2
1096a6 add.w r0, r5, r2, lsl #2
1096aa ldrd r4, r0, [r0, #4]
1096ae ldr.w r2, [r5, r2, lsl #2]
1096b2 add r4, r0
1096b4 ldr r0, [r2, #0x1c]
1096b6 ldrh r7, [r2, #0xc]
1096b8 ldrh.w fp, [r0, #2]
1096bc ldr r0, [r2, #4]
1096be ldrsh.w ip, [r2, #0x10]
1096c2 lsrs r7, r7, #8
1096c4 mla r0, r7, r4, r0
1096e4 ldrd r2, r3, [r1]
1096e8 ldr r7, [r2, #0x1c]
1096ea ldrh.w sl, [r2, #0xc]
1096ee ldr r6, [r1, #8]
1096f0 ldrsh.w sb, [r2, #0x10]
1096f4 ldrh r7, [r7]
1096f6 ldr r2, [r2, #4]
1096f8 lsr.w sl, sl, #8
1096fc add r3, r6
1096fe mul r3, sl, r3
109702 sub.w sl, ip, sb
109708 mul r8, lr, r7
109710 add.w r3, r3, r8, lsl #1
109714 ble #0xc109748
109720 ldrsh r3, [r8], #2
109724 asr.w r3, r3, sl
109728 strh r3, [r2], #2
109730 add.w r0, r0, r7, lsl #1
109734 adds r1, #0x14
10973a add.w lr, lr, #1
10973e cmp fp, lr
109740 bne #0xc1096e2
109742 movs r0, #0
109744 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
109750 sub.w sb, sb, ip
109754 ldrsh r2, [r3], #2
109758 lsl.w r2, r2, sb
10975c strh r2, [r8], #2
109764 b #0xc109730
10976c ldrh r7, [r0, #0x12]
10976e ldr r2, [r0, #0x18]
109770 subs r7, #1
109772 add.w r3, r7, r7, lsl #2
109776 add.w r0, r2, r3, lsl #2
10977a ldrd r1, r0, [r0, #4]
10977e ldr.w r3, [r2, r3, lsl #2]
109782 add r1, r0
109784 ldrh r0, [r3, #0xc]
109786 ldrsh.w r5, [r3, #0x10]
10978c lsrs r0, r0, #8
10978e mul r1, r0, r1
109794 ldr r1, [r3, #0x1c]
109796 ldrh r1, [r1, #2]
1097a4 ldr r3, [r3, #4]
1097ac lsls r0, r7, #1
1097ba ldr r2, [r4]
1097bc ldr r3, [r2, #0x1c]
1097be ldrsh.w fp, [r2, #0x10]
1097c2 ldrh.w sb, [r3]
1097c6 ldr r5, [r2, #4]
1097c8 ldrd r1, r3, [r4, #4]
1097cc add r1, r3
1097ce ldrh r3, [r2, #0xc]
1097d0 lsrs r3, r3, #8
1097d2 mul r1, r3, r1
1097d6 sub.w sl, lr, fp
1097e2 mul r3, sb, r8
1097e6 add r3, ip
1097e8 mul r2, r6, sb
1097ec add.w r3, r0, r3, lsl #1
1097f8 add.w r2, r1, r2, lsl #1
109804 add r3, r0
109806 ble #0xc10983c
10980a ldrsh r5, [r2], #2
10980e asr.w r5, r5, sl
109814 strh r5, [r3]
109816 add r3, r0
10981c add.w ip, ip, #1
109820 cmp r7, ip
109822 add.w r4, r4, #0x14
10982c adds r6, #1
10982e cmp r3, r6
109830 add r8, r7
109832 bne #0xc1097b2
109834 movs r0, #0
109838 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
10983e sub.w fp, fp, lr
109842 ldrsh r5, [r2], #2
109846 lsl.w r5, r5, fp
10984c strh r5, [r3]
10984e add r3, r0
109852 b #0xc10981a
"""


def check(value, label):
    if not value:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = 0x0C000000 + int(p, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, count=1), None)
        check(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for offset, words in (
        (0x2072C4, (0xA, 0x0C109909, 0x2C1BA4F8)),
        (0x0F192C, (0x0C109769, 0x0C109699, 0x80000010)),
        (0x242DE8, (0x2C21F2C4,)),
        (0x24252C, (0x2C21F300, 0x2C21F408, 0x2C21F37C, 0x2C21F438)),
    ):
        check(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")
    check(data[0x1A24F8:0x1A24FF] == b"CONCAT\0", "descriptor name")
    check(unpack_from("<I", data, 0x0F18F4)[0] == 0x80000010, "validator status literal")
    check(unpack_from("<18I", data, 0x242DB0).count(0x2C21F2C4) == 1, "register-all descriptor count")

    def scale(x, delta):
        return x >> delta if delta >= 0 else x << -delta

    a, b = ([scale(x, 1) for x in (8, -6, 14, 2)], [scale(x, -1) for x in (1, -2, 3, 4)])
    concat = [x for j in (0, 2) for x in a[j:j+2] + b[j:j+2]]
    interleave = [x for i in range(4) for x in (a[i], b[i])]
    check(concat == [4, -3, 2, -4, 7, 1, 6, 8], "contiguous row example")
    check(interleave == [4, 2, -3, -4, 7, 6, 1, 8], "interleaved row example")
    print("CONCAT callback selection, signed-halfword layout and 31 data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
