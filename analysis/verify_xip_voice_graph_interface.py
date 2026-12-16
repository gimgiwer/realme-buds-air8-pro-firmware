#!/usr/bin/env python3
"""Verify the stored XIP boundary and position-to-key lane correspondence."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CP = 0x00200B80 - 0x01DCA8
XIP_DATA = 0x2C018000
HEADER = 0x2070B8
ROWS = 0x2070C4
END = 0x207100

OPS = """
002077da ldr r2, [pc, #0x140]
002077de str r0, [sp, #0x10]
002077e4 strd r1, r2, [sp, #8]
00207800 bl #0x207958
0020796c ldrd r0, r1, [r4, #8]
0020797c strd r0, r1, [sp, #0x30]
00207980 add r0, sp, #0x28
00207982 strd r2, r3, [sp, #0x38]
00207986 bl #0x20e150
0020e152 ldr r0, [pc, #8]
0020e154 mov ip, r0
0020e158 bx ip
002079ae strd r3, r5, [r0]
002076d4 ldr r0, [r4]
002076d6 ldr r1, [r4, #4]
002076d8 ldr r2, [r4, #8]
002076da ldr r3, [r4, #0xc]
002076de stm r4!, {r0, r1, r2, r3}
002076e4 add r1, sp, #4
002076e8 str r6, [sp, #0x14]
00207bf6 ldr r7, [r0, #4]
00207c02 ldrh.w r0, [r7, #0xac]
00207c12 ldr.w r3, [r7, #0xb4]
00207c16 add.w r0, r1, r0, lsl #2
00207c1c ldr r2, [r1], #4
00207c24 strd r2, r5, [r3]
00207c2a add.w r3, r3, #0xc
00207c2e bne #0x207c1c
00207c32 bl #0x20e210
0020e212 ldr r0, [pc, #8]
0020e218 bx ip
0c1079f8 ldr.w r5, [r0, #0xb4]
0c107a0e ldr r0, [r7, #4]!
0c107a14 movs r2, #0xc
0c107a18 bl #0xc1b6510
0c107a1c ldr.w r3, [sb, #0xb0]
0c107a20 ldr.w r3, [r3, r4, lsl #2]
0c107a24 str r3, [r6], #4
0c107a2c add.w r5, r5, #0xc
0c107a30 bne #0xc107a0e
0c107af6 ldrh r4, [r2]
0c107af8 cmp r4, r0
0c107b00 ldrh.w ip, [r2, #2]
0c107b04 ldrh r4, [r7, #4]
0c107b06 cmp ip, r4
0c107b0e str r2, [ip, #4]!
0c100228 ldr r2, [pc, #0x54]
0c10022a ldr r3, [pc, #0x58]
0c100232 str r2, [sp]
0c100234 ldm r3, {r0, r1, r2, r3}
0c100236 stm.w r5, {r0, r1, r2, r3}
0c10023a mov r1, sp
0c10023e mov r0, r5
0c100246 bl #0xc1b57a0
0c107bb0 ldr r3, [r5, #0xc]
0c107bb2 str r3, [sp, #8]
0c107d24 ldr r1, [sp, #8]
0c107d2c mov r2, r7
0c107d2e mov r0, r4
0c107d30 bl #0xc1076dc
0c1076e4 ldrh.w sb, [r1, #6]
0c107762 ldrh r1, [r5, #6]
0c107784 str.w r0, [r4, #0xb0]
0c107798 ldrh.w r7, [r4, #0x4c]
0c10779e adds r3, #2
0c1077a6 str r3, [sp, #0x10]
0c1077a8 bl #0xc107610
0c1077b0 ldr.w r2, [r4, #0xb0]
0c1077b6 str.w r0, [r2, r8, lsl #2]
0c1077ba add.w r8, r8, #1
0c1077be cmp r3, r8
0c1077c2 ldr r3, [r5]
0c1077c8 add.w r2, r8, r8, lsl #2
0c1077cc add.w r3, r3, r2, lsl #1
0c1077d4 ldrh r2, [r3, #4]
0c1077d8 beq #0xc107798
0c107868 ldrh r1, [r5, #8]
0c10786c lsls r1, r1, #2
0c107874 ldrh.w sl, [r5, #8]
0c107878 ldrh r2, [r5, #6]
0c10787a str.w r0, [r4, #0xbc]
0c107896 ldr r3, [r5]
0c10789e add.w r1, r2, r2, lsl #2
0c1078a6 add.w lr, r3, r1, lsl #1
0c1078b0 ldrh.w r0, [lr, #2]
0c1078c4 ldr r2, [r1, #4]!
0c1078c8 ldrh r6, [r2]
0c1078ca cmp r6, r0
0c1078d2 ldrh.w r8, [r2, #2]
0c1078d6 ldrh.w r6, [lr, #4]
0c1078da cmp r8, r6
0c1078e2 str r2, [sb, #4]!
0c1078ec add.w lr, lr, #0xa
0c1078f6 strh.w r2, [r4, #0xac]
0c1078fe strh.w sl, [r4, #0xb8]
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
        (0x024A44, (XIP_DATA + HEADER,)),
        (0x02B284, (0x0C107B79,)),
        (0x02B344, (0x0C1079ED,)),
        (0x0E8280, (0x200FED04, 0x2C21E0A0)),
        (0x2060A0, (0x200FE904, 0x200FE704, 0x200FEF04, 0x200FF104)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")

    pointer, reserved, ins, outs = unpack_from("<I3H", data, HEADER)
    need((pointer-XIP_DATA, reserved, ins, outs) == (ROWS, 0, 5, 1)
         and ROWS+10*(ins+outs) == END, "boundary header prefix and pointed extent")
    symbols = (1, 2, 0, 0x0101, 0x0200)
    rows = [unpack_from("<5H", data, ROWS + 10*i) for i in range(ins+outs)]
    need(rows == [(0, key, 0, 0x0200, 0) for key in symbols] + [(1, 0x1400, 0, 0x0403, 1)],
         "all six boundary rows including original input order")

    converter = 0x206E60
    need(unpack_from("<I", data, converter+4)[0] == 0x000300, "separate converter module ID")
    off, count = unpack_from("<IH", data, converter+0x0C)
    need((off-XIP_DATA, count) == (0x207048, 10), "previously mapped converter port table")
    in_routes = [unpack_from("<5H", data, off-XIP_DATA + 10*i) for i in range(ins)]
    need(in_routes == [(0, key, 0, 0x0200, 0) for key in (0, 1, 2, 0x0101, 0x0200)],
         "converter uses a different stored order")
    by_key = {(key, domain): lane for (_, key, domain, _, _), lane
              in zip(rows[:ins], "ABCED", strict=True)}
    need(tuple(by_key[(key, domain)] for _,key,domain,_,_ in in_routes) == tuple("CABED"),
         "port-key join, not a physical label or firmware run")
    print("XIP boundary: five entries, one exit, stored order and 74 linked bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
