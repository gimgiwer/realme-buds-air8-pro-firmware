#!/usr/bin/env python3
"""Verify ordinary CP1 SBC PCM work-record copies and output-only literals."""

from argparse import ArgumentParser
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import pack, pack_into, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x02B3B8
RAM3 = 0x0035C000 - 0x019B88
DATA = (
    (0x019B8C, 0x019B90, "sbc-pcm-stage-rom-target"),
    (0x01C514, 0x01C518, "sbc-pcm-stage-unity-config-pointer"),
    (0x02BCE4, 0x02BCE8, "sbc-output-publication-diagnostic-pointer"),
    (0x050BC4, 0x050BF9, "sbc-output-publication-diagnostic"),
)
OPS = """
002012a0 mov r2, r7
002012a2 mov r0, r8
002012a4 add r1, sp, #0x14
002012a6 bl #0x35e83c
002012ca add r1, sp, #0x14
002012cc mov r0, r8
002012ce bl #0x35e818
002012dc ldrh r3, [r4, #0x12]
002012de adds r3, #1
002012e0 strh r3, [r4, #0x12]
002012e2 ldr r3, [sp, #0x1c]
002012e4 strh r3, [r4, #0x10]
002012e6 bl #0x200994
002012ea strh r0, [r4, #0x14]
002012f6 ldrh r2, [r7, #6]
0020138c ldrh r1, [r4, #0x16]
0020138e add r2, r1
00201390 strh r2, [r4, #0x16]
00201392 bl #0x2009fc
00201396 cmp r0, #0
00201398 beq #0x201366
0020139a mov r2, r0
0020139c ldr r1, [pc, #0x108]
0020139e ldr r0, [pc, #0x10c]
002013a0 bl #0x2b4a48
002013ce ldrh r1, [r4, #0x16]
002013d0 add r2, r1
002013d2 uxth r2, r2
002013d4 strh r2, [r4, #0x16]
0035c000 ldr.w pc, [pc, #0]
0035e818 mov r3, r1
0035e81e mov.w ip, #0
0035e822 add.w r0, r0, #0x14e0
0035e826 adds r0, #8
0035e828 ldm r0, {r0, r1, r2}
0035e82a stm.w r3, {r0, r1, r2}
0035e82e mov r0, ip
0035e830 bx lr
0035e84c mov r8, r2
0035e864 add r6, sp, #0x20
0035e868 mov ip, r6
0035e86a strd r6, sb, [sp, #8]
0035e872 ldr.w r3, [r8]
0035e87a str r3, [sp, #0x1c]
0035e87c ldrh.w r3, [r8, #6]
0035e882 strh.w r3, [sp, #0x1a]
0035e886 ldrh.w r3, [r8, #4]
0035e88a ldr r6, [pc, #0x100]
0035e88c str r3, [sp, #4]
0035e88e add r3, sp, #0x18
0035e890 str r3, [sp]
0035e892 ldm r6!, {r0, r1, r2, r3}
0035e894 stm.w ip!, {r0, r1, r2, r3}
0035e898 ldm.w r6, {r0, r1, r2, r3}
0035e89c stm.w ip, {r0, r1, r2, r3}
0035e8aa bl #0x35c000
0035e8ae ldrh.w r3, [sp, #0x1a]
0035e8b6 strh.w r3, [r8, #6]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def host_check():
    # Normal synthetic pointer/count values. A later count is supplied as a
    # fixture; this does not execute or reimplement the backend.
    record = bytearray(pack("<IHH", 0x1000, 2048, 0))
    sp = bytearray(0x40)
    pointer, scalar, inout = unpack_from("<IHH", record, 0)
    pack_into("<I", sp, 4, scalar)
    pack_into("<H", sp, 0x1A, inout)
    pack_into("<I", sp, 0x1C, pointer)
    need((unpack_from("<I", sp, 4)[0], *unpack_from("<HI", sp, 0x1A))
         == (2048, 0, 0x1000), "PCM shadow layout and scalar")
    pack_into("<H", sp, 0x1A, 512)
    pcm = unpack_from("<H", sp, 0x1A)[0]
    pack_into("<H", record, 6, pcm)
    need(unpack_from("<IHH", record, 0) == (0x1000, 2048, 512), "halfword copied back")
    # Separate local info-view copy, not the PCM shadow above.
    local = pack("<III", 0, 0, 1024)
    output = bytearray(0x18)
    pack_into("<H", output, 0x10, unpack_from("<I", local, 8)[0] & 0xFFFF)
    pack_into("<H", output, 0x12, 1)
    pack_into("<H", output, 0x16, 256)
    need(unpack_from("<HH", output, 0x10) == (1024, 1), "metadata and increment separate")
    need(((unpack_from("<H", output, 0x16)[0] + pcm) & 0xFFFF) == 768,
         "ordinary PCM count accumulation")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def off(addr):
        return addr-(RAM3 if addr >= 0x0035C000 else VIEW)

    def inst(addr):
        p = off(addr)
        return next(cs.disasm(d[p:p+4], addr, count=1), None)

    def literal(addr):
        ins = inst(addr)
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC,
             f"PC-relative literal at {addr:#x}")
        return off(((addr+4) & ~3)+op.mem.disp)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        ins = inst(int(anchor, 16))
        need(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"instruction {anchor}")
    for addr, p, v in ((0x0035C000, 0x019B8C, 0x000324E9),
                       (0x0035E88A, 0x01C514, 0x200C5ADC),
                       (0x0020139E, 0x02BCE4, 0x200104CC)):
        need(literal(addr) == p and unpack_from("<I", d, p)[0] == v, f"literal {p:#x}")
    need(0x00B5A8 + 0x200C5ADC - 0x200B9B20 == 0x017564, "known RAM2 default data alias")
    need(d[0x017564:0x017584] == pack("<8f", *([1.0] * 8)),
         "existing defaults used as a witness, not a new annotation")
    need(0x0509F8 + 0x200104CC - 0x20010300 == 0x050BC4, "CP1 diagnostic data alias")
    expected = b"%s: a2dp_cp_consume_emtpy_out_frame() failed: ret=%d\x00"
    need(d[0x050BC4:0x050BF9] == expected, "complete NUL-terminated output label")
    need(sum(b-a for a,b,_ in DATA) == 65 and all(
        a1 <= b0 for (_,a1,_),(b0,_,_) in pairwise(DATA)
    ), "65 disjoint typed bytes")
    host_check()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    parser.add_argument("--ranges", action="store_true")
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    if args.ranges:
        for a,b,tag in DATA:
            print(f"0x{a:06x}\t0x{b:06x}\t{tag}\tsbc-pcm-work-record.md#checked-file-spans")
    else:
        print("Verified SBC PCM work record, local output-prefix fields and 65 literal/label bytes.")
