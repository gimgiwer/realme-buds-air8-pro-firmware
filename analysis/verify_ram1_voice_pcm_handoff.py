#!/usr/bin/env python3
"""Read-only checks of the local voice PCM planes, call ABI, and stock ingress keys."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
ANNOTATIONS = (
    (0x0E7E58, 0x0E7E5C, "call-pcm-fourth-capture-scratch-read-literal"),
    (0x0E8274, 0x0E828C, "call-pcm-handoff-count-plane-literals"),
    (0x0E8290, 0x0E829C, "call-pcm-handoff-ab-output-literals"),
    (0x0E8448, 0x0E844C, "call-pcm-fourth-capture-scratch-write-literal"),
    (0x19D7AC, 0x19D7B0, "call-pcm-handoff-ram1-veneer-literal"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def synthetic_checks():
    # Normal two-group fixture; no firmware or hardware is run.
    source = ((10, 20, 30, 40), (11, 21, 31, 41))
    # Each tuple is two 32-bit words. Shift down by 16 to obtain their high halfwords.
    producer = ((700 << 16 | 9, 70 << 16 | 8), (701 << 16 | 7, 71 << 16 | 6))
    pairs = [((w1 >> 16) & 0xFFFF, (w0 >> 16) & 0xFFFF) for w0, w1 in producer]
    compact = [x for group in source for x in group[:3]]
    count = len(compact) // 3
    a, b, c = (tuple(compact[i::3]) for i in range(3))
    e = tuple(pair[0] for pair in pairs)
    far = (tuple(group[3] for group in source),)
    need((count, (a, b, c, e), far) == (2, ((10, 11), (20, 21), (30, 31), (70, 71)), ((40, 41),)),
         "synthetic packed/planar layout")
    nominal = 16_000 * 15 // 1_000
    need((nominal, 8 * nominal, 6 * nominal, 2 * nominal) == (240, 1920, 1440, 480),
         "nominal groups and copy lengths")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    cp0 = unpack_from("<52I", image, 0x1C1414)[26] - FLASH
    need(cp0 == 0x01DCA8, "CP0 text placement")

    def off(a):
        if 0x002B0200 <= a < 0x002B96F8:
            return 0x0020B0 + a - 0x002B0200
        if 0x00200B80 <= a < 0x0020F000:
            return cp0 + a - 0x00200B80
        return a - XIP

    def ins(a, exact):
        p = off(a)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = off(((a + 4) & ~3) + m.mem.disp)
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    near = unpack_from("<4I", image, 0x2060A0)
    need(near == (0x200FE904, 0x200FE704, 0x200FEF04, 0x200FF104), "near PCM pointer order")
    need(unpack_from("<2I", image, 0x242D90) == (0x00207699, 0x00207695),
         "plugin process/co_process slots")
    boundary = unpack_from("<I", image, 0x024A44)[0] - FLASH
    need(boundary == 0x2070B8, "stock boundary record")
    rows, _, ni, no = unpack_from("<I3H", image, boundary)
    need(rows - FLASH == 0x2070C4 and (ni, no) == (5, 1), "boundary row vector and counts")
    actual = [unpack_from("<5H", image, rows - FLASH + 10 * i) for i in range(ni + no)]
    key_order = (0x0001, 0x0002, 0x0000, 0x0101, 0x0200)
    need(actual == [(0, key, 0, 0x0200, 0) for key in key_order] + [(1, 0x1400, 0, 0x0403, 1)],
         "five ordered ingress keys and separate internal float result")

    instructions = """
c07f218 lsrs r2, r5, #3
c07f224 ldrh r2, [r0, #6]
c07f226 adds r3, #4
c07f228 strh r2, [r3, #-0x4]
c07f22c ldr r2, [r0], #8
c07f230 lsrs r2, r2, #0x10
c07f234 strh r2, [r3, #-0x2]
c07f238 bne #0xc07f224
c0ffcb6 ands r4, r3, #3
c0ffcc0 lsrs r3, r3, #2
c0ffcc2 ldr r1, [r5]
c0ffcc6 add.w r0, r1, r3, lsl #1
c0ffcca adds r2, r6, #6
c0ffccc add.w r3, r6, #8
c0ffcd0 ldrsh ip, [r3, #-0x8]
c0ffcd4 adds r3, #8
c0ffcd6 strh ip, [r2, #-0x6]
c0ffcda ldrsh ip, [r3, #-0xe]
c0ffcde adds r2, #6
c0ffce0 strh ip, [r2, #-0xa]
c0ffce4 ldrsh ip, [r3, #-0xc]
c0ffce8 strh ip, [r2, #-0x8]
c0ffcec ldrsh ip, [r3, #-0xa]
c0ffcf0 strh ip, [r1], #2
c0ffcf6 bne #0xc0ffcd0
c0ffd00 asrs r2, r2, #2
c0ffd02 add.w r2, r2, r2, lsl #1
c0ffd06 str r2, [sp, #4]
c0ffd18 mov r0, r6
c0ffd1a ldr r1, [r5]
c0ffd1c add r2, sp, #4
c0ffd1e bl #0xc1004e4
c10035c bl #0xc1a33d0
c10036c str r0, [r3]
c1004ea cbnz r4, #0xc1004f4
c1004ec bl #0xc1001a0
c1001a6 ldr r3, [r2]
c1001a8 mov r6, r2
c1001aa smull r2, r4, r4, r3
c1001b4 sub.w r4, r4, r3, asr #31
c1001c4 ldrh.w r0, [lr, r3, lsl #2]
c1001cc strh r0, [r2], #2
c1001d0 bgt #0xc1001c4
c1001d2 sub.w ip, r1, #2
c1001ea ldrsh.w sl, [r3]
c1001f0 strh sl, [sb], #2
c1001f4 ldrsh.w sl, [r3, #2]
c1001fa strh sl, [r8], #2
c1001fe ldrsh.w sl, [r3, #4]
c100202 add.w r3, r3, #6
c100206 strh sl, [lr], #2
c10020a ldrsh sl, [r5], #2
c10020e strh sl, [r0], #2
c100212 ldrsh sl, [ip, #2]!
c100216 strh sl, [r2], #2
c10021a bgt #0xc1001ea
c100230 add r5, sp, #8
c100232 str r2, [sp]
c100234 ldm r3, {r0, r1, r2, r3}
c100236 stm.w r5, {r0, r1, r2, r3}
c10023a mov r1, sp
c10023c add r2, sp, #4
c10023e mov r0, r5
c100240 mov r3, r4
c100242 str.w r8, [sp, #4]
c100246 bl #0xc1b57a0
c10024a mov r1, r8
c10024c mov r0, r7
c10024e lsls r2, r4, #1
c100250 bl #0xc1b5710
c100254 movs r0, #0
c100256 str r4, [r6]
c100266 mov r0, r7
c10026a lsls r2, r4, #1
c10026c bl #0xc1b5710
c100270 b #0xc100254
c1b57a4 mov ip, r0
c1b57a6 pop {r0}
c1b57a8 bx ip
2b2f72 mov r5, r3
2b2f74 mov lr, r0
2b2f76 mov ip, r1
2b2f78 mov r3, r2
2b2f7e ldr r0, [r2, #0xc]
2b2f80 mov r1, lr
2b2f82 ldr r4, [r0]
2b2f84 str r5, [sp]
2b2f86 mov r2, ip
2b2f88 ldr r4, [r4, #8]
2b2f8a blx r4
2076ca ldr r6, [r6]
2076d4 ldr r0, [r4]
2076d6 ldr r1, [r4, #4]
2076d8 ldr r2, [r4, #8]
2076da ldr r3, [r4, #0xc]
2076dc add r4, sp, #4
2076de stm r4!, {r0, r1, r2, r3}
2076e8 str r6, [sp, #0x14]
2076ea bl #0x207be8
207c1c ldr r2, [r1], #4
207c24 strd r2, r5, [r3]
207c2a add.w r3, r3, #0xc
"""
    for line in instructions.strip().splitlines():
        a, op = line.split(" ", 1)
        ins(int(a, 16), op)
    for a, op, p, raw in (
        (0x0C07F21C, "ldr r3, [pc, #0x20]", 0x067240, 0x200D12D0),
        (0x0C0FFCBE, "ldr r5, [pc, #0x198]", 0x0E7E58, 0x200FE6FC),
        (0x0C100368, "ldr r3, [pc, #0xdc]", 0x0E8448, 0x200FE6FC),
        (0x0C1001A4, "ldr r4, [pc, #0xcc]", 0x0E8274, 0x55555556),
        (0x0C1001BA, "ldr r5, [pc, #0xbc]", 0x0E8278, 0x200FF31C),
        (0x0C1001E6, "ldr r0, [pc, #0x94]", 0x0E827C, near[3]),
        (0x0C1001E8, "ldr r2, [pc, #0x94]", 0x0E8280, 0x200FED04),
        (0x0C100228, "ldr r2, [pc, #0x54]", 0x0E8280, 0x200FED04),
        (0x0C10022A, "ldr r3, [pc, #0x58]", 0x0E8284, FLASH + 0x2060A0),
        (0x0C1001E2, "ldr.w lr, [pc, #0xa4]", 0x0E8288, near[2]),
        (0x0C100268, "ldr r1, [pc, #0x1c]", 0x0E8288, near[2]),
        (0x0C1001C0, "ldr.w lr, [pc, #0xc8]", 0x0E828C, 0x200D12D0),
        (0x0C1001DA, "ldr.w sb, [pc, #0xb4]", 0x0E8290, near[0]),
        (0x0C1001DE, "ldr.w r8, [pc, #0xb4]", 0x0E8294, near[1]),
        (0x0C10022C, "ldr.w r8, [pc, #0x68]", 0x0E8298, 0x200FEB04),
        (0x0C1B57A2, "ldr r0, [pc, #8]", 0x19D7AC, 0x002B2F71),
        (0x002B2F7A, "ldr r2, [pc, #0x14]", 0x004E40, 0x20101754),
        (0x002077DA, "ldr r2, [pc, #0x140]", 0x024A44, FLASH + boundary),
    ):
        literal(a, op, p, raw)
    synthetic_checks()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Voice PCM handoff: packed and planar copies, three-vector process ABI and ingress key order verified")
