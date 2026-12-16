#!/usr/bin/env python3
"""Verify the fixed CP voice route rows and local port bindings."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x024A50, 0x024A54), (0x206D3C, 0x206D96), (0x206D98, 0x206DD4),
         (0x206DD4, 0x206DDC), (0x206DE0, 0x206E1C))
FLASH = 0x2C018000
LITERALS = (
    (0x002077EA, 0x024A50, 0x2C21EDD4),
    (0x002077EC, 0x024A54, 0x2C21ED0C),
    (0x0020E1B2, 0x02B2E4, 0x0C10769D),
    (0x0020E1E2, 0x02B314, 0x0C1076DD),
    (0x0020E112, 0x02B244, 0x0C107A45),
)
INGRESS = (0x0400, 0x0402, 0x0403, 0x0406, 0x040F)
BEAM_OUT = (0x0800, 0x0802, 0x0805)
NS_INPUT = (*BEAM_OUT, 0x0400, 0x0403, 0x0406, 0x0402, 0x040F)
OUTPUT = 0x1101
OPS = """
2077f8 strd r1, r2, [sp, #0x1c]
2077fc strd r3, r6, [sp, #0x24]
207800 bl #0x207958
207ac4 bl #0x2b3014
207ad6 bl #0x20e1b0
207ae2 bl #0x20e1e0
207af2 bl #0x20e110
20e1b8 bx ip
20e1e8 bx ip
20e118 bx ip
0c107614 ldr r5, [r0, #8]
0c107622 ldrh.w r2, [r8]
0c107636 ldrh.w lr, [r4]
0c10763a cmp lr, r2
0c107640 bne #0xc10762e
0c107642 ldrh.w sb, [r4, #2]
0c107646 ldrh.w lr, [r8, #2]
0c10764a cmp sb, lr
0c10764c bne #0xc10762e
0c10764e mov r0, r4
0c107656 cmp r3, r5
0c107658 bls #0xc107692
0c10765e movs r1, #0x24
0c107660 bl #0xc106bf8
0c10766c movs r2, #6
0c10766e bl #0xc1b6510
0c107672 ldrh r3, [r7, #8]
0c10767a strh r3, [r4, #0x14]
0c107682 strh r2, [r4, #0x10]
0c1076a2 ldrh r1, [r0, #4]
0c1076bc adds r3, #0xa
0c1076c2 ldrb r2, [r3]
0c1076c6 beq #0xc1076b6
0c1076ca bne #0xc1076bc
0c1076d4 strh r2, [r0, #8]
0c107702 ldr r3, [r1, #0xc]
0c107708 ldrh r0, [r1, #0x10]
0c107722 strh r2, [r1, #0x12]
0c107724 adds r3, #0xa
0c10772a ldrb r2, [r3]
0c107732 bne #0xc107724
0c10773c strh r6, [r1, #0x14]
0c1077a8 bl #0xc107610
0c1077fe ldrh r3, [r7, #0x14]
0c107800 ldrh.w r8, [r7, #0x12]
0c107810 lsl.w r8, r8, #1
0c107826 adds r3, #2
0c107828 ldrh r2, [r3, #2]
0c10782a ldrh.w ip, [r3, #6]
0c10782e strh.w ip, [sp, #0x18]
0c107832 cmp r2, #1
0c107834 ite eq
0c107836 ldrheq.w r5, [r4, #0x50]
0c10783a ldrhne.w r5, [r4, #0x4c]
0c107848 bl #0xc107610
0c1078b0 ldrh.w r0, [lr, #2]
0c1078c8 ldrh r6, [r2]
0c1078ca cmp r6, r0
0c1078d2 ldrh.w r8, [r2, #2]
0c1078d6 ldrh.w r6, [lr, #4]
0c1078da cmp r8, r6
0c1078e2 str r2, [sb, #4]!
0c107926 cmp r2, r1
0c10792a strhi r2, [r3, #4]
0c10793a ldrh r3, [r1, #4]
0c10793c ldr.w lr, [r1, #0xc]
0c107940 ldrh r0, [r1, #0x14]
0c107942 lsrs r2, r3, #8
0c107944 mul r2, lr, r2
0c10794a bne #0xc10791c
0c107956 bl #0xc106c80
0c10797c bl #0xc106bf8
0c10799c ldrh r1, [r2, #0x14]
0c10799e cbz r1, #0xc1079aa
0c1079a4 ldr.w r1, [r7, r1, lsl #3]
0c1079a8 str r1, [r2, #8]
0c107a80 ldrd r1, r3, [fp]
0c107a84 lsrs r2, r3, #4
0c107a86 cmp r2, #0x10
0c107a8c beq #0xc107b48
0c107a96 blx r3
0c107ae0 ldrh r0, [r7, #2]
0c107af6 ldrh r4, [r2]
0c107af8 cmp r4, r0
0c107b00 ldrh.w ip, [r2, #2]
0c107b04 ldrh r4, [r7, #4]
0c107b06 cmp ip, r4
0c107b0e str r2, [ip, #4]!
0c107b14 add.w r7, r7, #0xa
0c107b4a str r3, [r0, #4]
205734 ldr r3, [r1]
205736 ldr r5, [r3, #8]
205738 ldr r3, [r1, #4]
20573a ldr r7, [r3, #8]
20573c ldr r3, [r1, #8]
205740 ldr r3, [r3, #8]
205742 str r3, [sp, #0xc]
205744 ldr r3, [r1, #0xc]
205746 ldr.w r8, [r3, #8]
20574a ldr r3, [r1, #0x10]
20574c ldr r3, [r3, #8]
20574e str r3, [sp, #0x10]
205750 ldr r3, [r1, #0x14]
205754 ldr.w sl, [r3, #8]
205766 cbnz r3, #0x205784
20576a mov r1, r5
20576c mov r0, r8
20576e bl #0x2b3014
205772 ldrd r1, r0, [sp, #0xc]
205778 bl #0x2b3014
20577e mov r1, r7
205780 mov r0, sl
205782 b #0x2057e6
2057e6 bl #0x2b3014
207230 ldr r3, [r1, #0xc]
207234 ldr.w fp, [r3, #8]
207238 ldr r3, [r1, #0x20]
20723e ldr.w sb, [r3, #8]
20724c cbnz r2, #0x207264
207250 mov r1, fp
207252 mov r0, sb
207254 bl #0x2b3014
"""


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: {got!r} != {expected!r}")


def offset(v):
    if 0x00200B80 <= v < 0x0020E290:
        return v - 0x00200B80 + 0x01DCA8
    if 0x0C073C6C <= v < 0x0C1E0E10:
        return v - 0x0C018000
    raise ValueError(f"unmapped witness {v:#x}")


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(v):
        p = offset(v)
        result = next(md.disasm(image[p:p + 4], v, count=1), None)
        if result is None:
            raise ValueError(f"cannot decode {v:#x}")
        return result

    conditional = {i.address: i for lo, hi in ((0x0C107834, 0x0C10783E), (0x0C107928, 0x0C10792C))
                   for i in md.disasm(image[offset(lo):offset(hi)], lo)}
    for line in OPS.strip().splitlines():
        address, mnemonic, operands = line.split(maxsplit=2)
        v = int(address, 16)
        i = conditional.get(v) or insn(v)
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb {address}")
    for v, p, value in LITERALS:
        i = insn(v)
        op = i.operands[-1]
        equal((i.mnemonic, op.type, op.mem.base), ("ldr", ARM_OP_MEM, ARM_REG_PC),
              f"literal load {v:#x}")
        equal(offset(((v + 4) & ~3) + op.mem.disp), p, f"literal displacement {v:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal word {p:#x}")

    def rows(p, count):
        return tuple(unpack_from("<BB4H", image, p + 10 * i) for i in range(count))

    def row(tag, key, group=0):
        return tag, 0, key, 1, 0x0804, group

    beam, ns, interface = rows(0x206D98, 6), rows(0x206D3C, 9), rows(0x206DE0, 6)
    equal(beam, (*(row(0, key) for key in INGRESS[:3]),
                 *(row(1, key, group) for group, key in enumerate(BEAM_OUT, 1))), "beam route rows")
    equal(ns, (*(row(0, key) for key in NS_INPUT), row(1, OUTPUT, 4)), "NS route rows")
    equal(interface, (*(row(0, key) for key in INGRESS), row(1, OUTPUT, 4)), "CP interface rows")
    equal(unpack_from("<IH", image, 0x206DD4), (FLASH + 0x206DE0, 6), "CP interface header")
    for p, module, start, count in (
        (0x206D0C, 0x031100, 0x206D98, 6), (0x206D24, 0x042200, 0x206D3C, 9),
    ):
        equal(unpack_from("<I", image, p + 4)[0], module, "CP module ID")
        equal(unpack_from("<IH", image, p + 12), (FLASH + start, count), "module rows")
    equal(unpack_from("<II", image, 0x206EA8), (0, 0x000100), "XIP placeholder")
    equal(unpack_from("<IH", image, 0x206EB4), (FLASH + 0x206F44, 6), "XIP comparison route")
    xip = rows(0x206F44, 6)
    equal(tuple(r[:-1] for r in xip), tuple(r[:-1] for r in interface), "shared route fields")
    equal((xip[-1][-1], interface[-1][-1]), (0, 4), "distinct outgoing group fields")

    # A finite nominal graph with no invented payload or runtime routing.
    available = {r[2:4]: r[4:] for r in interface if r[0] == 0}
    for r in (*beam, *ns):
        if r[0]:
            available[r[2:4]] = r[4:]
        else:
            equal(available[r[2:4]][0], r[4], "nominal edge format agreement")
    equal(available[interface[-1][2:4]], interface[-1][4:], "exported descriptor fields")
    equal(tuple((beam[i][2], beam[j][2]) for i, j in ((0, 3), (2, 4), (1, 5))),
          ((0x0400, 0x0800), (0x0403, 0x0802), (0x0402, 0x0805)), "beam disabled copy edges")
    equal((ns[3][2], ns[8][2]), (0x0400, 0x1101), "NS disabled copy edge")
    equal(sum(hi - lo for lo, hi in SPANS), 222, "new data byte count")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("CP0 voice routing: 21 rows, 5 spans (222 bytes), key/domain bindings and copy edges passed")


if __name__ == "__main__":
    main()
