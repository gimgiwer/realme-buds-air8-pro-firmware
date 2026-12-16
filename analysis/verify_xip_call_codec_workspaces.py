#!/usr/bin/env python3
"""Check the normal CVSD/mSBC setup and close records, identities, fills and request sizes."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_call_audio as audio
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
BLOCKS = [
    (0x0C100870, 0x0C100928),
    (0x0C100950, 0x0C10098C),
    (0x0C100E00, 0x0C100E2C),
    (0x0C100E34, 0x0C100E4A),
    (0x0C1A33D0, 0x0C1A33F4),
    (0x0C0E1130, 0x0C0E1182),
    (0x0C0E1184, 0x0C0E11B6),
    (0x0C0FFFB6, 0x0C0FFFDC),
    (0x0C1000A2, 0x0C1000AA),
    (0x0C100120, 0x0C100130),
    (0x0C100558, 0x0C10058A),
    (0x0C10086C, 0x0C10086E),
    (0x0C1B58A0, 0x0C1B58AA),
    (0x0C1B6600, 0x0C1B660A),
    (0x0C1B5E50, 0x0C1B5E5A),
    (0x0C1B5F30, 0x0C1B5F3A),
    (0x0C1B63E0, 0x0C1B63EA),
    (0x0C1B46A0, 0x0C1B46AA),
    (0x0C1B4828, 0x0C1B4832),
]
EXPECTED = """
0c100870 push.w {r4, r5, r6, r7, r8, lr}
0c100874 movs r5, #0
0c100876 ldr r3, [pc, #0xb0]
0c100878 sub sp, #0x10
0c10087a mov r6, r0
0c10087c movs r1, #1
0c10087e movs r0, #0xb5
0c100880 strb r5, [r3]
0c100882 bl #0xc1a33d0
0c100886 ldr r3, [pc, #0xa4]
0c100888 movs r2, #0xb5
0c10088a mov r1, r5
0c10088c str r0, [r3]
0c10088e bl #0xc1b5ce0
0c100892 mov.w r1, #0x880
0c100896 movs r0, #1
0c100898 bl #0xc1a33d0
0c10089c ldr.w r8, [pc, #0xac]
0c1008a0 mov.w r1, #0x1500
0c1008a4 str.w r0, [r8]
0c1008a8 movs r0, #1
0c1008aa bl #0xc1a33d0
0c1008ae mov r3, r0
0c1008b0 ldr r7, [pc, #0x7c]
0c1008b2 add r4, sp, #4
0c1008b4 str r3, [r7]
0c1008b6 movs r3, #0x1a
0c1008b8 str r3, [sp, #4]
0c1008ba add.w r3, r3, #0x1010101
0c1008be addw r3, r3, #0x6f4
0c1008c2 str r3, [sp, #8]
0c1008c4 ldm.w r4, {r1, r2, r3}
0c1008c8 ldr.w r0, [r8]
0c1008cc bl #0xc1b58a0
0c1008d0 ldr r0, [r7]
0c1008d2 bl #0xc1b6600
0c1008d6 add.w r2, sp, #0xb
0c1008da movs r1, #1
0c1008dc ldr r0, [r7]
0c1008de bl #0xc1b5e50
0c1008e2 ldr r2, [pc, #0x50]
0c1008e4 ldr r3, [pc, #0x50]
0c1008e6 mov.w r1, #0x880
0c1008ea movs r0, #1
0c1008ec str r5, [r2]
0c1008ee str r5, [r3]
0c1008f0 bl #0xc1a33d0
0c1008f4 ldr r3, [pc, #0x44]
0c1008f6 str r0, [r3]
0c1008f8 ldm.w r4, {r1, r2, r3}
0c1008fc bl #0xc1b58a0
0c100900 movs r1, #2
0c100902 movs r0, #0xc1
0c100904 bl #0xc1a33d0
0c100908 mov r2, r0
0c10090a ldr r3, [pc, #0x34]
0c10090c mov r0, r6
0c10090e str r2, [r3]
0c100910 bl #0xc0e1130
0c100914 mov r2, r0
0c100916 ldr r3, [pc, #0x2c]
0c100918 ldr r0, [pc, #0x2c]
0c10091a str r2, [r3]
0c10091c bl #0xc100558
0c100920 mov r0, r5
0c100922 add sp, #0x10
0c100924 pop.w {r4, r5, r6, r7, r8, pc}
0c100950 push {r3, lr}
0c100952 ldr r0, [pc, #0x38]
0c100954 bl #0xc10086c
0c100958 ldr r3, [pc, #0x34]
0c10095a ldr r0, [r3]
0c10095c bl #0xc0e1184
0c100960 ldr r3, [pc, #0x30]
0c100962 ldr r0, [r3]
0c100964 bl #0xc1a33f4
0c100968 ldr r3, [pc, #0x2c]
0c10096a ldr r0, [r3]
0c10096c bl #0xc1a33f4
0c100970 ldr r3, [pc, #0x28]
0c100972 ldr r0, [r3]
0c100974 bl #0xc1a33f4
0c100978 ldr r3, [pc, #0x24]
0c10097a ldr r0, [r3]
0c10097c bl #0xc1a33f4
0c100980 ldr r3, [pc, #0x20]
0c100982 ldr r0, [r3]
0c100984 bl #0xc1a33f4
0c100988 movs r0, #0
0c10098a pop {r3, pc}
0c100e00 push {r4, lr}
0c100e02 movs r1, #1
0c100e04 mov r4, r0
0c100e06 movs r0, #0xf0
0c100e08 bl #0xc1a33d0
0c100e0c ldr r3, [pc, #0x1c]
0c100e0e movs r2, #0xf0
0c100e10 movs r1, #0x55
0c100e12 str r0, [r3]
0c100e14 bl #0xc1b5ce0
0c100e18 bl #0xc1b5f30
0c100e1c mov r0, r4
0c100e1e bl #0xc0e1130
0c100e22 mov r2, r0
0c100e24 ldr r3, [pc, #8]
0c100e26 movs r0, #0
0c100e28 str r2, [r3]
0c100e2a pop {r4, pc}
0c100e34 push {r3, lr}
0c100e36 ldr r3, [pc, #0x14]
0c100e38 ldr r0, [r3]
0c100e3a bl #0xc0e1184
0c100e3e ldr r3, [pc, #0x10]
0c100e40 ldr r0, [r3]
0c100e42 bl #0xc1a33f4
0c100e46 movs r0, #0
0c100e48 pop {r3, pc}
0c1a33d0 push {r3, r4, r5, lr}
0c1a33d2 cbz r1, #0xc1a33ee
0c1a33d4 mul r5, r0, r1
0c1a33d8 mov r0, r5
0c1a33da bl #0xc1a3348
0c1a33de mov r4, r0
0c1a33e0 cbz r0, #0xc1a33ea
0c1a33e2 mov r2, r5
0c1a33e4 movs r1, #0
0c1a33e6 bl #0xc1b5ce0
0c1a33ea mov r0, r4
0c1a33ec pop {r3, r4, r5, pc}
0c1a33ee mov r4, r1
0c1a33f0 mov r0, r4
0c1a33f2 pop {r3, r4, r5, pc}
0c0e1130 push {r3, r4, r5, lr}
0c0e1132 mov r5, r0
0c0e1134 mov.w r0, #0x718
0c0e1138 bl #0xc1a3348
0c0e113c cmp.w r5, #0x1f40
0c0e1140 mov r4, r0
0c0e1142 str r5, [r0]
0c0e1144 beq #0xc0e1152
0c0e1146 add.w r0, r4, #0x10
0c0e114a bl #0xc1b63e0
0c0e114e mov r0, r4
0c0e1150 pop {r3, r4, r5, pc}
0c0e1152 movs r0, #0xf0
0c0e1154 bl #0xc1a3348
0c0e1158 mov r3, r0
0c0e115a movs r2, #0
0c0e115c str r3, [r4, #4]
0c0e115e movs r1, #0x10
0c0e1160 movs r0, #0x3c
0c0e1162 bl #0xc1b46a0
0c0e1166 mov r3, r0
0c0e1168 movs r2, #4
0c0e116a movs r1, #0x10
0c0e116c str r3, [r4, #8]
0c0e116e movs r0, #0x78
0c0e1170 bl #0xc1b46a0
0c0e1174 str r0, [r4, #0xc]
0c0e1176 add.w r0, r4, #0x10
0c0e117a bl #0xc1b63e0
0c0e117e mov r0, r4
0c0e1180 pop {r3, r4, r5, pc}
0c0e1184 push {r4, lr}
0c0e1186 ldr r3, [r0]
0c0e1188 mov r4, r0
0c0e118a cmp.w r3, #0x1f40
0c0e118e beq #0xc0e119a
0c0e1190 mov r0, r4
0c0e1192 pop.w {r4, lr}
0c0e1196 b.w #0xc1a33f4
0c0e119a ldr r0, [r0, #4]
0c0e119c bl #0xc1a33f4
0c0e11a0 ldr r0, [r4, #8]
0c0e11a2 bl #0xc1b4828
0c0e11a6 ldr r0, [r4, #0xc]
0c0e11a8 bl #0xc1b4828
0c0e11ac mov r0, r4
0c0e11ae pop.w {r4, lr}
0c0e11b2 b.w #0xc1a33f4
0c0fffb6 ldr r4, [pc, #0x138]
0c0fffb8 ldr r2, [pc, #0x138]
0c0fffba ldr r3, [r4]
0c0fffbc str r1, [r2]
0c0fffbe cmp r3, #0
0c0fffc0 bne #0xc1000aa
0c0fffc2 bl #0xc1a9ac8
0c0fffc6 cmp r0, #1
0c0fffc8 beq #0xc1000a2
0c0fffca cmp r0, #2
0c0fffcc bne #0xc1000b2
0c0fffce ldr r2, [pc, #0x128]
0c0fffd0 mov r3, r2
0c0fffd2 str r2, [r4]
0c0fffd4 ldr r2, [pc, #0xe8]
0c0fffd6 ldr r3, [r3]
0c0fffd8 ldr r0, [r2]
0c0fffda blx r3
0c1000a2 ldr r2, [pc, #0x5c]
0c1000a4 mov r3, r2
0c1000a6 str r2, [r4]
0c1000a8 b #0xc0fffd4
0c100120 push {r4, lr}
0c100122 ldr r4, [pc, #0x58]
0c100124 ldr r3, [r4]
0c100126 ldr r3, [r3, #4]
0c100128 blx r3
0c10012a movs r3, #0
0c10012c ldr r2, [pc, #0x50]
0c10012e str r3, [r4]
0c100558 movs r1, #0
0c10055a push {r3, r4, r5, lr}
0c10055c movs r3, #0xff
0c10055e mov r4, r1
0c100560 mov r5, r0
0c100562 movs r2, #0x78
0c100564 strb r3, [r0], #1
0c100568 bl #0xc1b5ce0
0c10056c movs r2, #0x28
0c10056e mov r1, r4
0c100570 strh.w r4, [r5, #0x79]
0c100574 add.w r0, r5, #0x7c
0c100578 bl #0xc1b5ce0
0c10057c ldr r1, [pc, #0xc]
0c10057e ldr r2, [pc, #0x10]
0c100580 ldr r3, [pc, #0x10]
0c100582 str r4, [r1]
0c100584 str r4, [r2]
0c100586 str r4, [r3]
0c100588 pop {r3, r4, r5, pc}
0c10086c bx lr
0c1b58a0 push {r0}
0c1b58a2 ldr r0, [pc, #8]
0c1b58a4 mov ip, r0
0c1b58a6 pop {r0}
0c1b58a8 bx ip
0c1b6600 push {r0}
0c1b6602 ldr r0, [pc, #8]
0c1b6604 mov ip, r0
0c1b6606 pop {r0}
0c1b6608 bx ip
0c1b5e50 push {r0}
0c1b5e52 ldr r0, [pc, #8]
0c1b5e54 mov ip, r0
0c1b5e56 pop {r0}
0c1b5e58 bx ip
0c1b5f30 push {r0}
0c1b5f32 ldr r0, [pc, #8]
0c1b5f34 mov ip, r0
0c1b5f36 pop {r0}
0c1b5f38 bx ip
0c1b63e0 push {r0}
0c1b63e2 ldr r0, [pc, #8]
0c1b63e4 mov ip, r0
0c1b63e6 pop {r0}
0c1b63e8 bx ip
0c1b46a0 push.w {r4, r5, r6, r7, r8, lr}
0c1b46a4 sub sp, #8
0c1b46a6 mov r7, r1
0c1b46a8 mov r5, r2
0c1b4828 push {r4, lr}
0c1b482a mov r4, r0
0c1b482c ldr r0, [r0, #0x14]
0c1b482e bl #0xc1b4894
"""
POOLS = [
    (0x0E80C0, (0x200FE2F4,)),
    (
        0x0E80F0,
        (
            0x200FE300,
            0x200FE2F8,
            0x2C21E0B0,
        ),
    ),
    (0x0E8100, (0x2C21E0C4,)),
    (
        0x0E817C,
        (
            0x200FE300,
            0x200FE32C,
        ),
    ),
    (
        0x0E858C,
        (
            0x200FF524,
            0x200FF520,
            0x200FF51C,
        ),
    ),
    (
        0x0E8928,
        (
            0x200FF528,
            0x200FF52C,
            0x200FF530,
            0x200FF548,
            0x200FF538,
            0x200FF540,
            0x200FF544,
            0x200FF54C,
            0x200FF550,
            0x200FF534,
        ),
    ),
    (
        0x0E898C,
        (
            0x200FF550,
            0x200FF54C,
            0x200FF52C,
            0x200FF534,
            0x200FF530,
            0x200FF540,
            0x200FF544,
        ),
    ),
    (
        0x0E8E2C,
        (
            0x200FF5F4,
            0x200FF5F8,
        ),
    ),
    (
        0x0E8E4C,
        (
            0x200FF5F8,
            0x200FF5F4,
        ),
    ),
    (0x19D8AC, (0x0035EB05,)),
    (0x19DE5C, (0x0035E7E5,)),
    (0x19DF3C, (0x00209A91,)),
    (0x19E3EC, (0x00209C41,)),
    (0x19E60C, (0x0035E7CD,)),
    (
        0x2060B0,
        (
            0x0C100871,
            0x0C100951,
            0x0C1009A9,
            0x0C100A51,
        ),
    ),
    (
        0x2060C4,
        (
            0x0C100E01,
            0x0C100E35,
            0x0C100E55,
            0x0C100E91,
        ),
    ),
]


def need(test, label):
    if not test:
        raise ValueError(f"Mismatch: {label}")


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
    need(actual == EXPECTED.strip().splitlines(), "ordered setup and cleanup data flow")
    wanted = {lo + 4 * i: word for lo, pool in POOLS for i, word in enumerate(pool)}
    need(
        words == {k: v for k, v in wanted.items() if k < 0x206000} and len(words) == 36,
        "36 PC-relative object and veneer words",
    )
    for literal in (0xE80F8, 0xE8100):
        off = words[literal] - 0x2C018000
        row = unpack_from("<4I", d, off)
        need(
            row == tuple(wanted[off + 4 * i] for i in range(4)) and all(w & 1 for w in row),
            "four Thumb method pointers",
        )
    audio.verify(d)
    need(words[0xE80F0] == words[0xE817C] == 0x200FE300, "shared active selector")
    # These are the direct count x size requests in instruction order.
    # An indirect allocator may add its own alignment and bookkeeping.
    locations = (0xE892C, 0xE894C, 0xE8930, 0xE893C, 0xE8940)
    args = ((181, 1), (1, 2176), (1, 5376), (1, 2176), (193, 2))
    sizes = {words[where]: a * b for where, (a, b) in zip(locations, args, strict=True)}
    need(len(sizes) == 5 and sum(sizes.values()) == 10295, "mSBC local requests")
    need(
        list(sizes) == [words[j] for j in range(0xE8994, 0xE89A8, 4)],
        "five cleanup slots in allocation order",
    )
    need(words[0xE8944] == words[0xE8990], "shared concealment handle for mSBC")
    need(words[0xE8948] == words[0xE898C] == 0x200FF550, "fixed auxiliary area")
    need(
        words[0xE8E2C] == words[0xE8E50] and words[0xE8E30] == words[0xE8E4C],
        "CVSD reverse cleanup order",
    )
    filled = {0, *range(1, 1 + 120), 121, 122, *range(124, 124 + 40)}
    need(set(range(164)) - filled == {123}, "auxiliary writes")
    need(words[0xE8948] + 164 == words[0xE8E2C], "end of fixed mSBC span")
    common = 0x718
    need(
        sum(sizes.values()) + common == 12111 and 2 * 240 + common == 2296,
        "scoped byte subtotals before converters",
    )
    print(
        "Five mSBC workspace requests: 10,295 B; known subtotals 12,111 B / 2,296 B, excluding converters."
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
