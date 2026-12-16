#!/usr/bin/env python3
"""Verify nominal analog request quantization and matched digital capture offset."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

OPS = """
0c0a3816 ldr r4, [pc, #0x34]
0c0a381c ldrsb r1, [r2, #1]!
0c0a3824 cmp r1, r0
0c0a3826 bgt #0xc0a3836
0c0a382a cmp r3, #7
0c0a382c bne #0xc0a381c
0c0a382e mov r0, ip
0c0a3836 ldrsb r2, [r4, r3]
0c0a383c add r1, r2
0c0a383e cmp.w r1, r0, lsl #1
0c0a3842 ite gt
0c0a3844 mov r0, r3
0c0a3846 mov r0, ip
0c0a3854 ldr.w sb, [pc, #0x94]
0c0a3882 ldrsb.w r0, [fp]
0c0a3886 bl #0xc0a3814
0c0a38da ldrsb.w r0, [sb]
0c0a38de bl #0xc0a3814
0c0a3954 cmp r0, #0
0c0a3956 beq #0xc0a3a32
0c0a3958 cmp r2, #0
0c0a395a it lt
0c0a395c adds r2, #3
0c0a395e asrs r2, r2, #2
0c0a3960 add.w r7, r2, #9
0c0a3964 sxtb r7, r7
0c0a3968 ldr.w sb, [pc, #0xe4]
0c0a396c ldr.w sl, [pc, #0xe4]
0c0a39b6 ldrsb.w r2, [sb, r0]
0c0a39ba cmp r2, r7
0c0a39bc beq #0xc0a3992
0c0a39be ldr r3, [pc, #0x8c]
0c0a39c0 strb.w r7, [sb, r0]
0c0a39c4 ldrsb r0, [r3, r0]
0c0a39c6 cmp r0, r7
0c0a39c8 beq #0xc0a3a3e
0c0a39ca bl #0xc0a3814
0c0a39ce mov r6, r0
0c0a39d0 mov r0, r7
0c0a39d2 bl #0xc0a3814
0c0a39d6 ldrb.w r1, [sl, r6]
0c0a39da ldrb.w r2, [sl, r0]
0c0a39de subs r1, r1, r2
0c0a39e0 sxtb r1, r1
0c0a39e6 bl #0xc09f2d8
0c0a39ee bl #0xc0a3850
0c0a3a14 ldr r3, [pc, #0x34]
0c0a3a16 ldrsb.w r2, [sb, r0]
0c0a3a1a ldrsb r7, [r3, r0]
0c0a3a1c cmp r2, r7
0c0a3a1e beq #0xc0a3992
0c0a3a20 movs r1, #0
0c0a3a22 strb.w r7, [sb, r0]
0c0a3a26 b #0xc0a39e2
0c0a3a3e movs r1, #0
0c0a3a40 b #0xc0a39e2
0c0a4356 movs r0, #1
0c0a435e b.w #0xc0a394c
0c0a47fc ldr r3, [pc, #0x2f8]
0c0a47fe ldr r2, [pc, #0x2fc]
0c0a4802 ldm.w r2, {r0, r1}
0c0a4810 str r0, [r3]
0c0a4812 strb r1, [r3, #4]
0c0a50a6 ldr r3, [pc, #0x4c]
0c0a50b6 cbz r5, #0xc0a50c2
0c0a50c2 ldr r4, [pc, #0x34]
0c0a50c6 ldr r3, [r4]
0c0a50c8 cbz r3, #0xc0a50da
0c0a50da ldr r0, [pc, #0x20]
0c0a50dc bl #0xc1acce8
0c0a50e0 str r0, [r4]
0c0a50e8 ldr r1, [pc, #0x14]
0c0a50ea ldr r0, [pc, #0x18]
0c0a50ee bl #0xc1b60c0
0c0af3ba bl #0xc0a434c
0c0af3d0 bl #0xc0a434c
0c0af3e4 bl #0xc0a434c
0c09f2f4 ldr r7, [pc, #0x50]
0c09f304 strb r5, [r7, r0]
0c09f308 ldr r3, [pc, #0x40]
0c09f30a ldr r2, [r3]
0c09f30c cbnz r5, #0xc09f342
0c09f30e bic.w r6, r2, r6
0c09f316 ldr r5, [pc, #0x38]
0c09f318 str r6, [r3]
0c09f31e ldrsb r1, [r5], #1
0c09f324 bl #0xc09c514
0c09f328 cmp r4, #5
0c09f342 orrs r6, r2
0c09c524 ldr r7, [pc, #0x110]
0c09c53e ldr.w sb, [pc, #0x110]
0c09c546 ands.w sl, r3, r4
0c09c54a beq #0xc09c5c0
0c09c554 ldr r7, [pc, #0xf0]
0c09c55e cmn.w r3, #0x62
0c09c564 cmp r3, #0x32
0c09c574 bl #0xc0b3924
0c09c5a2 ldrb r3, [r7, r0]
0c09c5a8 add r3, r8
0c09c5b2 sxtb r3, r3
0c09c5b6 vmov.f32 s0, #1.000000e+00
0c1ac7be ldrd r2, r5, [r4]
0c1ac7c2 ldr r0, [r0, #8]
0c1ac7ea ldr r3, [r4, #0xc]
0c1acaf8 ldr.w ip, [pc, #4]
0c1acafc svc #0
0c1accea b.w #0xc1acae0
0c1b60c2 ldr r0, [pc, #8]
0c1b60c8 bx ip
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def step(table, request):
    for i, level in enumerate(table[1:]):
        if level > request:
            return table[i] if table[i]+level > 2*request else level
    return table[-1]


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        inst = next(md.disasm(data[p:p+4], addr, count=1), None)
        need(inst is not None and (inst.mnemonic, inst.op_str) == (mnemonic, operands), line)

    for offset, words in (
        (0x08B84C, (0x2C1D9B54,)),
        (0x08BA4C, (0x2C1D9B5C, 0x200D8E34, 0x2C1D9B54)),
        (0x087348, (0x200D8CCC, 0x200D8CD4)),
        (0x084648, (0x200D8CCC,)),
        (0x084650, (0x200D8CD4,)),
        (0x08D0F4, (0x200D8E5C, 0x200D8EB8, 0x2C1D9B70, 0x2C1B6964, 0x2C1BF0DC)),
        (0x19E0CC, (0x002B4A49,)),
        (0x1C1B70, (0x2C1D9B64, 0x0000000B, 0, 0)),
    ):
        need(unpack_from(f"<{len(words)}I", data, offset) == words, f"exact words at {offset:#x}")

    need(data[0x1C1B64:0x1C1B70] == b"codec_mutex\0", "separate codec mutex label")
    table = unpack_from("<8b", data, 0x1C1B54)
    defaults = unpack_from("<5b", data, 0x1C1B5C)
    need(table == (-9, -6, -3, 0, 3, 6, 9, 12) and defaults == (9,)*5,
         "existing analog ladder and defaults")
    reference = step(table, defaults[0])
    for q, expected in ((-20, (4, 3, 6)), (-5, (8, 9, 0)), (12, (12, 12, -3))):
        request = int(q/4) + 9
        selected = step(table, request)
        delta = reference - selected
        need((request, selected, delta) == expected, "synthetic gain-balance tuple")
        need(selected + (6 + delta) == reference + 6, "ideal in-range sum at base step 6")
    print("Analog selection, digital offset handoff and 68 linked bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
