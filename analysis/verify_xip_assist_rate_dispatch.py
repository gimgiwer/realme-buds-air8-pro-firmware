#!/usr/bin/env python3
"""Verify the nominal ANC Assist lane descriptor and two local rate dispatchers."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
DATA = {
    0x0DDC44: (0x0C0F672D,),
    0x0DDDBC: (0x200E3890, 0x200E70E4),
    0x0DDDF4: (0x200E70F0, 0x200E70D8, 0x200E70DC),
    0x0DE480: (0x200CA838, 0x200E70F4, 0x200E7174),
    0x0DE500: (0x200E70F4, 0x200E7174),
    0x0DE70C: (0x200E70D8, 0x200E70F0),
    0x0DE724: (0x200E70DC, 0x200E70E4),
}
REFS = {
    0x0C0F5BF8: 0x0DDC44,
    0x0C0F5CB0: 0x0DDDBC,
    0x0C0F5CB6: 0x0DDDC0,
    0x0C0F5CB2: 0x0DDDF4,
    0x0C0F5CBA: 0x0DDDF8,
    0x0C0F5CCE: 0x0DDDFC,
    0x0C0F6416: 0x0DE480,
    0x0C0F6444: 0x0DE484,
    0x0C0F6446: 0x0DE488,
    0x0C0F64A0: 0x0DE500,
    0x0C0F64A8: 0x0DE504,
    0x0C0F65C8: 0x0DE70C,
    0x0C0F65D0: 0x0DE710,
    0x0C0F65E6: 0x0DE724,
    0x0C0F65EC: 0x0DE728,
    0x0C0F6656: 0x0DE70C,
    0x0C0F665E: 0x0DE710,
    0x0C0F6658: 0x0DE724,
    0x0C0F6660: 0x0DE728,
}
OPS = """
0c0f575c push {r3, lr}
0c0f575e ldr r1, [pc, #8]
0c0f5760 ldr r0, [pc, #8]
0c0f5762 bl #0xc1b60c0
0c0f5bfa add r2, sp, #4
0c0f5c00 str r1, [sp, #0x1c]
0c0f5c08 bl #0xc1a4dc4
0c0f5c2a bl #0xc0f575c
0c0f5cbe add.w lr, r3, #0x1680
0c0f5cc2 add.w sb, r3, #0xb40
0c0f5cc6 add.w r7, r3, #0x21c0
0c0f5cca add.w r6, r3, #0x2d00
0c0f5cd2 str.w lr, [ip]
0c0f5cda strd r7, r6, [r2]
0c0f5ce0 str.w sb, [r8]
0c0f5ce4 str.w r3, [sl]
0c0f640c push {r4, r5, r6, r7, lr}
0c0f640e sub sp, #0x2c
0c0f6410 ldr r4, [sp, #0x40]
0c0f6412 str r0, [sp]
0c0f6414 str r4, [sp, #0x10]
0c0f6418 ldrb.w r0, [sp, #0x44]
0c0f641c ldrb r4, [r4]
0c0f641e strb.w r1, [sp, #4]
0c0f6422 str r2, [sp, #8]
0c0f6424 ldr r1, [sp, #0x48]
0c0f6426 ldrb.w r2, [sp, #0x4c]
0c0f642a strb.w r3, [sp, #0xc]
0c0f642e ldr r3, [sp, #0x50]
0c0f6430 cmp r4, #3
0c0f6432 strb.w r0, [sp, #0x14]
0c0f6436 str r1, [sp, #0x18]
0c0f6438 strb.w r2, [sp, #0x1c]
0c0f643c str r3, [sp, #0x24]
0c0f643e beq #0xc0f647a
0c0f6440 movs r4, #0
0c0f6442 movs r7, #1
0c0f6448 ldr r2, [r6]
0c0f644a lsl.w r3, r7, r4
0c0f644e tst r3, r2
0c0f6450 add.w r4, r4, #1
0c0f6454 beq #0xc0f6472
0c0f6456 ldr r3, [r5]
0c0f6458 cbz r3, #0xc0f6472
0c0f645a ldr r2, [r3, #0x1c]
0c0f645c cbz r2, #0xc0f6472
0c0f645e ldr r3, [r3, #0x10]
0c0f6460 cbz r3, #0xc0f6472
0c0f6462 blx r3
0c0f6464 cmp.w r0, #0x7d00
0c0f6468 bne #0xc0f6472
0c0f646a ldr r3, [r5]
0c0f646c mov r0, sp
0c0f646e ldr r3, [r3, #0x1c]
0c0f6470 blx r3
0c0f6472 cmp r4, #0x20
0c0f6474 add.w r5, r5, #4
0c0f6478 bne #0xc0f6448
0c0f647a movs r0, #0
0c0f647e pop {r4, r5, r6, r7, pc}
0c0f648c push {r4, r5, r6, r7, lr}
0c0f648e sub sp, #0x2c
0c0f6490 ldr r4, [sp, #0x40]
0c0f6492 movs r6, #1
0c0f6494 str r4, [sp, #0x10]
0c0f6496 movs r4, #0
0c0f6498 strb.w r3, [sp, #0xc]
0c0f649c ldrb.w r3, [sp, #0x44]
0c0f64a2 strb.w r3, [sp, #0x14]
0c0f64a6 ldr r3, [sp, #0x48]
0c0f64aa str r3, [sp, #0x18]
0c0f64ac ldrb.w r3, [sp, #0x4c]
0c0f64b0 str r0, [sp]
0c0f64b2 strb.w r3, [sp, #0x1c]
0c0f64b6 ldr r3, [sp, #0x50]
0c0f64b8 strb.w r1, [sp, #4]
0c0f64bc str r3, [sp, #0x20]
0c0f64be ldr r3, [sp, #0x54]
0c0f64c0 str r2, [sp, #8]
0c0f64c2 str r3, [sp, #0x24]
0c0f64c4 ldr r2, [r7]
0c0f64c6 lsl.w r3, r6, r4
0c0f64ca tst r3, r2
0c0f64cc add.w r4, r4, #1
0c0f64d0 beq #0xc0f64ee
0c0f64d2 ldr r3, [r5]
0c0f64d4 cbz r3, #0xc0f64ee
0c0f64d6 ldr r2, [r3, #0x1c]
0c0f64d8 cbz r2, #0xc0f64ee
0c0f64da ldr r3, [r3, #0x10]
0c0f64dc cbz r3, #0xc0f64ee
0c0f64de blx r3
0c0f64e0 cmp.w r0, #0x3e80
0c0f64e4 bne #0xc0f64ee
0c0f64e6 ldr r3, [r5]
0c0f64e8 mov r0, sp
0c0f64ea ldr r3, [r3, #0x1c]
0c0f64ec blx r3
0c0f64ee cmp r4, #0x20
0c0f64f0 add.w r5, r5, #4
0c0f64f4 bne #0xc0f64c4
0c0f64f6 bl #0xc0f96b8
0c0f64fa movs r0, #0
0c0f64fe pop {r4, r5, r6, r7, pc}
0c0f6576 cmp.w r2, #0x3e80
0c0f657c cmp.w r2, #0x7d00
0c0f658e bne #0xc0f6650
0c0f6598 bl #0xc0f6834
0c0f65c6 movs r4, #0
0c0f65ca mov.w r8, #0x78
0c0f65d2 movs r7, #2
0c0f65d4 mov r6, r4
0c0f65d8 add r1, sp, #0x34
0c0f65da vmov s16, r1
0c0f65de add r1, sp, #0x40
0c0f65e0 rsb r5, r5, r5, lsl #4
0c0f65e4 str r1, [sp, #0x1c]
0c0f65ea add r1, sp, #0x3c
0c0f65f0 lsls r5, r5, #5
0c0f65f2 add r2, sp, #0x38
0c0f65f4 str r1, [sp, #0x18]
0c0f65f6 ldr r3, [sp, #0x1c]
0c0f65f8 ldr.w r1, [fp]
0c0f65fc str r3, [sp, #8]
0c0f65fe ldr r3, [sp, #0x18]
0c0f6600 strd r6, r8, [sp, #0x10]
0c0f6604 str r3, [sp]
0c0f6606 movs r3, #1
0c0f6608 add r1, r4
0c0f660a str r1, [sp, #0x34]
0c0f660e str r7, [sp, #0xc]
0c0f6612 vmov r0, s16
0c0f6616 add r1, r4
0c0f6618 str r1, [sp, #0x38]
0c0f661a ldr.w r1, [sl]
0c0f661e str r3, [sp, #4]
0c0f6620 add r1, r4
0c0f6622 str r1, [sp, #0x3c]
0c0f6624 ldr.w r1, [sb]
0c0f662a add r1, r4
0c0f662c str r1, [sp, #0x40]
0c0f662e ldr.w r1, [sb, #4]
0c0f6632 add r1, r4
0c0f6634 str r1, [sp, #0x44]
0c0f6636 add.w r4, r4, #0x1e0
0c0f663a mov r1, r3
0c0f663c bl #0xc0f648c
0c0f6650 movs r6, #0
0c0f6666 add r3, sp, #0x34
0c0f6668 vmov s16, r3
0c0f666c add r3, sp, #0x40
0c0f666e str r3, [sp, #0x1c]
0c0f6670 add r3, sp, #0x3c
0c0f6672 add r2, sp, #0x38
0c0f6674 str r3, [sp, #0x18]
0c0f6676 movs r3, #2
0c0f6678 movs r1, #0xf0
0c0f667a strd r3, r1, [sp, #0xc]
0c0f6680 ldr.w r1, [fp]
0c0f6684 str r3, [sp, #8]
0c0f6686 movs r3, #1
0c0f6688 str r3, [sp, #4]
0c0f668a ldr r3, [sp, #0x18]
0c0f668c add r1, r6
0c0f668e str r3, [sp]
0c0f6690 movs r3, #1
0c0f6692 str r1, [sp, #0x34]
0c0f6696 vmov r0, s16
0c0f669e add r1, r6
0c0f66a0 str r1, [sp, #0x38]
0c0f66a8 add r1, r6
0c0f66aa str r1, [sp, #0x3c]
0c0f66ac ldr.w r1, [sb]
0c0f66b0 add r1, r6
0c0f66b2 str r1, [sp, #0x40]
0c0f66b4 ldr.w r1, [sb, #4]
0c0f66b8 add r1, r6
0c0f66ba str r1, [sp, #0x44]
0c0f66bc mov r1, r3
0c0f66be bl #0xc0f640c
0c0f66ca add.w r6, r6, #0x3c0
0c0f66d2 b #0xc0f6590
0c0f66e8 bl #0xc1b60c0
0c0f673e bl #0xc0f6508
0c0f675a bl #0xc0f6508
0c0f97c8 bl #0xc1b60c0
0c1a795c bl #0xc0f637c
0c1a7960 cmp r0, #0
0c1a7962 bne.w #0xc1a7d50
0c1a7d54 bl #0xc0f6750
"""


def require(check, message):
    if not check:
        raise ValueError(f"Evidence mismatch: {message}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(addr):
        off = addr - BASE
        return next(md.disasm(image[off : off + 4], addr, count=1), None)

    for offset, words in DATA.items():
        require(unpack_from(f"<{len(words)}I", image, offset) == words, f"data at {offset:#x}")
    for addr, offset in REFS.items():
        i = insn(addr)
        require(i and i.mnemonic.startswith("ldr"), f"literal load at {addr:#x}")
        mem = i.operands[1]
        require(
            mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC
            and ((addr + 4) & ~3) + mem.mem.disp - BASE == offset,
            f"literal reference at {addr:#x}",
        )
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = insn(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else "undecodable"
        require(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    require(unpack_from("<I", image, 0x19172C)[0] == 0x0C1A7949, "registered voice branch")
    require(sum(len(row) * 4 for row in DATA.values()) == 60, "typed-byte total")


def check_examples():
    def find_handlers(rate, mode, mask, rows):
        if rate == 32000 and mode == 3:
            return []
        return [i for i in range(32) if mask & (1 << i) and rows.get(i) == rate]

    rates = {0: 32000, 2: 16000, 3: 32000, 4: 16000, 31: 32000}
    mask = (1 << 31) | 0b11101
    require(find_handlers(16000, 3, mask, rates) == [2, 4], "16 kHz slot example")
    require(find_handlers(32000, 0, mask, rates) == [0, 3, 31], "32 kHz slot example")
    require(not find_handlers(32000, 3, mask, rates), "mode 3 early return")
    require(4 * 120 == 0x1E0 and 4 * 240 == 0x3C0, "frame byte step example")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
        check_examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: ordinary ANC Assist rate dispatch, five grouped lanes, and 60 typed bytes.")


if __name__ == "__main__":
    main()
