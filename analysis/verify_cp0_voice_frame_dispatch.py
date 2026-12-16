#!/usr/bin/env python3
"""Verify the ordinary CP0 voice entry, handoff order and module dispatch."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x024834, 0x024844), (0x024F14, 0x024F18), (0x024F1C, 0x024F20),
         (0x024F7C, 0x024F84), (0x02B2C4, 0x02B2C8), (0x02B344, 0x02B348),
         (0x02B364, 0x02B368))
LITERALS = (
    (0x002076F4, 0x024834, 0x2C1C17C8),
    (0x002076FA, 0x024838, 0x80000200),
    (0x002076FE, 0x02483C, 0x2C1C17A8),
    (0x00207706, 0x024840, 0x80000010),
    (0x00207DA6, 0x024F14, 0x2C1C1118),
    (0x00207DC0, 0x024F1C, 0x80000010),
    (0x00207E3C, 0x024F7C, 0x2C1C1138),
    (0x00207E4E, 0x024F80, 0x80000010),
    (0x0020E192, 0x02B2C4, 0x0C106D7D),
    (0x0020E212, 0x02B344, 0x0C1079ED),
    (0x0020E232, 0x02B364, 0x0C107EFD),
    # Companion route evidence, not counted here.
    (0x002077DA, 0x024A44, 0x2C21F0B8),
    (0x002077EC, 0x024A54, 0x2C21ED0C),
)
OPS = """
207694 b.w #0x207e00
2076a0 ldr.w r8, [sp, #0x30]
2076aa bl #0x207eb8
2076ae ldrh.w r1, [r0, #0x48]
2076b2 cmp r1, r8
2076b4 bne #0x2076fe
2076b6 cbz r4, #0x2076f4
2076ba cbz r3, #0x2076f4
2076be cbz r3, #0x2076f4
2076c2 cbz r3, #0x2076f4
2076c6 cbz r3, #0x2076f4
2076c8 cbz r6, #0x2076f4
2076ca ldr r6, [r6]
2076cc cbz r6, #0x2076f4
2076ce cbz r5, #0x2076f4
2076d2 cbz r3, #0x2076f4
2076d4 ldr r0, [r4]
2076d6 ldr r1, [r4, #4]
2076d8 ldr r2, [r4, #8]
2076da ldr r3, [r4, #0xc]
2076dc add r4, sp, #4
2076de stm r4!, {r0, r1, r2, r3}
2076e0 mov r3, r8
2076e2 mov r2, r5
2076e4 add r1, sp, #4
2076e8 str r6, [sp, #0x14]
2076ea bl #0x207be8
2076f0 pop.w {r4, r5, r6, r7, r8, pc}
2077e4 strd r1, r2, [sp, #8]
2077f2 movs r3, #2
2077f8 strd r1, r2, [sp, #0x1c]
2077fc strd r3, r6, [sp, #0x24]
207af2 bl #0x20e110
207c00 ldr r3, [r7, #0x44]
207c02 ldrh.w r0, [r7, #0xac]
207c0a str r3, [r7, #0x44]
207c0e ldrh.w r6, [r7, #0x40]
207c12 ldr.w r3, [r7, #0xb4]
207c16 add.w r0, r1, r0, lsl #2
207c1c ldr r2, [r1], #4
207c20 strh r6, [r3, #8]
207c24 strd r2, r5, [r3]
207c28 strh r4, [r3, #0xa]
207c2a add.w r3, r3, #0xc
207c2e bne #0x207c1c
207c32 bl #0x20e210
207c36 ldr.w r3, [r7, #0xa4]
207c44 mov.w sl, #0
207c4c ldr r3, [r0]
207c50 ldr r3, [r3, #4]
207c52 blx r3
207c54 cmp r0, #0
207c56 bne.w #0x207d98
207c5a ldr.w r3, [sb, #0xa4]
207c5e add.w sl, sl, #1
207c66 ldr.w r3, [sb, #0xa8]
207c6a ldr.w r7, [r3, sl, lsl #2]
207c6e ldrd r0, r6, [r7, #4]
207c72 cmp r0, #0
207c74 bne #0x207c4c
207c78 ldrh r5, [r7, #0xc]
207c80 ldrh r5, [r7, #0xe]
207c8c ldr r5, [r4, #8]
207caa cbz r3, #0x207ce4
207cb0 add.w r8, r6, r3, lsl #2
207cbe ldr.w r3, [r5, #0xbc]
207cc2 ldr r0, [r4], #4
207cc6 ldr.w r1, [r3, fp, lsl #2]
207cca adds r0, #8
207ccc adds r1, #8
207cd2 bl #0x20e190
207cda ldrh.w r3, [r5, #0xb8]
207ce0 bgt #0x207cbe
207ce6 cbz r3, #0x207d10
207cee ldr.w r3, [r5, #0xb0]
207cf2 ldr r1, [r6, #4]!
207cf6 ldr.w r0, [r3, r4, lsl #2]
207cfa adds r1, #8
207cfc adds r0, #8
207d00 bl #0x20e190
207d08 ldrh.w r3, [r5, #0xac]
207d0e bgt #0x207cee
207d40 blx r4
207d42 cmp r0, #0
207d44 bne #0x207dc4
207d4a bne #0x207c5a
207d66 ldrh.w r1, [r7, #0xb8]
207d6c ldrh.w r0, [r7, #0x40]
207d70 ldr.w r3, [r7, #0xc0]
207d78 ldr r2, [r8], #4
207d7c strh r0, [r3, #8]
207d80 strd r2, r5, [r3]
207d84 add.w r3, r3, #0xc
207d88 bne #0x207d78
207d8c bl #0x20e230
207dae b #0x207d66
207e02 cbz r0, #0x207e4e
207e04 ldr r7, [r0, #8]
207e06 cbz r7, #0x207e4e
207e08 ldr r3, [r7, #0x44]
207e0a ldr.w r2, [r7, #0xa4]
207e10 str r3, [r7, #0x44]
207e12 movs r5, #0
207e18 ldr.w r3, [r7, #0xa4]
207e1e bls #0x207e48
207e20 ldr.w r3, [r7, #0xa8]
207e24 ldr.w r6, [r3, r5, lsl #2]
207e28 ldrd r0, r1, [r6, #4]
207e2c ldr r3, [r0]
207e2e ldr r3, [r3, #4]
207e30 blx r3
207e32 adds r5, #1
207e34 mov r4, r0
207e36 cmp r0, #0
207e38 beq #0x207e18
207e3a ldr r1, [r6]
207e40 bl #0x2b2a70
207e44 mov r0, r4
207eba ldr r0, [r0, #4]
207ebe adds r0, #4
20e198 bx ip
20e218 bx ip
20e238 bx ip
2b2ff0 ldr r3, [r3, #0xc]
2b2ff4 blx r3
2b2ff6 movs r0, #0
"""


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: {got!r} != {expected!r}")


def offset(v):
    if 0x00200B80 <= v < 0x0020E290:
        return v - 0x00200B80 + 0x01DCA8
    if 0x002B0200 <= v < 0x002B96F8:
        return v - 0x002B0200 + 0x0020B0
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

    for line in OPS.strip().splitlines():
        address, mnemonic, operands = line.split(maxsplit=2)
        i = insn(int(address, 16))
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb {address}")
    for v, p, value in LITERALS:
        i = insn(v)
        op = i.operands[-1]
        equal((i.mnemonic, op.type, op.mem.base), ("ldr", ARM_OP_MEM, ARM_REG_PC),
              f"literal load {v:#x}")
        equal(offset(((v + 4) & ~3) + op.mem.disp), p, f"literal displacement {v:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal word {p:#x}")

    equal(unpack_from("<2I", image, 0x242D90), (0x00207699, 0x00207695),
          "distinct process and co-process interface methods")
    equal(unpack_from("<I3H", image, 0x2070B8), (0x2C21F0C4, 0, 5, 1), "XIP PCM interface header")
    rows = tuple(unpack_from("<5H", image, 0x2070C4 + 10 * i) for i in range(6))
    equal(rows, (*((0, key, 0, 0x0200, 0) for key in (1, 2, 0, 0x0101, 0x0200)),
                 (1, 0x1400, 0, 0x0403, 1)), "ordered PCM call ports")
    equal(tuple(unpack_from("<2I", image, 0x206D0C + 24 * i) for i in range(2)),
          ((0x2001E0CC, 0x031100), (0x2001E410, 0x042200)), "stored CP instance order")
    equal(tuple(unpack_from("<I", image, p)[0] for p in (0x04FF50, 0x050294)),
          (0x00205731, 0x0020722D), "process slots in the two CP method tables")
    equal(sum(hi - lo for lo, hi in SPANS), 44, "new data byte count")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("CP0 voice frames: 5+1 ports, distinct XIP/CP dispatch and 44 data bytes passed")


if __name__ == "__main__":
    main()
