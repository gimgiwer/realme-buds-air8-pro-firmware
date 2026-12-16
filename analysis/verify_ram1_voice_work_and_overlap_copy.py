#!/usr/bin/env python3
"""Verify ordinary voice workspace tracking, work status and STFT history moves."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"


def need(ok, what):
    if not ok:
        raise ValueError(what)


def file_offset(pc):
    for start, end, off in (
        (0x00200000, 0x00200B78, 0x01D0C8),
        (0x00200B80, 0x0020E500, 0x01DCA8),
        (0x002B0200, 0x002B96F8, 0x0020B0),
        (0x002B9B20, 0x002C8100, 0x00B5A8),
        (0x0C018000, 0x0C1C8000, 0),
    ):
        if start <= pc < end:
            return off + pc - start
    raise ValueError(f"unmapped witness {pc:#x}")


def move(buffer, d, s, n):
    """Model the direction of nominal in-buffer byte copies."""
    indices = range(n - 1, -1, -1) if s < d < s + n else range(n)
    for k in indices:
        buffer[d + k] = buffer[s + k]
    return bytes(buffer)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected):
        off = file_offset(pc)
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * len(expected)], pc, count=len(expected)))
        need(got == expected, f"instruction block {pc:#x}")

    def literal(pc, expected, off, value):
        ops(pc, expected)
        ins = next(cs.disasm(data[file_offset(pc):file_offset(pc) + 4], pc, count=1))
        ref = ins.operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(file_offset(((pc + 4) & ~3) + ref.mem.disp) == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal word {off:#x}")

    literal(0x002B2CFA, "ldr r3, [pc, #0x118]", 0x004CC4, 0x002B2AE9)
    ops(0x002B2CFE, "str r3, [r5, #8]", "str r6, [r5, #4]")
    ops(0x0C107BE0, "movs r3, #8", "add r2, sp, #0x10", "movs r1, #0x23", "blx r4")
    ops(0x002079DA, "movs r3, #8", "add r2, sp, #0x14", "movs r1, #0x24", "blx r8")
    ops(0x002B2AE8, "push {r4, r5, r6, lr}", "mov r4, r2", "cbz r3, #0x2b2b22",
        "cmp r2, #0", "beq.w #0x2b2c18", "sub.w r2, r1, #0x23", "cmp r2, #0x20",
        "bhi #0x2b2b50", "tbb [pc, r2]")
    for selector in (0x23, 0x24):
        off = file_offset(0x002B2B00) + selector - 0x23
        need(off in (0x0049B0, 0x0049B1), "ordinary selector row")
        entry = data[off]
        need(entry == 0x2F and 0x002B2B00 + 2 * entry == 0x002B2B5E, "common target")
    ops(0x002B2B5E, "cmp r3, #8", "bne #0x2b2c1c", "ldr r6, [r4]")
    ops(0x002B2B6E, "mov r0, r6", "bl #0x2b301c", "mov r2, r0")
    literal(0x002B2B7A, "ldr r1, [pc, #0xc0]", 0x004AEC, 0x20101754)
    ops(0x002B2B7C, "str r2, [r4, #4]", "ldrh r3, [r1, #0x20]", "ldr r0, [pc, #0xbc]",
        "adds r4, r3, #1", "adds r3, #4", "strh r4, [r1, #0x20]",
        "str.w r2, [r1, r3, lsl #2]", "blx r6", "mov r0, r5", "pop {r4, r5, r6, pc}")
    ops(0x002B2B78, "movs r5, #0")
    literal(0x002B2FAC, "ldr r5, [pc, #0x24]", 0x004E84, 0x20101760)
    ops(0x002B2FAE, "ldr r0, [r5, #4]!", "adds r4, #1", "cbz r0, #0x2b2fbc",
        "bl #0x2b3020", "str r7, [r5]", "ldrh r3, [r6, #0x20]", "cmp r3, r4",
        "bgt #0x2b2fae")

    ops(0x002B2CAC, "ldr.w r3, [sl, #0xc]", "ldr r1, [pc, #0x14c]", "cmp r3, #0",
        "ite ne", "movne r3, #1", "moveq r3, #0", "strh r3, [r6, #6]")
    ops(0x00200A56, "bl #0x2b2fe0", "bl #0x2b6fbc", "ldr r4, [pc, #0xc4]",
        "ldr r5, [pc, #0xc4]", "subs r0, r0, r6")
    literal(0x002B2FE2, "ldr r3, [pc, #0x20]", 0x004EB4, 0x20101754)
    ops(0x002B2FE4, "ldrh r2, [r3, #6]", "cbz r2, #0x2b2ffa",
        "ldr r0, [r3, #0xc]", "cbz r0, #0x2b2ffe", "ldr r3, [r0]",
        "cbz r3, #0x2b2ffe", "ldr r3, [r3, #0xc]", "cbz r3, #0x2b2ffe",
        "blx r3", "movs r0, #0", "pop {r3, pc}")
    literal(0x002B2FFA, "ldr r0, [pc, #0xc]", 0x004EB8, 0x80000100)
    ops(0x002B2FFC, "pop {r3, pc}")
    literal(0x002B2FFE, "ldr r0, [pc, #0xc]", 0x004EBC, 0x80000010)
    ops(0x002B3000, "pop {r3, pc}")

    ops(0x0C10855A, "add.w r8, r3, sb, lsl #2", "lsl.w fp, sb, #2")
    ops(0x0C10857C, "ldr r0, [r4]", "mov r2, fp", "mov r1, r8", "bl #0xc1b56b0")
    ops(0x0C1085EA, "ldr r4, [r4]", "lsl.w r6, r8, #2", "add.w r1, r4, r8, lsl #2",
        "mov r2, r6", "mov r0, r4", "bl #0xc1b56b0")
    ops(0x0C1B56B0, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    literal(0x0C1B56B2, "ldr r0, [pc, #8]", 0x19D6BC, 0x002B3019)
    ops(0x002B3018, "b.w #0x2bcdec")
    ops(0x002BCDEC, "cmp r0, r1", "push {r4, lr}", "add.w r4, r1, r2", "bls #0x2bcdfc",
        "cmp r4, r0", "mov r3, r4", "bhi #0x2bce0c", "subs r3, r0, #1",
        "cmp r1, r4", "beq #0x2bce14", "ldrb r2, [r1], #1",
        "strb r2, [r3, #1]!", "b #0x2bcdfe")
    ops(0x002BCE0C, "add r2, r0", "mov r1, r0", "cmp r2, r1", "bne #0x2bce16",
        "pop {r4, pc}", "ldrb r4, [r3, #-0x1]!", "strb r4, [r2, #-0x1]!", "b #0x2bce10")

    for d, s, n, expected in (
        (0, 2, 4, b"CDEFEFGH"),
        (2, 0, 4, b"ABABCDGH"),
        (4, 0, 4, b"ABCDABCD"),
        (2, 0, 0, b"ABCDEFGH"),
    ):
        need(move(bytearray(b"ABCDEFGH"), d, s, n) == expected, f"copy fixture {(d, s, n)}")
    history = bytearray(i % 251 for i in range(1920))
    need(move(history[:], 0, 960, 960)[:960] == bytes(history[960:]), "nominal H=240 shift")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("RAM1 voice workspace tracking, work return words, STFT copy direction and 22 data bytes")


if __name__ == "__main__":
    main()
