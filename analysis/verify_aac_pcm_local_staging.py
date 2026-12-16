#!/usr/bin/env python3
"""Verify the CP4 AAC local PCM output suffix without executing firmware."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, EXEC = 0x2C018000, 0x00200B80
SUFFIX, END = 0x00201A74, 0x00201AAC
MASK = (1 << 32) - 1

# Decode together so Capstone can track the IT block's condition suffixes.
EXPECTED = (
    (0x00201A74, "ldr", "r2, [r5, #4]"),
    (0x00201A76, "mov", "r3, r0"),
    (0x00201A78, "ldr", "r1, [r5]"),
    (0x00201A7A, "lsrs", "r2, r2, #1"),
    (0x00201A7C, "mov", "r0, r6"),
    (0x00201A7E, "bl", "#0x201934"),
    (0x00201A82, "mov", "r4, r0"),
    (0x00201A84, "mov", "r0, r6"),
    (0x00201A86, "bl", "#0x201948"),
    (0x00201A8A, "mov", "r2, r0"),
    (0x00201A8C, "sub.w", "r3, r4, #0x4000"),
    (0x00201A90, "cmp.w", "r3, #0x1000"),
    (0x00201A94, "ldrd", "r3, r2, [r2, #4]"),
    (0x00201A98, "mul", "r3, r2, r3"),
    (0x00201A9C, "lsl.w", "r3, r3, #1"),
    (0x00201AA0, "str", "r3, [r5, #8]"),
    (0x00201AA2, "ite", "hs"),
    (0x00201AA4, "movhs", "r0, r4"),
    (0x00201AA6, "movlo.w", "r0, #0x4000"),
    (0x00201AAA, "pop", "{r4, r5, r6, pc}"),
)


def need(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(image: bytes) -> None:
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", image, 0x1C1414)
    start, end = (directory[k] - FLASH for k in (30, 43))
    need((start, end) == (0x02C098, 0x02D138), "slot 4 text placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        p = start + addr - EXEC
        need(start <= p < end, f"slot 4 alias at {addr:#x}")
        return p

    def exact(a: int, op: str, args: str) -> None:
        p = off(a)
        i = next(md.disasm(image[p:min(p + 4, end)], a, count=1), None)
        need(i is not None and (i.mnemonic, i.op_str) == (op, args), f"{a:#x}: {op} {args}")

    exact(0x00201A5E, "mov", "r5, r2")
    exact(0x00201948, "b.w", "#0x35c030")
    exact(0x00201386, "bl", "#0x201a58")
    exact(0x0020138A, "mov", "r6, r0")
    exact(0x00201390, "cmp", "r6, #0")
    exact(0x00201392, "beq", "#0x201408")

    suffix = tuple(md.disasm(image[off(SUFFIX):off(END)], SUFFIX))
    got = tuple((i.address, i.mnemonic, i.op_str) for i in suffix)
    need(got == EXPECTED, "complete PCM suffix and IT selection")
    need(suffix[-1].address + suffix[-1].size == END, "suffix return boundary")
    writes_flags = tuple(i.address for i in suffix if i.update_flags)
    need(writes_flags == (0x00201A7A, 0x00201A90), "slot shift and surviving comparison flags")

    # Examples for the equivalent unsigned 32-bit arithmetic.
    for capacity, slots in ((0, 0), (1, 0), (6, 3), (4096, 2048), (4097, 2048)):
        need(capacity >> 1 == slots, f"slot calculation for {capacity}")
    for a, b, count in ((0, 2, 0), (1024, 2, 4096), (0x80000000, 1, 0), (MASK, 2, MASK - 3)):
        need((a * b * 2) & MASK == count, f"byte count for {a:#x}, {b:#x}")
    for raw, expected in (
        (0, 0), (0x3FFF, 0x3FFF), (0x4000, 0x4000), (0x4001, 0x4000),
        (0x4FFF, 0x4000), (0x5000, 0x5000), (0x80004000, 0x80004000), (MASK, MASK),
    ):
        result = 0x4000 if ((raw - 0x4000) & MASK) < 0x1000 else raw
        need(result == expected, f"unsigned return code fold for {raw:#x}")


def main() -> None:
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as e:
        ap.exit(2, f"{e}\n")
    print("OK: AAC PCM slot capacity, two-word byte count and unsigned return code fold")


if __name__ == "__main__":
    main()
