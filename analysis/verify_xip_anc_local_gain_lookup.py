#!/usr/bin/env python3
"""Verify the stock ANC local gain-step table and ordinary lookup semantics."""
from argparse import ArgumentParser
from decimal import Decimal, localcontext
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
POOL = 0x0C0F8B48
TABLE = 0x2C21DA78

STEPS = (
    362, 373, 383, 395, 406, 418, 430, 443, 456, 469, 483, 497, 512,
    526, 542, 558, 574, 591, 608, 626, 644, 663, 682, 702, 723,
)

OPS = """
0c07b118 ldr.w r3, [r3, #0x186]
0c07b11c str r3, [r0]
0c07b11e movs r0, #1
0c07b120 bx lr
0c0f8aa8 mov r5, r1
0c0f8ab4 mov r8, r3
0c0f8acc add r0, sp, #8
0c0f8ace bl #0xc07b114
0c0f8ad2 cbz r0, #0xc0f8b08
0c0f8ad4 ldr r2, [sp, #8]
0c0f8ad6 mov.w r6, #0x16a
0c0f8ada add.w r2, r2, #0x200
0c0f8ade mov.w ip, #0
0c0f8ae2 ldr r3, [pc, #0x64]
0c0f8ae4 str r2, [r5]
0c0f8ae6 b #0xc0f8af6
0c0f8ae8 add.w ip, ip, #1
0c0f8aec cmp.w ip, #0x19
0c0f8af0 beq #0xc0f8b3c
0c0f8af2 ldrsh.w r6, [r3, ip, lsl #2]
0c0f8af6 cmp r2, r6
0c0f8af8 bgt #0xc0f8ae8
0c0f8afa ldr r3, [pc, #0x4c]
0c0f8afc add.w ip, r3, ip, lsl #2
0c0f8b00 ldrsh.w r3, [ip, #2]
0c0f8b04 str.w r3, [r8]
0c0f8b3c mov.w r3, #0x200
0c0f8b40 str.w r3, [r8]
0c0f8b44 b #0xc0f8b08
0c0f8ba6 add r3, sp, #0xc
0c0f8baa add r1, sp, #4
0c0f8bac bl #0xc0f8a94
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def lookup(offset, rows):
    """Model the two ordinary result words, not the physical signal path."""
    requested = offset + 512
    limit = 362
    for i, (_, complement) in enumerate(rows):
        if i:
            limit = rows[i][0]
        if requested <= limit:
            return requested, complement
    return requested, 512


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        addr = int(p, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, 1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for addr, immediate in ((0x0C0F8AE2, 0x64), (0x0C0F8AFA, 0x4C)):
        need(((addr + 4) & ~3) + immediate == POOL, f"pool reference {addr:#x}")
    need(unpack_from("<I", data, POOL-XIP) == (TABLE,), "literal points to gain table")

    p = TABLE - FLASH
    rows = tuple(iter_unpack("<hh", data[p:p+100]))
    need(rows == tuple(zip(STEPS, reversed(STEPS), strict=True)), "25 exact signed row pairs")
    need(all(a < b for a, b in pairwise(STEPS)), "strict thresholds")
    need(rows == tuple((b, a) for a, b in reversed(rows)), "reverse symmetry")

    # Model comparisons on each exact threshold and its two neighbors.
    for i, (limit, pair) in enumerate(rows):
        need(lookup(limit-512, rows) == (limit, pair), f"exact comparison row {i}")
        need(lookup(limit-513, rows) == (limit-1, pair), f"below row {i}")
        following = rows[i+1][1] if i + 1 < len(rows) else 512
        need(lookup(limit-511, rows) == (limit+1, following), f"above row {i}")
    for n, pair in ((352, 723), (362, 723), (363, 702), (511, 512), (512, 512),
                    (513, 497), (723, 362), (724, 512)):
        need(lookup(n-512, rows) == (n, pair), f"synthetic request {n}")

    # This describes the stored values only; no such conversion is run as part of lookup.
    with localcontext() as ctx:
        ctx.prec = 80
        for i, row in enumerate(rows):
            delta_over_twenty = Decimal(i-12) / 80
            expected = tuple(int(512 * Decimal(10) ** d)
                             for d in (delta_over_twenty, -delta_over_twenty))
            need(row == expected, f"truncated mathematical table fit row {i}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("verified: 25 ANC local gain rows and the exact comparison/neutral branches")


if __name__ == "__main__":
    main()
