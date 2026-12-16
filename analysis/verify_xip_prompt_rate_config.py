#!/usr/bin/env python3
"""Check the nominal stock prompt rate snapshot and configuration handoff."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
UPPER = 0x0035C000 - 0x019B88
SEQUENCES = (
    (XIP, 0x0C1ABBF8, 0x0C1ABBFC, """
0c1abbf8 ldrb.w r8, [r1, #8]
"""),
    (XIP, 0x0C1ABCE4, 0x0C1ABD36, """
0c1abce4 ldr.w r0, [fp]
0c1abce8 add r1, sp, #0x18
0c1abcea bl #0xc1b5c80
0c1abcee ldrb.w r3, [sp, #0x19]
0c1abcf2 movs r1, #0
0c1abcf4 subs r3, #1
0c1abcf6 uxtb r3, r3
0c1abcf8 cmp r3, #2
0c1abcfa itet ls
0c1abcfc ldrls r2, [pc, #0x1ac]
0c1abcfe movhi.w fp, #0x3e80
0c1abd02 ldrls.w fp, [r2, r3, lsl #2]
0c1abd06 movs r2, #0x24
0c1abd08 add.w r0, sp, r2
0c1abd0c bl #0xc1b5ce0
0c1abd10 movw r3, #0x1801
0c1abd14 cmp.w r8, #0x2e
0c1abd18 strh.w r3, [sp, #0x30]
0c1abd1c itt ne
0c1abd1e ldrne r3, [pc, #0x190]
0c1abd20 ldrne.w fp, [r3]
0c1abd24 movw r3, #0xc03
0c1abd28 strh.w r3, [sp, #0x32]
0c1abd2c sub.w r3, r6, #0x47
0c1abd30 cmp r3, #0x17
0c1abd32 str.w fp, [sp, #0x28]
"""),
    (XIP, 0x0C1ABD76, 0x0C1ABD80, """
0c1abd76 movs r0, #3
0c1abd78 add r2, sp, #0x24
0c1abd7a str r3, [sp, #0x40]
0c1abd7c bl #0xc1a4dc4
"""),
    (XIP, 0x0C1B5C80, 0x0C1B5C8A, """
0c1b5c80 push {r0}
0c1b5c82 ldr r0, [pc, #8]
0c1b5c84 mov ip, r0
0c1b5c86 pop {r0}
0c1b5c88 bx ip
"""),
    (UPPER, 0x0035E818, 0x0035E83A, """
0035e818 mov r3, r1
0035e81a cbz r0, #0x35e832
0035e81c cbz r1, #0x35e832
0035e81e mov.w ip, #0
0035e822 add.w r0, r0, #0x14e0
0035e826 adds r0, #8
0035e828 ldm r0, {r0, r1, r2}
0035e82a stm.w r3, {r0, r1, r2}
0035e82e mov r0, ip
0035e830 bx lr
0035e832 mov.w ip, #1
0035e836 mov r0, ip
0035e838 bx lr
"""),
)


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def rate_from_info(info, request, table, ram_rate):
    index = (info[1] - 1) & 255
    from_info = table[index] if index <= 2 else 16000
    return from_info if request == 0x2E else ram_rate


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for base, start, end, rows in SEQUENCES:
        actual = [
            f"{ins.address:08x} {ins.mnemonic} {ins.op_str}".rstrip()
            for ins in md.disasm(data[start - base : end - base], start)
        ]
        require(actual == rows.strip().splitlines(), f"Thumb sequence at {start:#010x}")

    for ins, disp, expected_file, expected in (
        (0x0C1ABCFC, 0x1AC, 0x193EAC, 0x2C223D48),
        (0x0C1ABD1E, 0x190, 0x193EB0, 0x200CE1C8),
        (0x0C1B5C82, 8, 0x19DC8C, 0x0035E819),
    ):
        off = ((ins + 4) & ~3) + disp - XIP
        require(off == expected_file and unpack_from("<I", data, off)[0] == expected, f"literal at {ins:#010x}")

    rate_table = unpack_from("<3I", data, 0x2C223D48 - 0x2C018000)
    require(rate_table == (32000, 44100, 48000), "existing rate table")
    default, = unpack_from("<I", data, 0x23E104 + 0x200CE1C8 - 0x200C8180)
    require(default == 16000, "stock initialized RAM rate")
    results = []
    for code in (0, 1, 2, 3):
        info = pack("<3I", 0x8E0000AA | (code << 8), 0x76543210, 0x11223344)
        results.append((rate_from_info(info, 0x2E, rate_table, default), rate_from_info(info, 0x31, rate_table, default)))
    require(results == [(16000, 16000), (32000, 16000), (44100, 16000), (48000, 16000)], "synthetic rate pairs")
    require(rate_from_info(info, 0x31, rate_table, 32000) == 32000, "RAM-rate override control")
    print("Prompt snapshot +0x14e8: 12 bytes; config rate: +4")
    print(f"Host-only rates for requests 0x2e and 0x31: {results}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
