#!/usr/bin/env python3
"""Verify prompt callsites, dispatch and static SBC assets without playback."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

from verify_prompt_assets import sbc_frame

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
CATALOG = 0x2C236D20


def verify(data):
    def eq(actual, expected, label):
        if actual != expected:
            raise ValueError(f"{label}: expected {expected!r}, got {actual!r}")

    def offset(address):
        return address - (FLASH if address >= FLASH else XIP)

    def read(address, fmt):
        return unpack_from("<" + fmt, data, offset(address))

    def site(address, expected):
        wanted = bytes.fromhex(expected)
        eq(read(address, f"{len(wanted)}s")[0], wanted, f"instructions {address:#x}")

    eq(sha256(data).hexdigest(), DIGEST, "unpacked image SHA-256")
    for address, expected in {
        0x0C0FC342: "8b42 04d9 2b46 30bc 0420 89b2 1847",
        0x0C0FC53A: "0428 48d8 dfe8 00f0",
        0x0C0FC5A2: "0021 4a20 aef0 cbfd",
        0x0C0FC5B4: "00f0 80fe 0021 4ff4 7a72 0846 134b 0091 7ff7 8af8",
        0x0C08146A: "3f49 1720 fef7 31fa",
        0x0C080534: "40f6 e443 9842 05d9",
        0x0C08054C: "9a42 f5d8 f7f7 2afb 38b9",
        0x0C080566: "2146 4a20 2af1 e9fd f2e7",
        0x0C077BA8: "034b 1878 a0f1 0400 b0fa 80f0 4009 7047",
        0x0C07654E: "10bd 0146 4a20 34f1 f4fd efe7",
        0x0C07DB06: "e5b1 0220 fdf7 51fa 4ff4 fa60 7ef0 f3fe 1c48",
        0x0C0FC93C: "08b5 074b 1868 b0f0 4dfd 4ff4 fa60 fff7 d7ff bde8 0840 0021 4a20 aef0 f3bb",
        0x0C08074C: "f7f7 70f9 0146 0028 4bd0 0021 4620 2af1 d9fe",
        0x0C0807EE: "6422 124b 0090 faf7 72ff b1e7",
        0x0C082B4A: "f4f7 8bff 0028 fad1 bde8 0840 0146 4620 28f1 f1ba",
        0x0C079C32: "0021 5520 83b0 31f1 82fa",
        0x0C079D5E: "1022 214b 0021 5520 1a70 31f1 eaf9",
        0x0C143130: "2c28 9abf 024b 53f8 2000 0248 7047",
        0x0C1ABC56: "162e 40f0 f780",
        0x0C1ABE58: "124a fff7 f1fb",
        0x0C1AB64C: "5e28 60d8 dfe8 10f0",
        0x0C1AB716: "9b48 0160 9b48 2160 0360 1360",
    }.items():
        site(address, expected)
    eq(0x0C0FC542 + 2 * read(0x0C0FC546, "B")[0], 0x0C0FC5A2, "event 4 TBB target")
    eq(read(0x0C081568, "I")[0], 0x0C080519, "event 0x17 callback")
    eq(read(0x0C077BB8, "I")[0], 0x200CE663, "local state")
    eq(read(0x2C21DE64, "II"), (0x0C0FC93D, 0x2C1B99A8), "timer descriptor")
    eq(read(0x2C1B99A8, "9s")[0], b"QC_AMING\0", "timer name")

    def target(action, expected):
        base = 0x0C1AB654
        eq(base + 2 * read(base + 2*action, "H")[0], expected, "sound TBH target")

    for action, code, literal, label, instructions in [
        (23, 0x0C1ABA3A, 0x0C1ABB44, b"[BT_CHARGE_PLEASE]", "3f4b 1b68 002b 77d1 4049 67e6"),
        (24, 0x0C1ABA2E, 0x0C1ABB40, b"[BT_CHARGE_FINISH]", "424b 1b68 002b 7dd1 4249 6de6"),
    ]:
        table = read(0x0C143140, "I")[0]
        address = read(table+4*action, "I")[0]
        eq(read(address, f"{len(label)+1}s")[0], label+b"\0", "label")
        target(action, code)
        site(code, instructions)
        eq(read(literal, "I")[0], 0x2C2316C8, "zero-length pointer")
        print(f"Sound {action:#04x} {label.decode()}: zero length selected")
    eq(read(CATALOG+47*8, "II"), (0x2C2316C8, 7392), "separate catalogue entry 47")

    for action, code, literal, flash, length, row, count, instructions in [
        (0x46, 0x0C1AB778, 0x0C1AB9A4, 0x2C238818, 3784, 40, 86,
         "844b 1b68 002b 40f0 d881 40f6 c863 8749 c5e7"),
        (0x4A, 0x0C1AB8C8, 0x0C1AB9F0, 0x2C239F9C, 4312, 44, 98,
         "304b 1b68 002b 40f0 3081 41f2 d803 4649 1de7"),
        (0x55, 0x0C1AB860, 0x0C1AB9D8, 0x2C234388, 10648, 55, 242,
         "4a4b 1b68 002b 40f0 6481 42f6 9813 5a49 51e7"),
    ]:
        target(action, code)
        site(code, instructions)
        eq(read(literal, "I")[0], flash, "asset pointer")
        eq(read(CATALOG + 8*row, "II"), (flash, length), "matching physical catalogue record")
        p, frames, end = offset(flash), 0, offset(flash)+length
        while p < end:
            item = sbc_frame(data, p, end)
            if item is None:
                raise ValueError(f"invalid SBC frame at {p:#x}")
            size, header, _, samples = item
            eq((header, samples), (0x31, 128), "mono 16 kHz SBC geometry")
            p += size
            frames += 1
        eq(frames, count, "frame count")
        print(f"Sound {action:#04x}: {flash:#x}, row {row}, {length} bytes, "
              f"{frames} frames, {frames*128/16000:.3f} s nominal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
