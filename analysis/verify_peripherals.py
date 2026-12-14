#!/usr/bin/env python3
"""Check static NTC and case-input anchors in unpacked 1.1.0.90. No target execution."""
import argparse
import hashlib
from pathlib import Path
import struct

SHA256 = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
DATA = 0x2C018000


def check(image):
    if hashlib.sha256(image).hexdigest() != SHA256:
        raise ValueError("expected the unpacked 1.1.0.90 image")

    def expect(va, hex_bytes):
        offset = va - (DATA if va >= DATA else XIP)
        expected = bytes.fromhex(hex_bytes)
        if image[offset:offset + len(expected)] != expected:
            raise ValueError(f"unexpected bytes at {va:#010x}")

    # Instruction bytes in file order. These checks pin the sites of the
    # comparisons and calls; they do not prove reachability or device behavior.
    expect(0x0C07DD10, "40f21f64 3f4d")  # First threshold, LUT literal load
    expect(0x0C07DD1A, "0133 5b2b 5bd0 35f8024f a042 f8d3")  # 91, unsigned
    expect(0x0C07DDD8, "ff24 a7e7")  # Miss: 255
    expect(0x0C07DD5E, "032b 0570 04d9")  # Old counter <= 3?
    expect(0x0C07DE3C, "1d28 2ed9")  # Raw sample <= 29?
    expect(0x0C07DE62, "052c 22f81300 86f800e0 0fd9")  # New count <= 5?
    expect(0x0C07DE9A, "fff737bf")  # Tail branch to converter
    expect(0x0C07DEA2, "042b 02d8")  # Old reject counter > 4?
    expect(0x0C0814AA, "3749 1f20 fef711fa")  # Sample event registration

    table_va, = struct.unpack_from("<I", image, 0x0C07DE14 - XIP)
    if table_va != 0x2C1D8260:
        raise ValueError("unexpected NTC table address")
    table = struct.unpack_from("<91H", image, table_va - DATA)
    if any(a <= b for a, b in zip(table, table[1:])):
        raise ValueError("NTC table must be strictly descending")

    # Reconstruct only the table lookup, not the stateful class.
    for raw, wanted in [(0x620, -20), (0x61F, -20), (0x537, 0),
                        (0x352, 25), (0xDF, 70), (0xDE, 255)]:
        result = next((i - 20 for i, value in enumerate(table) if raw >= value), 255)
        if result != wanted:
            raise ValueError(f"NTC lookup at {raw:#x}: {result} != {wanted}")
        print(f"NTC input {raw:#06x} -> {result:4d} (field {result & 0xffff:#06x})")

    expect(0x0C08145A, "4149 1520 fef739fa")  # Case event registration
    expect(0x2C1D8324, "85f5070c")  # Timer callback, Thumb bit set
    expect(0x0C07F6D6, "1421 2df15ebe")  # Initial 20 ticks
    expect(0x0C07F594, "4ff00f09 4ff01409 4ff00a08 4ff01e08")
    expect(0x0C07F5A4, "17f0d0fe")  # Read input
    expect(0x0C07F5CC, "2df1e4be")  # Timer restart
    expect(0x0C07F642, "3270 2a70 17f0abfe")  # Reset both counts and rearm
    expect(0x0C0A1A6A, "43f24800")  # Register ID 0x3048
    expect(0x0C0A1A7A, "4ff48053")  # Bit 12
    expect(0x2C24CA18, "e8030000")  # Tick configuration: 1000

    # These four MOV.W encodings use unrotated imm8 operands.
    delay0, delay1, count0, count1 = image[0x0C07F596 - XIP:0x0C07F5A6 - XIP:4]
    first = image[0x0C07F6D6 - XIP]
    for state, delay, count in [(0, delay0, count0), (1, delay1, count1)]:
        total = first + (count - 1) * delay
        print(f"Case S={state}: {first} + ({count} - 1) * {delay} = {total} ticks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        check(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
