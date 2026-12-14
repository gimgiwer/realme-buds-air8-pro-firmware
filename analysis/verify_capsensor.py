#!/usr/bin/env python3
"""Check capsensor tables, static instruction anchors and derived values for 1.1.0.90."""
import argparse
import hashlib
from pathlib import Path
import struct

SHA256 = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
DATA = 0x2C018000


def f32(n):
    return struct.unpack("<f", struct.pack("<f", n))[0]


def check(image):
    if hashlib.sha256(image).hexdigest() != SHA256:
        raise ValueError("expected the unpacked 1.1.0.90 image")

    def read(va, fmt):
        return struct.unpack_from("<" + fmt, image, va - (DATA if va >= DATA else XIP))

    def string(va):
        start = va - DATA
        return image[start:image.index(b"\0", start)].decode("ascii")

    def expect(va, hex_bytes):
        data = bytes.fromhex(hex_bytes)
        if image[va - XIP:va - XIP + len(data)] != data:
            raise ValueError(f"unexpected instruction at {va:#010x}")

    entry, name, stack, size, priority = read(0x2C21F444, "II12xIII")
    if (entry, string(name), stack, size, priority) != (
            0x0C10B725, "capsensor_thread", 0x20102108, 0x800, 40):
        raise ValueError("unexpected thread descriptor")

    # File-order instruction anchors are not evidence of live execution.
    expect(0x0C10F924, "0720 7047")  # 7 slots
    expect(0x0C10E88A, "04ebc404 06f00703 05f82430")  # 9 words per slot
    expect(0x0C10E8A6, "c6f30316 05eb8404 46ea0316 2661")  # Combine 4 + 16 bits
    expect(0x0C10F6E8, "03f59923 03f2cc43")  # Add 0x4c800 and 0x4cc
    expect(0x0C10D008, "917a 1289 9970 1a80")  # Three gesture indices
    expect(0x0C10BB74, "5188 1288 1980 5a80")  # Swap two halfwords
    gesture = read(0x2C21F4D8, "3B")
    source = read(0x2C21F4F0, "4B")
    wear = source[2:] + source[:2]
    if gesture != (6, 3, 2) or wear != (5, 1, 4, 0):
        raise ValueError("unexpected channel map")
    print(f"Gesture slots {gesture}, wear pairs {wear[2]}-{wear[0]} and {wear[3]}-{wear[1]}")

    # Reconstruct the binary32 boundary arithmetic only, not the firmware.
    divisor, = read(0x0C10F5DC, "f")
    if divisor != 1048575.0:
        raise ValueError("unexpected normalization constant")
    expect(0x0C10F4EE, "f1ee047a 27ee267a b4eee77a f1ee10fa 69dd f2ee007a b4eee77a f1ee10fa 62d5")
    expect(0x0C10F548, "f1ee047a 27ee267a b4eee77a f1ee10fa 38dd f2ee007a b4eee77a f1ee10fa 31d5")
    for word, accepted in [(524287, False), (524288, True), (838859, True), (838860, False)]:
        scaled = f32(f32(f32(word) / divisor) * 10)
        if (5.0 < scaled < 8.0) != accepted:
            raise ValueError(f"unexpected calibration boundary for {word}")
        print(f"SDM {word} -> {scaled:.8f}: {'pass' if accepted else 'outside'}")

    # First pass selects only specific codes. The wear pass writes 23/24 separately.
    expect(0x0C082A90, "0120 7047")
    expect(0x0C10DF38, "0390 76e7")
    table = read(0x0C10DE68, "52I")
    if set(table) != {0x0C10DF39, 0x0C10DE2B}:
        raise ValueError("unexpected gesture table targets")
    selected = [i for i, pointer in enumerate(table, 1) if pointer == 0x0C10DF39]
    if selected != [1, 4, *range(6, 13), 21, 22, *range(41, 53)]:
        raise ValueError("unexpected gesture filter")
    print(f"Gesture codes retained by first pass: {selected}")

    if read(0x2C21F504, "IB") != (5500, 12):
        raise ValueError("unexpected wear thresholds")
    expect(0x0C10CF0E, "1723 0121 2371")
    expect(0x0C10C9F0, "1821 3148 314d 1360 2b70 0360 2171 bfe5")
    expect(0x0C10B7EA, "9df81800 38b1 3b78 8342 04d0 d8f80030 3870 03b1 9847")
    dispatch = read(0x0C0FECD0, "19I")
    if dispatch[-2:] != (0x0C0FED4B, 0x0C0FED3D):
        raise ValueError("unexpected wear dispatch targets")
    expect(0x0C08104A, "0d23 6846 0393 fef7d2fb")
    expect(0x0C081166, "0e23 6846 0393 fef744fb")
    states = [string(ptr) for ptr in read(0x2C21F7D4, "5I")]
    if states[3:] != ["OUT_BOX", "OUT_BOX_WEARED"]:
        raise ValueError("unexpected state labels")
    print(f"Sensor 23 -> event 13 -> {states[4]}; sensor 24 -> event 14 -> {states[3]}")
    for addr, expected in [(0x2C21F810, (21, "WEAR_UP")), (0x2C21F818, (22, "WEAR_DOWN"))]:
        key, ptr = read(addr, "II")
        if (key, string(ptr)) != expected:
            raise ValueError("unexpected UI event table")
        print(f"Separate UI key {key}: {string(ptr)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        check(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
