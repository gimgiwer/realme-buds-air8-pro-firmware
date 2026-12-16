#!/usr/bin/env python3
"""Read the 1.1.0.90 gauge tables and check selected reporting sites offline."""
import argparse
from bisect import bisect_left
import hashlib
from pathlib import Path
import struct

SHA256 = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000


def verify(image):
    if hashlib.sha256(image).hexdigest() != SHA256:
        raise ValueError("expected the unpacked 1.1.0.90 image")

    def read(va, fmt):
        return struct.unpack_from("<" + fmt, image, va - (FLASH if va >= FLASH else XIP))

    def check(value, expected, label):
        if value != expected:
            raise ValueError(f"{label}: got {value!r}, expected {expected!r}")

    def site(va, file_order):
        data = bytes.fromhex(file_order)
        check(read(va, f"{len(data)}s")[0], data, f"site {va:#010x}")

    def string(literal_va, expected):
        pointer = read(literal_va, "I")[0]
        check(read(pointer, f"{len(expected)+1}s")[0], expected+b"\0", f"text at {pointer:#x}")

    # APP_BATTERY -> channel 6, five-entry ring, initialized thresholds.
    check(read(0x2C21DE78, "I")[0], 0x0C0FC525, "timer callback")
    string(0x2C21DE7C, b"APP_BATTERY")
    site(0x0C0FC524, "4ff0 ff31 0620 014a 9cf7 12be")
    check(read(0x0C0FC530, "I")[0], 0x0C0FC295, "sample callback")
    site(0x0C0FC294, "4ff6 ff73 9942 43d0 01eb 8100 b0f5 2f6f 3edd")
    site(0x0C0FC2C8, "bcf1 050f a2f8 20c0 d882 0fd8")
    site(0x0C0FC30C, "a4fb 0113 5089 9908 b0eb 930f 08d2")
    site(0x0C0FCA2E, "40f6 1c43 0025")
    site(0x0C0FCA46, "2e4b 2e49 6360 03f5 6073 a360")
    init = read(0x0C0FCB00, "I")[0]
    check((init & 255, (init >> 8) & 255, init >> 16), (0, 9, 4460), "initial state")
    check(((init + 0x380) & 65535, (init + 0x380) >> 16), (3200, 4460), "limits")
    site(0x0C0FC54E, "2d4a a5f6 1c43 82fb 0312 db17 c3eb a213")
    check(read(0x0C0FC604, "I")[0], 0x78787879, "signed divide by 136")

    # The gauge curve is not the 0..9 driver value.
    site(0x0C07628A, "00f0 5bfb 524e dff8 6c81 3060 00f0 59fb 504b")
    pointers = tuple(read(addr, "I")[0] for addr in [0x0C076948, 0x0C076950, 0x0C076958])
    check(pointers, (0x2C1C57E0, 0x2C1C5A3C, 0x2C1C58AC), "table pointers")
    lut = read(pointers[0], "101H")
    site(0x0C076568, "0c4a 0023 1268 1188 b2f8 c8c0 8842")
    site(0x0C076584, "0133 652b 05d0 32f8 021b 8842 f8d8 58b2 7047")
    check(lut[::10], (3293, 3680, 3732, 3788, 3843, 3911, 4008, 4127, 4240, 4349, 4440),
          "gauge at ten-point intervals")
    check(all(a < b for a, b in zip(lut, lut[1:])), True, "strictly increasing gauge")
    for i, x in enumerate(lut):
        check(bisect_left(lut, x), i, "exact threshold")
        if i < 100:
            check(bisect_left(lut, x+1), i+1, "above threshold")
    print("Gauge thresholds (indices 0..100):", *lut)
    site(0x0C0761B8, "0c80 1460 1c70 38bd")
    site(0x0C0761E4, "1988 8142 35d9 1368 0133 5a2b 1360 30d8")
    site(0x0C0761F4, "03fb 00f0 c3f1 5a03 01fb 03f3 10b5 1d4a")
    site(0x0C07625C, "fff7 78ff 2078 bde8 1040 08f0 f3b8")
    site(0x0C0766A8, "714a 1278 012a 14bf 704a 714a 1268 32f8 2300 0644")
    site(0x0C0766C6, "4ff6 5e30 b042 28bf 3046")
    site(0x0C0766DC, "2b68 8342 8fd0 fff7 abfa")
    for table, plateau, stop, last in [(pointers[1], 455, 65, 27), (pointers[2], 86, 75, 8)]:
        halves = read(table, "200H")
        check(halves[1::2], (0,) * 100, "zero upper halfwords in gauge increment records")
        steps = halves[::2]
        check(steps[:stop+1], (plateau,) * (stop+1), "step plateau")
        check(all(a > b for a, b in zip(steps[stop:], steps[stop+1:])), True, "step taper")
        check(steps[-1], last, "last step")
        print(f"Gauge increments at {table:#x} (indices 0..99):", *steps)
    site(0x0C075C3C, "4ff6 e85c 6045 f8b5 28bf 6046 6423 00fb 03f3")
    site(0x0C075C90, "094b 401b 1d68 2844 1860 bde8 f840 08f0 bbbb")
    mul = read(0x0C075CA4, "I")[0]
    check(all((s*100*mul >> 47) == s//650 for s in range(65001)), True, "accumulator")
    site(0x0C07665E, "032b 2b70 0ed9 0af0 20fe 2c70")
    site(0x0C076674, "4ff6 e850")
    site(0x0C080570, "0020 7047")
    site(0x0C080530, "f6f7 baf9 40f6 e443 9842 05d9")
    site(0x0C080548, "bdf8 0620 9a42 f5d8")
    site(0x0C08055E, "0120 f7f7 60fa ede7")

    # Exhaustively compare the reciprocal multipliers on the byte-sized domain.
    site(0x0C076084, "42f2 7372 124b 1b68 9342 0dd8")
    site(0x0C0760AC, "44f6 8362 00eb 8000 9342 94bf 084b 094b")
    for d, m in zip((99, 96, 93), read(0x0C0760D8, "3I")):
        check(all((x*100*m >> 38) == x*100//d for x in range(256)), True, f"divisor {d}")
        print(f"Divisor {d}, local 50 -> {5000//d}, local {d} -> 100")
    site(0x0C07B9DA, "a4f0 c3fc c488 02f0 30fd")
    site(0x0C07BA10, "10b5 02f0 17fd faf7 35fb 0446 fff7 dcff a042 08d3 "
                     "0648 642c a0fb 0430 c0f3 c700 28bf 0920")
    site(0x0C07BA5C, "074b 6328 a3fb 0023 4fea d303 05d8 581c 00eb 8000 4000 c0b2 7047 6420 7047")
    for addr in (0x0C07BA40, 0x0C07BA58, 0x0C07BA7C):
        m = read(addr, "I")[0]
        check(all((x*m >> 35) == x//10 for x in range(256)), True, f"decades at {addr:#x}")

    # Event 0x18 reports a bucket. The two HFP paths encode it differently.
    site(0x0C08147A, "3d49 1820 fef7 29fa")
    check(read(0x0C081568, "3I"), (0x0C080519, 0x0C080571, 0x0C0804E9), "event handlers")
    site(0x0C0804F4, "fbf7 8cfa c8f0 daff")
    site(0x0C1494B0, "034b 1a78 ff2a 00d0 7047 1870 0ff0 34b8")
    site(0x0C1495B0, "2078 ff28 00d1 10bd fff7 8eff ff23 2370")
    site(0x0C1494F6, "06eb 0905 edb2 05eb 8505 05fa 09f3")
    site(0x0C14953C, "2846 0199 21f0 82f8")
    site(0x0C14959A, "3146 2846 21f0 71f8")
    site(0x0C16A65A, "0221 e2b2 2846 0bf0 76fb")
    site(0x0C16A690, "2946 2046 0bf0 5afa")
    site(0x0C175B6E, "2a46 0d49 03a8 3ff0 64fd")
    site(0x0C175D58, "1346 0f49 6246 03a8 3ff0 6efc")
    string(0x0C16A678, b"btif_hf_update_indicators_batt_level")
    string(0x0C16A6B4, b"btif_hf_batt_report")
    string(0x0C175D98, b"AT+BIEV=%d,%d\r")
    string(0x0C175BA8, b"AT+IPHONEACCEV=1,1,%d\r")
    site(0x0C08EE8C, "ecf7 22fe ecf7 d8fd 0646 3846 ecf7 d4fd 8046 2046 ecf7 d0fd")
    string(0x0C08EFF0, b"AT+VDBTY=")

    # Separate case input byte and per-component reporting; not the case LED.
    site(0x0C07C148, "03f0 7f04 0a70 a042 4fea d311 3970 0bd0 2046 fff7 c5fc 05f0 b3f8")
    site(0x0C07BAE8, "024b 034a 1970 1070 02f0 14bf")
    site(0x0C07C170, "fff7 aafc 3978 8842 eed1")
    site(0x0C08DD06, "edf7 bbfe edf7 d5fe 0446 edf7 c4fe edf7 d0fe")
    site(0x0C08DD82, "0123 8df8 1040 0425 0324 0222 8df8 0f30")
    site(0x0C08DDB4, "0323 ff2f 02f8 093c 2bd1 0023")
    site(0x0C08DE32, "edf7 49fe 10b1 67f0 7f07 ffb2")
    site(0x0C07DAC0, "fbf7 2cfc 0546 f8f7 dffe 40ea c510 8df8 1900")
    site(0x0C07932E, "04f0 7dfd 0328 19d0 fcf7 e1fe 0024")
    site(0x0C07936A, "04f0 c3fc 0446 0028 e0d0 2046 10bd")
    print("Verified ADC, gauge, reporting and case-status anchors; no device interaction.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, struct.error) as exc:
        parser.error(str(exc))
