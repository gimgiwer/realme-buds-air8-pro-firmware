#!/usr/bin/env python3
"""Read the 1.1.0.90 image and verify idle-shutdown and case-edge anchors."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000


def verify(data):
    def eq(actual, expected, label):
        if actual != expected:
            raise ValueError(f"{label}: expected {expected!r}, got {actual!r}")

    def read(address, fmt):
        return unpack_from("<" + fmt, data, address - (FLASH if address >= FLASH else XIP))

    eq(sha256(data).hexdigest(), DIGEST, "unpacked image SHA-256")
    for address, expected in {
        # Entry, reset without rearm, reset with rearm, and count/trigger.
        0x0C0FD61A: "78f7 33fe 7af7 fbff 7ef7 35fe",
        0x0C07861C: "fff7 36fc 28b1 0022 174b 1a60 03b0 5df8 04fb",
        0x0C07862E: "fff7 01fb 68b1 0022 134b 1a60",
        0x0C07863A: "0021 4ef6 6022 0846 114b 0091 03f0 49f8",
        0x0C078650: "fff7 18fb 0028 edd1 fff7 0afb 0028 e9d1 fff7 1afb 0346 0028 e4d1",
        0x0C07866A: "0649 0a68 0132 772a 01d8 0a60 e0e7 0120 0b60 fff7 90ff dbe7",
        0x0C07B77C: "0346 3046 1e46 3af1 f5fb 0c9b 0644",
        # Record filter; state reads and same debug-name lookup for both states.
        0x0C077E90: "c9f0 38fd 441e 16d4 0025 08e0 6846 a8f0 67f9 0228 04bf 0135 edb2",
        0x0C077EAE: "a0b2 6946 c9f0 51fd 013c 0028 efd0",
        0x0C120170: "0146 0622 08b5 0448 95f0 0afb 0028 0cbf 0320 0220 08bd",
        0x0C1178A4: "014b b3f8 b405 7047",
        0x0C1178BC: "014b b3f8 b605 7047",
        0x0C11D162: "faf7 abfb 0546 faf7 9cfb fef7 2efa 0246 2846 0392 fef7 29fa 0346",
        0x0C11B5CC: "0428 9abf 024b 53f8 2000 0248 7047",
        0x0C077C34: "08b5 9ff0 35fe c0b2 a0f1 0200 b0fa 80f0 4009 08bd",
        0x0C077C70: "08b5 9ff0 17fe c0b2 a0f1 0400 b0fa 80f0 4009 08bd",
        0x0C077C84: "08b5 9ff0 19fe c0b2 a0f1 0200 b0fa 80f0 4009 08bd",
        0x0C077C98: "08b5 9ff0 0ffe c0b2 a0f1 0400 b0fa 80f0 4009 08bd",
        # Request gates, pending flag and board power consumer.
        0x0C0785A6: "fff7 13fa 02f0 07fd 08b1 0cb0 10bd fff7 0cfa 0028 f9d1 0420 19f0 71fa b8b9",
        0x0C0785C4: "84f0 acfe 24b9 0cb0 bde8 1040 84f0 72be fff7 78fb 0028 f6d0",
        0x0C0785EA: "0594 0fcb 08f0 dfff eae7 4620 09f0 f1fa e3e7",
        0x0C07AFBC: "014b 1878 7047 00bf",
        0x0C0779D0: "85f0 9ebc",
        0x0C0FD310: "024b 1878 0038 18bf 0120 7047",
        0x0C0FD320: "0122 014b 1a70 7047",
        0x0C0FD2B8: "08b5 97f7 f1fa 0020 08bd",
        0x0C0948A0: "10b5 054c 3021 2068 1af1 10fb 0421 2068 18f1 ccf9 0020 10bd",
        0x0C094A00: "13f0 0404 0fd1 1b07 27d4",
        0x0C094A1E: "dde9 0123 082a ecd0 0020",
        0x0C094A52: "0120 fff7 62ff c1e7",
        0x0C0949DE: "4ff4 8030 00f0 bffd 0df0 8bfc",
        0x0C0A2300: "0120 08b5 fff7 a2fe",
        # Second, shorter case-edge latch.
        0x0C07F5FA: "3c70 01f0 bcfd 01f0 7afc 0220 f8f7 7bfa",
        0x0C07F654: "3870 01f0 73fc 0320 f8f7 50fa 0220",
        0x0C080EF8: "0f48 0378 012b 1ad0 4ff0 010c 0021 00b5 8db0 0091 0b4b 80f8 00c0 41f2 7072 0846 faf7 e0fb",
        0x0C080F26: "0b23 02a8 0593 fef7 64fc",
        0x0C080F40: "0f48 0378 022b 1ad0 4ff0 020c 0021 00b5 8db0 0091 0b4b 80f8 00c0 41f2 7072 0846 faf7 bcfb",
        0x0C080F6E: "0a23 02a8 0593 fef7 40fc",
        0x0C07FE40: "0022 014b 1a70 7047",
        0x0C081406: "4b49 0a20 fef7 63fa 4a49 0b20 fef7 5ffa",
    }.items():
        want = bytes.fromhex(expected)
        eq(read(address, f"{len(want)}s")[0], want, f"Thumb site {address:#x}")

    for address, expected, name in [
        (0x0C078684, (0x200CE6F4, 0x0C078619), "idle count and timer callback"),
        (0x0C1178AC, (0x20103EE4,), "first state base"),
        (0x0C1178C4, (0x20103EE4,), "second state base"),
        (0x0C120188, (0x201047F6,), "record comparison pointer"),
        (0x0C11B5DC, (0x2C21F7D4,), "state labels table pointer"),
        (0x0C0FD31C, (0x200F812C,), "pending byte reader"),
        (0x0C0FD328, (0x200F812C,), "pending byte writer"),
        (0x0C07AFC4, (0x200CE810,), "transition byte"),
        (0x0C0948B8, (0x200D8308,), "power event handle"),
        (0x2C24CA18, (1000,), "RTOS tick setup"),
        (0x0C080F38, (0x200D2E95, 0x0C07FE41), "high latch and clear callback"),
        (0x0C080F80, (0x200D2E95, 0x0C07FE41), "low latch and clear callback"),
        (0x0C07FE48, (0x200D2E95,), "clear latch address"),
        (0x0C081534, (0x0C080DED, 0x0C080E99), "event 0x0a/0x0b callbacks"),
    ]:
        eq(read(address, "I" * len(expected)), expected, name)

    for address, label in zip(read(0x2C21F7D4, "5I"),
                              (b"BOX_UNKNOWN", b"IN_BOX_CLOSED", b"IN_BOX_OPEN",
                               b"OUT_BOX", b"OUT_BOX_WEARED")):
        eq(read(address, f"{len(label)+1}s")[0], label+b"\0", "box-state name")
    threshold = read(0x0C078670, "B")[0] + 1
    print(f"Idle threshold: {threshold} eligible observations; rearm delay 60000; state resets 2/4.")
    print("Verified power request gates and case-edge latch: 6000-unit clear; events 0x0b/0x0a.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
