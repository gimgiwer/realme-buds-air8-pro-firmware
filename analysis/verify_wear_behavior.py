#!/usr/bin/env python3
"""Verify 1.1.0.90 wear-to-media anchors without running firmware."""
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

    def site(address, expected):
        wanted = bytes.fromhex(expected)
        eq(read(address, f"{len(wanted)}s")[0], wanted, f"instructions {address:#x}")

    eq(sha256(data).hexdigest(), DIGEST, "unpacked image SHA-256")
    for address, expected in {
        # Sensor switch consumers; the following branches are independent of queue handlers.
        0x0C0FED3C: "82f7 0cfa bde8 1040 0020 83f7 4db9 82f7 77f9 bde8 1040 0120 83f7 46b9",
        0x0C08104A: "0d23 6846 0393 fef7 d2fb",
        0x0C081166: "0e23 6846 0393 fef7 44fb",
        0x0C081FEA: "1ef1 17fd 4b48 f9f7 b0fc 0546 6af0 f7fd 50bb 012c 4bd0",
        0x0C082052: "6af0 a3fd 0028 d0d0 012c 08bf 4420 56d0 002c 53d0",
        0x0C08210E: "4620 02b0 bde8 7040 77f0 71bf",
        # Setting 4 lookup and untouched defaults.
        0x0C091AA4: "10b5 94b0 0021 4f22 0446 6846 24f1 16f9 6846 ecf7 e3fd 0df1 0103 0df1 2b01 "
                     "1a78 a242 02d1 5878 14b0 10bd 0233 8b42 f6d1 0020 f8e7",
        0x0C07E680: "08b5 4f22 0149 37f1 43f8 08bd",
        0x0C09223A: "1523 154c 0df1 010e 04f1 2005 8df8 0030",
        0x0C09227E: "2a22 0deb 0301 0020 ecf7 91f9",
        # Dispatch, immediate/queued pause, immediate/queued play, marker.
        0x0C081F74: "0120 1a49 f9f7 80fc b5b1 012d 0bd1 0db0 bde8 3040 fff7 f2be",
        0x0C081FAC: "0db0 bde8 3040 fff7 6bbf",
        0x0C081F8C: "0021 fa22 0846 134b 0095 f9f7 a1fb",
        0x0C081D74: "77f0 90ff 0446 1ef1 4ffe 0646 ccf0 e6fc 0546 f5f7 c7fe 0428 34d0 1a2c "
                     "0dd8 2548 20fa 04f4 e307 08d5 0420 0ff0 81fe 20b1 214c a35d 3bb9",
        0x0C081E90: "77f0 02ff 0446 1ef1 c1fd 0646 ccf0 58fc 0546 f5f7 39fe 0328 15d0 1a2c "
                     "08d8 1d48 20fa 04f4 e307 03d5 0420 0ff0 f3fd 28b9",
        0x0C081DBA: "0ff0 31fd 0028 f3d1 2846 fff7 72fe 194b d0b9 1b78 1bb3 a35d",
        0x0C081EE0: "2846 fff7 a3fd 114b 88b1 1b78 002b f0d1 34f1 cef9 0122 0446 4620 0d49 "
                     "0d4b 41f8 2640 9a55 02b0 bde8 7040 fff7 67be",
        0x0C081F0E: "1978 0029 ded1 4ff4 7a72 074b 0091 f9f7 defb d7e7",
        0x0C081E02: "1978 0029 e3d1 4ff4 7a72 0846 0b4b 0091 f9f7 63fc dbe7 094a 4420 42f8 "
                     "2630 a355 fff7 dbfe d3e7",
        0x0C081DD0: "a35d 002b e9d0 2120 0122 0021 154b a155 c3e9 0002",
        0x0C081C38: "10b5 1ef1 effe 0446 ccf0 86fd 0022 074b 43f8 2420 fff7 2eff 10b9 "
                     "054b 1b78 03b1 10bd 4420 bde8 1040 fff7 bcbf",
        0x0C081C6C: "10b5 1ef1 d5fe 0446 ccf0 6cfd fff7 d8fe 10b1 064b 1b78 03b1 10bd "
                     "0122 044b 4620 1a55 bde8 1040 fff7 a3bf",
        0x0C081DFC: "f9f7 3efd",
        0x0C081ED6: "1449 0120 f9f7 cffc",
        # Output path and cooldown / one-shot timestamp check.
        0x0C081BDC: "70b5 84b0 0546 1ef1 1bff 0446 f5f7 28ff 10b9 f6f7 6bf8 28b9 2846 "
                     "04b0 bde8 7040 78f0 feb9",
        0x0C081C0A: "094b 0926 1c5d 084b 003c 18bf 0124 03f1 1002 5d60 07ca 8de8 0700 "
                     "1e60 9c60 0fcb fff7 c1fc",
        0x0C0F9EE4: "b5f1 4603 18bf 0123 1846 0193 87f7 0cff",
        0x0C0F9EC0: "a5f1 4103 0f2b 09d8 dfe8 03f0",
        0x0C081D0C: "00b5 83b0 a0b1 0120 0022 0c49 0c4b 0870 1a70 0c49 0120 f9f7 abfd 0021 "
                     "40f2 dc52 0846 084b 0091 f9f7 d3fc 03b0 5df8 04fb",
        0x0C081D3C: "0122 0249 024b 0870 1a70 eae7",
        0x0C081A18: "0023 0249 024a 0b70 1370 7047",
        0x0C081E44: "70b5 0446 34f1 22fa 0a4d 55f8 2430 c01a 34f1 acfa 0646 34f1 19fa 55f8 "
                     "2400 20b1 b6f5 966f 8cbf 0020 0120 0023 45f8 2430 70bd",
    }.items():
        site(address, expected)

    eq(read(0x0C0FED14, "II"), (0x0C0FED4B, 0x0C0FED3D), "sensor codes 23/24")
    eq(read(0x0C081540, "II"), (0x0C0810C9, 0x0C0808D9), "wear state handlers")
    for address, expected in [
        (0x0C07E68C, (0x200CEFE2,)),
        (0x0C092294, (0x2C1D87A8,)),
        (0x0C081E28, (0x04000041, 0x200D2EB8, 0x200D2E99)),
        (0x0C081F24, (0x04000041, 0x0C081C39, 0x200D2E9A, 0x200D2EBC, 0x200D2EB8, 0x0C081C6D)),
        (0x0C081E38, (0x0C081C6D, 0x0C081C39, 0x200D2EBC)),
        (0x0C081D48, (0x200D2E99, 0x200D2E9A, 0x0C081A19)),
        (0x0C081FE0, (0x0C081F3D,)),
    ]:
        eq(read(address, "I"*len(expected)), expected, f"literal {address:#x}")

    defaults = [read(0x2C1D87A8 + i*2, "BB") for i in range(21)]
    eq([value for key, value in defaults if key == 4], [1], "default wear-media setting")
    for key, target, instructions in [
        (0x44, 0x0C0F9FB2, "0122 4421 d4f8 9000 6df0 0ffa 0022 4421 d4f8 9000 6df0 09fa"),
        (0x46, 0x0C0F9F6C, "0122 4621 d4f8 9000 6df0 32fa 0022 4621 d4f8 9000 6df0 2cfa"),
    ]:
        base = 0x0C0F9ECC
        eq(base + 2 * read(base + key - 0x41, "B")[0], target, f"AVRCP key {key:#x}")
        site(target, instructions)
    print("Default setting 4 is enabled; regular media states: 0, 6, 26.")
    print("Verified wear policy, separate state events, delayed branches and play/pause press/release pairs.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
