#!/usr/bin/env python3
"""Verify normal core_bridge resource descriptors in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
SPANS = (
    (0x0DCEE8, 0x0DCF30, "sensor-bridge-resource-literals"),
    (0x2056BC, 0x2056D5, "sensor-bridge-tx-mutex-name"),
    (0x2056D8, 0x2056F3, "sensor-bridge-tx-mailbox-name"),
    (0x2056F4, 0x205704, "sensor-bridge-tx-mutex-attributes"),
    (0x205704, 0x205740, "sensor-bridge-tx-mailbox-descriptor"),
    (0x205740, 0x205790, "sensor-bridge-rx-tx-thread-descriptors"),
    (0x205790, 0x2057B0, "sensor-bridge-semaphore-attributes"),
)


def verify(image):
    def eq(actual, wanted, label):
        if actual != wanted:
            raise ValueError(f"{label}: expected {wanted!r}, got {actual!r}")

    def code(addr, raw, base=XIP):
        raw = bytes.fromhex(raw)
        start = addr-base
        eq(image[start:start+len(raw)], raw, f"code at {addr:#x}")

    def words(off, *expected):
        eq(unpack_from(f"<{len(expected)}I", image, off), expected, f"words at {off:#x}")

    eq(sha256(image).hexdigest(), DIGEST, "unpacked image SHA-256")
    words(0x0DCEE8, 0x2C21D7A0, 0x200E19F4, 0x2C21D790, 0x200E09BC, 0x200E19F0,
          0x200E11CC, 0x200E09C0, 0x200E11C0, 0x200E09BA, 0x200E11E8, 0x200E11E0,
          0x200E11E4, 0x200E11C8, 0x200E11C4, 0x2C21D6F4, 0x2C21D740,
          0x2C21D768, 0x2C21D704)
    eq(image[0x2056BC:0x2056D5], b"app_core_bridge_tx_mutex\0", "mutex name")
    eq(image[0x2056D8:0x2056F3], b"app_core_bridge_tx_mailbox\0", "mailbox name")
    words(0x2056F4, 0x2C21D6BC, 0xB, 0, 0)
    words(0x205704, 8, 8, 0x200E19E8, 0, 0, 0, 0, 0, 0, 0x2C21D6D8, 0, 0, 0, 0, 0)
    words(0x205740, 0x0C0F45F9, 0x2C1B98AC, 0, 0, 0, 0x200E19F8, 0x1200, 40, 1, 0)
    words(0x205768, 0x0C0F4785, 0x2C1B9894, 0, 0, 0, 0x200E2BF8, 0xA00, 40, 1, 0)
    words(0x205790, *(0,)*8)
    for addr, raw in (
        (0x0C0F47BE, "019b 202b 08bf 029d 2988"),
        (0x0C0F4E3A, "0021 2a48 b7f0 57ff 0246 294b 0021 2948 1a60 b7f0 50ff"),
        (0x0C0F4E5C, "274d c5e9 0044 c5e9 0244 2c61"),
        (0x0C0F4E72, "4ff4 0062 2146 2148 c0f0 31ff 2846 4ff4 0061 1e4a c1f0 4bfa"),
        (0x0C0F4E98, "4ff4 0061 1b48 c0f0 f7fe 1b4c 1b4b 2168 1860"),
        (0x0C0F4EBE, "1848 b7f0 12ff 2860 e7e7 1648 b7f0 b7fe 2060 f2e7"),
        (0x0C0F4ED2, "1548 b7f0 b2fe 2060 eae7 1348 b7f0 7dff 2060 e2e7"),
        (0x0C1ACCF0, "0246 18b1 4ff6 ff70 02f0 26bc"),
        (0x0C1ACDE0, "8568 0446 cdb1 4168 00f1 0c02 0068 02f0 07fe"),
        (0x0C1ACDF2, "2246 2860 0421 52f8 240b 00f0 aefd 2b68 6860"),
        (0x0C1AF81A, "04fb 05f9"),
        (0x0C1AD72C, "ca1c 22f0 0302 12f1 0c07 0546"),
        (0x0C1AD748, "07fb 05fa"),
    ):
        code(addr, raw)
    words(0x0C1B632C-XIP, 0x0035E39D)
    words(0x0C1B5C9C-XIP, 0x002BAFBD)
    code(0x0035E39C, "10b4 0024 8160 c0e9 0342 32b1 0346 c3e9 0044",
         0x0035C000-0x019B88)
    code(0x002BAFF4, "21f0 0301 5460 43ea 0504 a1f1 2c02 c0e9 0543 c0e9 0222",
         0x002B9B20-0x00B5A8)
    total, previous = 0, 0
    for a, end, label in SPANS:
        if not previous <= a < end <= len(image) or a < 0x0D9F58:
            raise ValueError(f"invalid or overlapping range: {label}")
        previous = end
        total += end-a
        print(f"{a:#08x}\t{end:#08x}\t{label}")
    eq((len(SPANS), total), (7, 312), "annotation count")
    print(f"{len(SPANS)} spans; {total} structural bytes outside the original gap.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
