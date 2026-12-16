#!/usr/bin/env python3
"""Verify hearing/ANC/A2DP initialized data in the unpacked 1.1.0.90 image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE, RAM, XIP = 0x23E104, 0x200C8180, 0x0C018000
SCOPES = ((0x23E438, 0x23EC2C), (0x2403F0, 0x24231C))
RANGES = (
    (0x23E438, 0x23E439, "hearing-message-counter-init"),
    (0x23E44C, 0x23E4EC, "hearing-10-record-eq-source-init"),
    (0x23E6D4, 0x23E738, "hearing-6-record-eq-source-a-init"),
    (0x23E960, 0x23E9C4, "hearing-6-record-eq-source-b-init"),
    (0x23EC2A, 0x23EC2B, "ear-scan-stage-gate-init"),
    (0x240818, 0x240820, "anc-module-registration-pair-init"),
    (0x240820, 0x241BF4, "anc-setter-copy-block-init"),
    (0x241C2C, 0x241C2E, "anc-capture-gate-bytes-init"),
    (0x241C50, 0x24223C, "anc-assist-config-block-init"),
    (0x242254, 0x24225C, "ear-leak-ratio-and-numerator-init"),
    (0x242314, 0x242318, "a2dp-cached-tune-ratio-init"),
    (0x242318, 0x24231C, "a2dp-state-word-sentinel-init"),
)


def verify(image):
    def eq(actual, wanted, label):
        if actual != wanted:
            raise ValueError(f"{label}: expected {wanted!r}, got {actual!r}")

    def code(addr, raw):
        raw = bytes.fromhex(raw)
        p = addr-XIP
        eq(image[p:p+len(raw)], raw, f"Thumb at {addr:#x}")

    def literal(addr, word):
        eq(unpack_from("<I", image, addr-XIP)[0], word, f"literal {addr:#x}")

    def read(ram, fmt):
        return unpack_from("<"+fmt, image, FILE+ram-RAM)

    eq(sha256(image).hexdigest(), DIGEST, "unpacked image SHA-256")
    for addr, raw in (
        (0x0C08C424, "1e4a 1378 013b dbb2 1370"),
        (0x0C08C436, "0321 194b 1970"),
        (0x0C08EA26, "4ff0 59fa 0134 ab68 e4b2 9c42 2146 efdb"),
        (0x0C08EABE, "4ff0 0dfa 0134 ab68 e4b2 9c42 2146 efdb"),
        (0x0C08EB7E, "1c4d 1c4f 2b46 2146 4af6 4442 3846 0134 4ff0 a5f9 0a2c 05f1 1805 f3d1"),
        (0x0C08E9D2, "534d 0627 2b46 0126 0020 514c 5249 05f1 6002 af60"),
        (0x0C08EA6C, "0623 2f4d 0020 ab60"),
        (0x0C08EB08, "e11d 6022 0848 26f1 fffd 6022 04f1 6701 0648 26f1 f9fd"),
        (0x0C0DDEDC, "07ee 902a 00eb 0110 d0ed 050a f8ee e77a 90ed 061a 90ed 040a 1946 c0ee a70a 007b"),
        (0x0C0925FA, "99f8 0030 6e4c 0397 a3b1"),
        (0x0C0927FE, "0123 984a 9949 1370"),
        (0x0C0F719C, "0a4d 0b4c 0b4b 0c49 2046 c2e9 0013 2946 fff7 36f8"),
        (0x0C0F7650, "0146 41f2 d432 0148 bef0 5ab8"),
        (0x0C0F77DC, "314b 0421 2320 6b60 2f60 07f0 27fb"),
        (0x0C0F7828, "0c95 18f0 31fe"),
        (0x0C0FEE3E, "8340 1c40 db17 03f0 8003 2343 19d0"),
        (0x0C0FEE80, "bde8 f840"),
        (0x0C0F766E, "0e4b 82b0 93f8 3820 83f8 3900 52b1 48b1"),
        (0x0C0F76B8, "054b 93f8 3900 83f8 3840 fff7 d3ff"),
        (0x0C0F70EA, "ebf7 63fa 40f2 ec53 9842 01d1 0348 08bd"),
        (0x0C0E25B4, "40f2 ec50 7047"),
        (0x0C0F70D6, "0349 ebf7 74b8"),
        (0x0C0E21C8, "c3f8 ec15 7047"),
        (0x0C0F7E74, "284b 28ee 278a 93ed 007a 0025 c7ee 087a 254b 264a"),
        (0x0C0F7E90, "c2ed 007a"),
        (0x0C10160E, "094b 0020 83ed 008a"),
        (0x0C1030A0, "414b d4ed 048a d3ed 007a f4ee 678a"),
        (0x0C10179C, "024b 1868 0130 18bf 0120 7047"),
        (0x0C102812, "c8f8 0010"),
    ):
        code(addr, raw)

    for addr, word in (
        (0x0C08C4A0, 0x200C84B4), (0x0C08EBF4, 0x200C84BC),
        (0x0C08EB20, 0x200C8748), (0x0C08EB2C, 0x200C89D4),
        (0x0C08EB30, 0x200C8754), (0x0C08EB34, 0x200C89E0),
        (0x0C0927DC, 0x200C8CA6), (0x0C092A64, 0x200C8CA6),
        (0x0C0F71C8, 0x200CA894), (0x0C0F71CC, 0x2C1B98E4),
        (0x0C0F765C, 0x200CA89C), (0x0C0F78A0, 0x200F6CA0), (0x0C0F78A4, 0x200CA89C),
        (0x0C0F76A8, 0x200CBC70), (0x0C0F76D0, 0x200CBC70),
        (0x0C0F7104, 0x200CBCCC), (0x0C0F70E4, 0x200CBCCC),
        (0x0C0F710C, 0x2C1C0690),
        (0x0C0F7F18, 0x200CC2D4), (0x0C0F7F20, 0x200CC2D0),
        (0x0C101634, 0x200CC390), (0x0C1031A8, 0x200CC390),
        (0x0C1017A8, 0x200CC394), (0x0C102B4C, 0x200CC394),
    ):
        literal(addr, word)

    eq(read(0x200C84B4, "B"), (3,), "retry initializer")
    eq(read(0x200C8CA6, "B"), (1,), "ear scan initializer")
    eq(read(0x200CA894, "2I"), (0x2C21D89C, 0x2C21D87C), "ANC register pair")
    eq(image[0x1A18E4:0x1A18E8], b"anc\0", "ANC module name")
    eq(image[0x1A8690:0x1A86AB], b"[%s] AncAssistConfig size e", "assist config label prefix")
    eq(read(0x200CBCA8, "2B"), (1, 1), "ANC capture gates")
    eq(read(0x200CC2D0, "2f"), (1.0, 2000.0), "leak ratio and numerator")
    eq(read(0x200CC390, "fI"), (1.0, 0xFFFFFFFF), "A2DP values")

    for base, n, gain, f in (
        (0x200C84C8, 10, 0, (500, 1000, 2000, 5000, 8000)*2),
        (0x200C8754, 6, 20.1, (100, 200, 600, 800, 1000, 2000)),
        (0x200C89E0, 6, 20.1, (100, 200, 600, 800, 1000, 2000)),
    ):
        vals = read(base, "B3x3f"*n)
        eq(vals[0::4], (1,)*n, f"{base:#x} filter type")
        eq(tuple(round(a, 1) for a in vals[1::4]), (gain,)*n, f"{base:#x} gain")
        eq(vals[2::4], f, f"{base:#x} frequency")
        eq(tuple(round(a, 3) for a in vals[3::4]), (0.707,)*n, f"{base:#x} Q")
        if n == 6:
            eq(read(base-4, "I"), (n,), f"{base:#x} count")

    eq(0x241BF4-0x240820, 0x13D4, "ANC config copy geometry")
    eq(0x24223C-0x241C50, 0x5EC, "ANC assist config geometry")
    for a, b, digest in (
        (0x240820, 0x241BF4, "8b68cda5926ee7f34a75e66c3471096377022fcb684dad5c922fc7b169875c98"),
        (0x241C50, 0x24223C, "3066ca693a3d1e0a3fad97ea7bcd925e7002f1d25e9460fede8b6f9c9a2f3417"),
    ):
        eq(sha256(image[a:b]).hexdigest(), digest, f"configuration bytes {a:#x}..{b:#x}")
    size, previous = 0, 0
    for start, end, label in RANGES:
        valid = previous <= start < end and any(a <= start < end <= z for a, z in SCOPES)
        eq(valid, True, label + " geometry")
        size += end-start
        previous = end
        print(f"{start:#08x}\t{end:#08x}\t{label}")
    whole = sum(b-a for a, b in SCOPES)
    eq((len(RANGES), size, whole), (12, 6980, 10016), "coverage geometry")
    blocks = (0x241BF4-0x240820) + (0x24223C-0x241C50)
    eq(blocks, 6592, "configuration block bytes")
    print(f"{len(RANGES)} original spans; {size-blocks} structural + {blocks} configuration bytes of {whole} assigned bytes.")
    print("For the field-level split, see verify_assist_config_coverage.py.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as err:
        parser.error(str(err))
