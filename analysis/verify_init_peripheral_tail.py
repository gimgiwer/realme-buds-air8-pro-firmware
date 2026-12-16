#!/usr/bin/env python3
"""Verify normal pilot/ANC/capsensor state initializers in firmware 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
BASE_FILE, BASE_RAM = 0x23E104, 0x200C8180
SCOPES = ((0x2403F0, 0x240818), (0x243908, 0x243A7C))
DATA = (
    (0x2406F0, "II5f", (1,1,1.,1.,1.,1.,1.), "pilot-playback-mode-and-scalar-state-init"),
    (0x24070C, "4I", (0x0C0E4385,0x0C0E4331,0x0C0E432D,0), "capture-eq-allocation-hooks-init"),
    (0x2407A4, "3I", (0x0C0F598D,0x0C0F56D1,0x0C0F55C1), "anc-assist-resampler-allocation-hooks-init"),
    (0x2407BC, "B", (8,), "anc-assist-capture-mode-byte-init"),
    (0x2407C0, "4I", (28800,5,120,3), "anc-assist-capture-sizing-fields-init"),
    (0x2407D0, "BB", (1,1), "anc-assist-capture-branch-bytes-init"),
    (0x2407D4, "3I", (16000,8640,16000), "anc-assist-capture-rate-and-staging-fields-init"),
    (0x2407E0, "8I", (5,)*8, "anc-assist-capture-lane-indices-init"),
    (0x240800, "3I", (0x0C0F6F11,0x0C0F6E31,0x0C0F6DD1), "anc-core-allocation-hooks-init"),
    (0x243931, "bBB", (-1,1,1), "capsensor-slide-control-bytes-init"),
    (0x243938, "B", (1,), "capsensor-wear-baseline-gate-init"),
    (0x24393A, "Hf", (25,15.), "capsensor-elapsed-scale-and-slide-bound-init"),
    (0x243940, "3B", (1,0,0), "capsensor-gesture-baseline-flags-init"),
    (0x243944, "2I", (0x3F7D70A4,0x3C23D70A), "capsensor-gesture-smoother-coefficients-init"),
    (0x243958, "7B", (1,)*7, "capsensor-lane-state-a-init"),
    (0x243968, "7B", (1,)*7, "capsensor-lane-state-b-init"),
)


def verify(image):
    from struct import calcsize

    def eq(actual, wanted, label):
        if actual != wanted:
            raise ValueError(f"{label}: expected {wanted!r}, got {actual!r}")

    def code(addr, raw):
        raw = bytes.fromhex(raw)
        start = addr-XIP
        eq(image[start:start+len(raw)], raw, f"Thumb at {addr:#x}")

    def word(addr, value):
        eq(unpack_from("<I", image, addr-XIP)[0], value, f"literal {addr:#x}")

    eq(sha256(image).hexdigest(), DIGEST, "unpacked image SHA-256")
    for addr, raw in (
        (0x0C0E3910, "9c4a 1268 002a 40f0 e780"),
        (0x0C0E3970, "884a 00f5 3663 1268 83ed 002a 002a"),
        (0x0C0E3BC0, "164c c4ed 007a"),
        (0x0C0E3BD2, "164c c4ed 000a 154c 84ed 000a 154c 2260"),
        (0x0C0E3C04, "1449 154b 81ed 007a"),
        (0x0C0E4426, "4346 2946 3046 01aa d0f0 83fa 44f8 040b bc42 f5d1"),
        (0x0C0E442C, "01aa d0f0 83fa"),
        (0x0C0F7860, "f021 4ff4 fa40 ecf7 b7fd"),
        (0x0C1B4946, "3bb1 dc68 2cb1"),
        (0x0C1B4958, "6420 2b68 9847"),
        (0x0C0E432C, "7047"),
        (0x0C0F55C0, "7047"),
        (0x0C0F6DD0, "7047"),
        (0x0C0F5D0E, "314b 3149 324a 0968 1868 00f0 48fd"),
        (0x0C0DDFD2, "5b68 4021 0120 9847"),
        (0x0C0F5844, "98f8 0020 c9f8 0030 a242"),
        (0x0C0F58B6, "82fb 0132 cb17 c3eb a223 2849 c3eb 0313 da00 0a60"),
        (0x0C0F58CC, "4ff4 3464 3168 254d 01fb 03f3 02fb 03f3 04fb 01f1"),
        (0x0C0F58E4, "db00 2b60 1160"),
        (0x0C0F5BB0, "2168 1868 bff0 b4fe"),
        (0x0C0F5BDA, "1849 184a 0968 1268 0820 8df8 1010 0292"),
        (0x0C0F5B0A, "1f4d 1f4c 8ab0 2968 2068 bff0 04ff"),
        (0x0C0F5900, "1b4b 3260 1b68 c9f8 0030"),
        (0x0C0F6B18, "0521"),
        (0x0C0F6B2C, "1160 414a 0160 1160 404a dff8 0c91 1160"),
        (0x0C0F6B46, "0160 c9f8 0010 cbf8 0010 1160"),
        (0x0C0F6A2E, "baf9 0010 0bf1 010b 07ee 901a f8ee e77a"),
        (0x0C0F6EB4, "114d 124b 1248 134a cde9 0135"),
        (0x0C1B49C8, "0c9f 9a46 8146 8846 7c68 40f6 b801"),
        (0x0C1B4D44, "d0f8 f035 d0f8 1006 9b68 9847"),
        (0x0C10D1FE, "a048 02eb 8201 90f9 0070"),
        (0x0C10D320, "634d 2e78 002e 45d0 2c70 624d 5b4f"),
        (0x0C10D338, "3d78 002d"),
        (0x0C10C738, "2149 0878 0028 00f0 1881 7360 1f4b 0a70"),
        (0x0C10B926, "204c 8b68 8068 2188 1b1a 01fb 03f3"),
        (0x0C10B76E, "1920 01f0 5afc b3ee 010a 01f0 50fc"),
        (0x0C10D01C, "014b 83ed 000a 7047"),
        (0x0C10D44E, "204d 95ed 007a b4ee e77a f1ee 10fa 02d5"),
        (0x0C10D03C, "554b 0c46 5a5c 00ee 100a 83b0 8ab1 0022 524d 5a54"),
        (0x0C10D0FC, "294a 2a4b 92ed 007a d3ed 007a 28ee 078a a0ee 278a"),
        (0x0C10ED70, "dff8 0493 dff8 04a3"),
        (0x0C10EDCE, "0135 032d 06f1 0106 08f1 2408 04f1 0404 d6d1"),
        (0x0C10EDEA, "99f8 0620 002a 00f0 fa80 9af8 0340"),
        (0x0C10EDFE, "9af8 0620"),
        (0x0C10EE2E, "99f8 0430"),
        (0x0C10EE38, "99f8 0520"),
        (0x0C10EE42, "9af8 0440"),
        (0x0C10EE4C, "9af8 0520"),
    ):
        code(addr, raw)
    for addr,value in (
        (0x0C0E3B84, 0x200CA76C), (0x0C0E3B94, 0x200CA770),
        (0x0C0E3C2C, 0x200CA774), (0x0C0E3C30, 0x200CA778), (0x0C0E3C1C, 0x200CA77C),
        (0x0C0E3C34, 0x200CA780), (0x0C0E3C58, 0x200CA784), (0x0C0E4458, 0x200CA788),
        (0x0C0F5DDC, 0x200CA820), (0x0C0F5984, 0x200CA838),
        (0x0C0F5968, 0x200CA83C), (0x0C0F595C, 0x200CA840), (0x0C0F5964, 0x200CA844),
        (0x0C0F5958, 0x200CA848), (0x0C0F597C, 0x200CA84C), (0x0C0F5980, 0x200CA84D),
        (0x0C0F5970, 0x200CA850), (0x0C0F596C, 0x200CA854), (0x0C0F5988, 0x200CA858),
        (0x0C0F6AF8, 0x200CA864), (0x0C0F6AFC, 0x200CA868),
        (0x0C0F6B00, 0x200CA85C), (0x0C0F6B04, 0x200CA860),
        (0x0C0F6B08, 0x200CA874), (0x0C0F6B0C, 0x200CA878),
        (0x0C0F6B10, 0x200CA86C), (0x0C0F6B14, 0x200CA870), (0x0C0F6EFC, 0x200CA87C),
        (0x0C10D480, 0x200CD9AD), (0x0C10D4B0, 0x200CD9AE), (0x0C10D49C, 0x200CD9AF),
        (0x0C10C7C0, 0x200CD9B4), (0x0C10B9A8, 0x200CD9B6),
        (0x0C10D024, 0x200CD9B8), (0x0C10D4D0, 0x200CD9B8), (0x0C10D194, 0x200CD9BC),
        (0x0C10D1A8, 0x200CD9C0), (0x0C10D1A4, 0x200CD9C4),
        (0x0C10F07C, 0x200CD9D4), (0x0C10F078, 0x200CD9E4),
    ):
        word(addr, value)

    total, previous = 0, 0
    for start, fmt, expected, label in DATA:
        stop = start+calcsize("<"+fmt)
        if not (previous <= start < stop and any(a <= start < stop <= b for a,b in SCOPES)):
            raise ValueError(f"invalid or overlapping span: {label}")
        eq(unpack_from("<"+fmt, image, start), expected, label)
        total += stop-start
        previous = stop
        print(f"{start:#08x}\t{stop:#08x}\t{label}")
    eq((len(DATA),total), (16,166), "range geometry")
    print(f"{len(DATA)} spans; {total} additional structural bytes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
