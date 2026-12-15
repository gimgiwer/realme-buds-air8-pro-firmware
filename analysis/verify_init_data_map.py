#!/usr/bin/env python3
"""Verify disjoint initialized-data annotations in the 1.1.0.90 image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FILE_BASE, RAM_BASE = 0x23E104, 0x200C8180
SCOPE = (0x23E254, 0x243A7C)


def verify(image):
    def eq(got, expected, label):
        if got != expected:
            raise ValueError(f"{label}: expected {expected!r}, got {got!r}")

    def code(addr, expected):
        wanted = bytes.fromhex(expected)
        p = addr - XIP
        eq(image[p:p+len(wanted)], wanted, f"instructions {addr:#x}")

    def literals(*items):
        for addr, expected in items:
            eq(unpack_from("<I", image, addr-XIP)[0], expected, f"literal {addr:#x}")

    eq(sha256(image).hexdigest(), DIGEST, "unpacked image SHA-256")
    for addr, expected in {
        0x0C08AB6E: "1149 b242 0b70 08bf 2b70",
        0x0C08AAB4: "054b 1a78 8a42 01d0 0020 7047 10b1 ff22 1a70",
        0x0C08AFD4: "6022 28b1 04f1 6801 0448 2af1 97fb e3e7 04f1 0801 0148 2af1 91fb",
        0x0C08AD10: "5022 6949 6948 2af1 fbfc 684e",
        0x0C08BE12: "c022 1949 0df1 1100 8df8 0b30 8df8 0c40 8df8 0e50 29f1 73fc",
        0x0C08BE50: "4ff0 010c 094b 03f1 c001 83f8 00c0 0268 0c30 5a60 50f8 082c 1033 "
                     "43f8 082c 50f8 042c 8b42 43f8 042c efd1",
        0x0C09308C: "054b 1868 eae7",
        0x0C093174: "4c48 2b70 00f0 82f9",
        0x0C093484: "00f1 1801 2346 50f8 042b 8842 43f8 042b f9d1",
        0x0C0932F8: "024a 034b 1060 1960 fff7 debe",
        0x0C093606: "4ff4 9061 30b4 0448 054a 054d 064c 0380 1180",
        0x0C09352A: "2e4b 1968 b1f5 7a6f",
        0x0C0937B2: "044b 1860 fff7 b5fe 034b 83ed 000a",
        0x0C093426: "144b 1c60 2046",
        0x0C0938CA: "0b29 0346 f0ee 488a 2646 4ff0 0105 954a dff8 70b2 00eb 8100 20d8",
        0x0C093970: "704b 03eb 8101 0b68 c9f8 0030",
        0x0C093994: "0b29 00f2 ac80 674b 03eb 8101 91ed 007a",
        0x0C09ADE4: "014b 1878 7047",
        0x0C0B2548: "1c4c 2268 d207 05d4 2368 9b07 18d4",
        0x0C0DF194: "2e4a 2f49 2b44 2046 e565 02eb 8322 01eb 8321 01f0 61fb",
        0x0C0E0878: "01f5 8075 2b46 d0f8 0821 a5eb 030c 53f8 044d 6244 9942 1460 f5d1",
        0x0C0E0896: "02f5 807c 6346 d0f8 0811 aceb 0305 53f8 044d 2944 9342 0c60 f5d1",
        0x0C0E08B4: "01f5 8075 ae46 02f5 807c d0f8 0811 a5eb 0e04 5ef8 043d 2144 0b60 "
                     "5cf8 041d d0f8 1831 6245 2344 1960 efd1",
        0x0C10238C: "4ff0 7e52 014b 0020 1a60 7047",
        0x0C103812: "064b 83ed 000a 01d0",
        0x0C10BF36: "9b4d 2a78 002a 40f0 5383",
        0x0C10BF7A: "dff8 84a2 b861 aceb 0100 2060",
        0x0C10BF8E: "daf8 00e0",
        0x0C10BFA4: "42f8 2ec0",
        0x0C10BF64: "9178 1078 53f8 21c0 7962 53f8 2010 92f8 0380 92f8 0190",
        0x0C10BB70: "034a 044b 5188 1288 1980 5a80",
        0x0C10BA20: "024b 83ed 000a c3ed 010a 7047",
        0x0C10F46C: "5c4f 5d4d 5d4e dff8 7c91",
        0x0C10F492: "17f8 012b 002a efd0 012a 1dd0 032a 76d0",
        0x0C127700: "044a 0020 1368 002b c4bf 03f1 ff33 1360 7047",
    }.items():
        code(addr, expected)
    literals(
        (0x0C08ABB4, 0x200C833F), (0x0C08AACC, 0x200C8340), (0x0C08AFF0, 0x200C8344),
        (0x0C08AEB8, 0x2C1D8520), (0x0C08AEBC, 0x200C83A4), (0x0C08BE7C, 0x200C83F4),
        (0x0C0930A4, 0x200C8CA8), (0x0C0932A8, 0x200C8CAC), (0x0C093304, 0x200C8CC4),
        (0x0C093308, 0x200C8CC8), (0x0C093624, 0x200C8CCC), (0x0C0937C8, 0x200C8CD0),
        (0x0C0935E4, 0x200C8CD4), (0x0C093478, 0x200C8CD8),
        (0x0C093B34, 0x200C8CDC), (0x0C093B2C, 0x200C8D0C), (0x0C093B4C, 0x200C8D3C), (0x0C093B38, 0x200C8D6C),
        (0x0C09ADEC, 0x200C8DA9), (0x0C0B25BC, 0x200C8F44),
        (0x0C0DF254, 0x200C8F6C), (0x0C0DF250, 0x200C9B6C),
        (0x0C102398, 0x200CC398), (0x0C10382C, 0x200CC398),
        (0x0C10C1A4, 0x200CD9AC), (0x0C10C200, 0x200CD9B0), (0x0C10C1A8, 0x200CD9C8),
        (0x0C10BB84, 0x200CD9C8), (0x0C10BA2C, 0x200CD9CC), (0x0C10F5E0, 0x200CD9DC),
        (0x0C127714, 0x200CDA48),
    )

    ranges = []

    def data(ram, fmt, label):
        from struct import calcsize
        p = FILE_BASE + ram - RAM_BASE
        size = calcsize("<" + fmt)
        ranges.append((p, p+size, label))
        return unpack_from("<" + fmt, image, p)

    eq(data(0x200C833F, "2B", "hearing-session-initial-bytes"), (255, 255), "hearing sentinels")
    bounds = [
        (0x200C8344, "hearing-six-band-initial-records", (500, 1000, 2000, 5000, 8000, 8000), (1,)*6, 0),
        (0x200C83F4, "ear-scan-result-initial-records",
         (100, 200, 600, 800, 1000, 2000, 4000, 6000, 8000, 10000, 12000, 14000), (1,)*12, -20),
    ]
    for ram, label, frequencies, types, gain in bounds:
        records = data(ram, "I3f" * len(frequencies), label)
        eq(records[::4], types, label + " types")
        eq(records[1::4], (gain,)*len(frequencies), label + " gains")
        eq(records[2::4], frequencies, label + " frequencies")
        eq(tuple(round(x, 3) for x in records[3::4]), ((1.0 if gain == 0 else .707),)*len(frequencies),
           label + " Q-like values")
    eq(data(0x200C83A4, "80s", "hearing-compensation-initial-records")[0],
       image[0x1C0520:0x1C0570], "copied compensation template")
    eq(data(0x200C8CA8, "I", "hearing-cached-result-init"), (1,), "hearing cache")
    calibration = data(0x200C8CAC, "6f", "hearing-tone-calibration-init")
    eq(tuple(round(v, 1) for v in calibration), (-65.9, -61.7, -59.8, -58.7, -59.1, -54.8), "calibration")
    eq(data(0x200C8CC4, "II", "hearing-tone-control-pair-init"), (255, 255), "tone control")
    eq(data(0x200C8CCC, "H", "hearing-tone-envelope-denominator-init"), (1152,), "envelope denominator")
    eq(data(0x200C8CD0, "fII", "hearing-tone-generator-init"), (1.0, 500, 1), "generator")
    lookup = data(0x200C8CDC, "48f", "hearing-compensation-lookup-init")
    eq(tuple((min(lookup[i:i+12]), max(lookup[i:i+12])) for i in range(0, 48, 12)),
       ((.5, 2), (.5, 3), (.5, 3), (.5, 2.5)), "HC table extrema")

    digests = (
        "99285518b2611a405708eeaa4b20a051fc225e3ac700313a9c0b503432aeb1ba",
        "a2831e5d5738dcfd83ae07b33bbd4f63b0c090a5f3a93c592422ae3bc48b47dc",
        "01885a1488335c5fd77aee4659516ca3582335cb20ef52a26a60200008971d64",
        "86c9e36eb8704d38b805eff2984e8c022b123418f67720f11e63834074460637",
        "62cda3f37509405dc2ac25cafc7a270cf2debaeef3d9a5963fd63576ea463ed2",
        "e5576ba43b9cd01216d955d7b02b3957213ab5c2f16e410abf4202355dc20799",
    )
    for n, base in enumerate((0x200C8F6C, 0x200C9B6C)):
        for i in range(3):
            label = f"spatial-fir-bank-{'ab'[n]}-index-{i}"
            payload = data(base+0x400*i, "256s", label)[0]
            eq(sha256(payload).hexdigest(), digests[3*n+i], label)
    for ram, fmt, label, expected in [
        (0x200C8DA9, "B", "direct-clock-tune-gate-init", (1,)),
        (0x200C8F44, "I", "eq-lane-mask-init", (3,)),
        (0x200CC398, "f", "a2dp-latency-factor-init", (1.0,)),
        (0x200CD9AC, "B", "wear-path-selector-init", (1,)),
        (0x200CD9B0, "I", "wear-history-index-init", (7,)),
        (0x200CD9C8, "4B", "wear-slot-order-init", (0, 1, 2, 3)),
        (0x200CD9CC, "2f", "capsensor-two-float-init", (1.0, 1.0)),
        (0x200CD9DC, "7B", "capsensor-seven-state-init", (1,)*7),
        (0x200CDA48, "I", "playback-sync-skip-count-init", (50,)),
    ]:
        eq(data(ram, fmt, label), expected, label)
    end, count = SCOPE[0], 0
    for start, stop, label in sorted(ranges):
        if not end <= start < stop <= SCOPE[1]:
            raise ValueError(f"invalid or overlapping span: {label}")
        end = stop
        count += stop-start
        print(f"{start:#08x}\t{stop:#08x}\t{label}")
    eq((len(ranges), count), (25, 2185), "verified geometry")
    print(f"{len(ranges)} spans; {count} of {SCOPE[1]-SCOPE[0]} assigned bytes classified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
