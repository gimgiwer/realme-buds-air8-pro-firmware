#!/usr/bin/env python3
"""Check disjoint known fields and opaque gaps in the 1.1.0.90 ANC-assist image."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from pathlib import Path

from byte_index import ANNOTATIONS, OPAQUE_ANNOTATIONS
from map_firmware import DIGEST

BASE, END = 0x241C50, 0x24223C
# Relative byte intervals. They denote storage, not distinct runtime settings.
SOURCES = {
    "xip-anc-assist-config-prefix.md": (
        (0x14, 0x40), (0x4C, 0x50), (0x54, 0x5C), (0x60, 0x64), (0x68, 0x74),
    ),
    "xip-noise-assist-score.md": (
        (0xE8, 0x118), (0x17C, 0x194),
    ),
    "xip-anc-assist-pilot-config.md": (
        (0x254, 0x2BC),
    ),
    "xip-anc-assist-leak-wd-config.md": (
        (0x2BC, 0x2EC), (0x2F8, 0x30C),
    ),
}


def need(test, message):
    if not test:
        raise ValueError(message)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256 mismatch")
    need(END - BASE == 0x5EC and BASE - 0x23E104 + 0x200C8180 == 0x200CBCCC, "bounds")
    need(sha256(d[BASE:END]).hexdigest() ==
         "3066ca693a3d1e0a3fad97ea7bcd925e7002f1d25e9460fede8b6f9c9a2f3417", "stored configuration")
    expected = ["bounded-opaque"] * (END - BASE)
    for source, ranges in SOURCES.items():
        for start, end in ranges:
            need(0 <= start < end <= len(expected) and not (start % 4 or end % 4), source)
            need(set(expected[start:end]) == {"bounded-opaque"}, "overlapping field witnesses")
            expected[start:end] = [source] * (end - start)

    out = []
    pos = BASE
    for start, end, label, reference in ANNOTATIONS:
        if start >= END or end <= BASE:
            continue
        need(pos == start < end <= END, f"gap or overlap at {pos:#x}")
        source = "bounded-opaque" if label in OPAQUE_ANNOTATIONS else reference.split("#")[0]
        need(set(expected[start-BASE:end-BASE]) == {source}, f"class or source at {start:#x}")
        out.append((start, end, source, label))
        pos = end
    need(pos == END, "missing final region")
    result = Counter(expected)
    need([result[key] for key in SOURCES] == [72, 72, 104, 68], "field totals")
    need(result["bounded-opaque"] == 1200, "remaining opaque extent")
    return out


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--intervals", action="store_true", help="print half-open file ranges and classifications")
    args = parser.parse_args()
    try:
        rows = verify(args.image.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.intervals:
        print("file_start\tfile_end\tbytes\tclass_or_report\tannotation")
        for start, end, reference, label in rows:
            print(f"{start:#08x}\t{end:#08x}\t{end-start}\t{reference}\t{label}")
    print("ANC assist: 316 field bytes + 1200 bounded opaque = 1516; no gaps or duplicate bytes.")


if __name__ == "__main__":
    main()
