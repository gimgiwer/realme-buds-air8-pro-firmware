#!/usr/bin/env python3
"""Locate every unpacked byte of 1.1.0.90 by evidence, not by guessed function."""
import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from map_firmware import DIGEST, MAIN_LITERAL_POOL, inventory, walk_contexts

# Each annotation is half-open and backed by the named project report.
# IDs are stable references; later passes can add precise, disjoint ranges.
ANNOTATIONS = [
    (0x0179e8, 0x0179e8 + 20, "a2dp-cp-task0-descriptor", "cp-resident-audio.md"),
    (0x042174, 0x042180, "overlay-alignment", "firmware-map.md#main-image"),
    (0x050c28, 0x050c28 + 56, "sbc-operations", "codec-operations.md"),
    (0x050ed8, 0x050ed8 + 56, "aac-operations", "codec-operations.md"),
    (0x059c2c, 0x059c2c + 56, "lhdc-operations", "codec-operations.md"),
    (0x05a674, 0x05a674 + 56, "lhdc5-operations", "codec-operations.md"),
    (*MAIN_LITERAL_POOL, "main-diagnostic-literals", "byte-evidence.md#why-a-thumb-hit-was-removed"),
    (0x1ad7e0, 0x1ad7e0 + 202, "battery-gauge-thresholds", "battery-reporting.md"),
    (0x1adbcc, 0x1c0168, "sbc-audio-32k", "prompt-assets.md"),
    (0x1c0260, 0x1c0260 + 182, "ntc-thresholds", "peripherals.md"),
    (0x1c07ae, 0x1c07b0, "wear-setting-default-pair", "wear-behavior.md"),
    (0x1c1414, 0x1c1414 + 208, "cp-load-bounds", "firmware-map.md#main-image"),
    (0x1c8e58, 0x1c8ea0, "sensor-load-directory", "firmware-map.md#sensor-hub-directory"),
    (0x1d2040, 0x1d2045, "sensor-capture-id-tbb", "sensor-callbacks.md#capture-dispatch"),
    (0x1e53ac, 0x1e53ac + 20, "sensor-capture-callbacks", "sensor-callbacks.md#capture-dispatch"),
    (0x1e600c, 0x1e600c + 20, "sensor-cp-task8-descriptor", "sensor-callbacks.md"),
    (0x1e6020, 0x1e6020 + 14 * 28, "sensor-mode-class-records", "sensor-callbacks.md"),
    (0x1fe208, 0x1fe210, "opus-version-string", "voice-audio.md"),
    (0x2064e4, 0x2064e4 + 8, "audio-mailbox-config-prefix", "runtime-dispatch.md#the-audio-mailbox"),
    (0x208ce8, 0x208cf0, "voice-mailbox-config-prefix", "voice-audio.md"),
    (0x209ebc, 0x209ec0, "a2dp-sbc-capabilities", "../README.md#audio-codecs"),
    (0x209ec0, 0x209ecb, "a2dp-lhdc5-capabilities", "../README.md#audio-codecs"),
    (0x209ecc, 0x209ed5, "a2dp-lhdc3-4-capabilities", "../README.md#audio-codecs"),
    (0x209ed8, 0x209ede, "a2dp-aac-capabilities", "../README.md#audio-codecs"),
    (0x20bd54, 0x20c564, "sbc-audio-16k-1", "prompt-assets.md"),
    (0x20c570, 0x21ed20, "sbc-audio-16k-2", "prompt-assets.md"),
    (0x21ed20, 0x21ef00, "prompt-asset-catalogue", "prompt-assets.md#two-proven-data-references"),
    (0x21ef00, 0x232a54, "sbc-audio-16k-3", "prompt-assets.md"),
    (0x232a64, 0x234954, "sbc-audio-16k-4", "prompt-assets.md"),
    (0x23b32c, 0x23c78c, "eq-default-parameter-records", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23c78c, 0x23c7ac, "eq-default-parameter-pointers", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23c7ac, 0x23dc0c, "eq-alternate-parameter-records", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23dc0c, 0x23dc2c, "eq-alternate-parameter-pointers", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23dc30, 0x23dc90, "spatial-preset", "spatial-audio.md#preset-coefficients-and-delay-state"),
    (0x23dc90, 0x23dca2, "a2dp-volume-table", "audio-gain.md"),
    (0x23dca4, 0x23dcb6, "alternate-volume-table", "audio-gain.md"),
    (0x23dcb8, 0x23dcca, "boot-volume-table", "audio-gain.md"),
    (0x23e13b, 0x23e13c, "quiet-pattern-initial-flag", "quiet-routing.md"),
    (0x23e154, 0x23e1d4, "gesture-context-init-a", "gesture-settings.md"),
    (0x23e1d4, 0x23e254, "gesture-context-init-b", "gesture-settings.md"),
    (0x243a7c, 0x243a80, "voice-pcm-default-read-count", "voice-audio.md"),
    (0x243c74, 0x243c94, "voice-opus-config-preset", "voice-audio.md"),
]
OTA_DIGEST = "9baddb14dbb6ac945d0191bf41d907a1610528c2357f7919884ed68898a6b61f"

FIELDS = ("start", "end_exclusive", "bytes", "region", "load_or_view_va",
          "evidence", "annotation", "source")


def index(d):
    regions = inventory(d)
    states = bytearray(len(d))
    # No summary double count: distinct physical offsets are labeled once, even
    # if multiple virtual walks reached them. Annotation and walk may conflict.
    for _, result in walk_contexts(d, regions):
        for offsets in result[4].values():
            for pos in offsets:
                states[pos] = 1

    names = set()
    prior = 0
    region_i = 0
    for start, end, name, source in ANNOTATIONS:
        if start < prior or not start < end <= len(d) or name in names or not source:
            raise ValueError(f"Bad annotation: {name}")
        while start >= regions[region_i][1]:
            region_i += 1
        if end > regions[region_i][1]:
            raise ValueError(f"Annotation crosses a region boundary: {name}")
        names.add(name)
        prior = end

    out = []
    annotation = 0
    for a, b, region, va in regions:
        p = a
        while p < b:
            while annotation < len(ANNOTATIONS) and ANNOTATIONS[annotation][1] <= p:
                annotation += 1
            if annotation < len(ANNOTATIONS):
                lo, hi, name, source = ANNOTATIONS[annotation]
            else:
                lo, hi, name, source = len(d), len(d), "", ""
            code = states[p]
            documented = lo <= p
            limit = min(b, hi if documented else lo)
            q = p + 1
            while q < limit and states[q] == code:
                q += 1
            evidence = ("conflict" if code else "documented-data") if documented else (
                "thumb-candidate" if code else "unclassified")
            out.append((p, q, q-p, region, None if va is None else va+p-a,
                        evidence, name if documented else "", source if documented else ""))
            p = q
    assert out[0][0] == 0 and out[-1][1] == len(d)
    assert all(prev[1] == this[0] for prev, this in zip(out, out[1:]))
    return out


def index_ota(d):
    """Cover wrapper bytes separately; LZMA is not a one-to-one offset map."""
    out = []
    end = 0x163050
    source = "../README.md#container-format"

    def add(a, b, region, evidence, name):
        if not a < b <= len(d) or (out[-1][1] if out else 0) != a:
            raise ValueError(f"Bad OTA range: {name}")
        out.append((a, b, b-a, region, None, evidence, name, source))

    if d[:4] != b"\xff" * 4 or d[end:] != b"CRC32_OF_IMAGE=0x4E9CC64B\nPRODUCT_ID=0x066C12\n":
        raise ValueError("Unexpected OTA framing")
    add(0, 4, "OTA preamble", "container-field", "preamble")
    p = 4
    for i in range(19):
        n = unpack_from(">I", d, p)[0]
        if n <= 13 or p + 4 + n > end:
            raise ValueError(f"Unexpected compressed size for stream {i}")
        region = f"LZMA stream {i}"
        add(p, p+4, region, "container-field", "compressed-length-be32")
        add(p+4, p+17, region, "container-field", "lzma-alone-header")
        add(p+17, p+4+n, region, "compressed-stream", "lzma-coded-body")
        p += 4+n
    if p != end:
        raise ValueError("Stream prefixes do not end at the trailer")
    newline = d.index(b"\n", end) + 1
    add(end, newline, "OTA trailer", "container-field", "image-crc-line")
    add(newline, len(d), "OTA trailer", "container-field", "product-id-line")
    return out


def print_rows(rows, query=()):
    print(*FIELDS, *(("query_offset", "byte_hex") if query else ()), sep="\t")
    for a, b, n, region, va, evidence, name, source in rows:
        print(f"0x{a:06x}", f"0x{b:06x}", n, region, "-" if va is None else f"0x{va:08x}",
              evidence, name or "-", source or "-", *query, sep="\t")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--ota", action="store_true", help="index the original compressed OTA instead")
    opts = parser.add_mutually_exclusive_group()
    opts.add_argument("--summary", action="store_true")
    opts.add_argument("--offset", type=lambda x: int(x, 0), help="return the range containing this file offset")
    args = parser.parse_args()
    d = args.image.read_bytes()
    if sha256(d).hexdigest() != (OTA_DIGEST if args.ota else DIGEST):
        parser.error("unrecognized image SHA-256 for the selected 1.1.0.90 mode")
    if args.offset is not None and not 0 <= args.offset < len(d):
        parser.error("offset is outside the selected image")
    rows = index_ota(d) if args.ota else index(d)
    if args.summary:
        totals = Counter()
        for row in rows:
            totals[row[5]] += row[2]
        print("evidence\tbytes")
        keys = ("container-field", "compressed-stream") if args.ota else (
            "documented-data", "thumb-candidate", "conflict", "unclassified")
        for key in keys:
            print(key, totals[key], sep="\t")
        print("total", len(d), sep="\t")
    elif args.offset is not None:
        i = bisect_right([r[0] for r in rows], args.offset) - 1
        print_rows(rows[i:i+1], (f"0x{args.offset:06x}", f"0x{d[args.offset]:02x}"))
    else:
        print_rows(rows)


if __name__ == "__main__":
    main()
