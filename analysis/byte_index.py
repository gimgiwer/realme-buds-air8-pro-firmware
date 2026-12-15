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
    (0x00eca8, 0x00ecc8, "ram2-format-output-literals", "ram2-map.md"),
    (0x00ede8, 0x00ee40, "ram2-format-output-dispatch", "ram2-map.md"),
    (0x00f020, 0x00f024, "ram2-format-wrapper-literal", "ram2-map.md"),
    (0x00f2e0, 0x00f2e8, "ram2-format-input-wrapper-literals", "ram2-map.md"),
    (0x00f410, 0x00f414, "ram2-duplicate-string-literal", "ram2-map.md"),
    (0x011a54, 0x011ad8, "ram2-format-input-dispatch", "ram2-map.md"),
    (0x011bec, 0x011bfc, "ram2-format-input-literals", "ram2-map.md"),
    (0x012044, 0x01204c, "ram2-sqrt-wrapper-literals", "ram2-map.md"),
    (0x012328, 0x01237c, "ram2-cosine-kernel-constants", "ram2-map.md"),
    (0x0124d8, 0x01250c, "ram2-sine-kernel-constants", "ram2-map.md"),
    (0x0179e8, 0x0179fc, "a2dp-cp-task0-descriptor", "cp-resident-audio.md"),
    (0x042174, 0x042180, "overlay-alignment", "firmware-map.md#main-image"),
    (0x042184, 0x042230, "elevoc-provider-strings", "cp-model-map.md"),
    (0x042230, 0x04fd30, "elevoc-model-payload", "cp-model-map.md"),
    (0x04fd30, 0x04fd60, "elevoc-model-display-label", "cp-model-map.md"),
    (0x04fd60, 0x04fd70, "elevoc-model-lookup-record", "cp-model-map.md"),
    (0x04fd70, 0x04ff4c, "elevoc-operators-diagnostics", "cp-model-map.md"),
    (0x04ff4c, 0x04ff58, "elevoc-bf-callbacks", "cp-model-map.md"),
    (0x04ff58, 0x050130, "elevoc-module-diagnostics", "cp-model-map.md"),
    (0x050130, 0x050270, "elevoc-postfilter-bin-runs", "cp-model-map.md"),
    (0x050270, 0x050290, "elevoc-module-names", "cp-model-map.md"),
    (0x050290, 0x05029c, "elevoc-ns-callbacks", "cp-model-map.md"),
    (0x05029c, 0x0503ec, "elevoc-cp-diagnostics", "cp-model-map.md"),
    (0x0503ec, 0x0503f4, "elevoc-cp-profile-count-and-max", "cp-model-map.md"),
    (0x0503f8, 0x050400, "elevoc-cp-profile-sum", "cp-model-map.md"),
    (0x050400, 0x050414, "elevoc-cp-job1-record", "cp-model-map.md"),
    (0x050414, 0x050418, "elevoc-cp-profile-min", "cp-model-map.md"),
    (0x050418, 0x050464, "elevoc-cp-handler-names", "cp-model-map.md"),
    (0x050480, 0x0504f8, "elevoc-60-halfword-coefficients", "cp-model-map.md"),
    (0x050544, 0x050634, "elevoc-long-coefficients-a", "cp-model-map.md"),
    (0x05065c, 0x05066c, "elevoc-short-coefficients-a", "cp-model-map.md"),
    (0x05066c, 0x05075c, "elevoc-long-coefficients-b", "cp-model-map.md"),
    (0x050784, 0x050794, "elevoc-short-coefficients-b", "cp-model-map.md"),
    (0x0507f8, 0x0508e8, "elevoc-120-halfword-coefficients", "cp-model-map.md"),
    (0x0508e8, 0x0509e8, "elevoc-128-index-halfwords", "cp-model-map.md"),
    (0x0509e8, 0x0509f8, "elevoc-two-four-term-tables", "cp-model-map.md"),
    (0x050c28, 0x050c60, "sbc-operations", "codec-operations.md"),
    (0x050ed8, 0x050f10, "aac-operations", "codec-operations.md"),
    (0x051198, 0x052298, "llac-lookup-step-rows", "codec-data-map.md"),
    (0x0522a8, 0x0522f6, "llac-diagnostic-01", "codec-data-map.md"),
    (0x0522f8, 0x052305, "llac-diagnostic-02", "codec-data-map.md"),
    (0x05232c, 0x05237c, "llac-diagnostic-03", "codec-data-map.md"),
    (0x05237c, 0x052510, "llac-exp2-fraction", "codec-data-map.md"),
    (0x052510, 0x052578, "llac-exp2-integer", "codec-data-map.md"),
    (0x052578, 0x052586, "llac-diagnostic-04", "codec-data-map.md"),
    (0x052810, 0x056810, "llac-lookup-phases", "codec-data-map.md"),
    (0x056810, 0x057a10, "llac-threshold-rows", "codec-data-map.md"),
    (0x059724, 0x05973c, "llac-rate-values", "codec-data-map.md"),
    (0x05981c, 0x0598ac, "llac-rate-init-tables", "codec-data-map.md"),
    (0x0598bc, 0x059906, "llac-diagnostic-05", "codec-data-map.md"),
    (0x059990, 0x0599a3, "llac-diagnostic-06", "codec-data-map.md"),
    (0x059a10, 0x059a27, "llac-diagnostic-07", "codec-data-map.md"),
    (0x059bc4, 0x059bd9, "llac-diagnostic-08", "codec-data-map.md"),
    (0x059c2c, 0x059c64, "lhdc-operations", "codec-operations.md"),
    (0x059c74, 0x059c91, "llac-diagnostic-09", "codec-data-map.md"),
    (0x05a674, 0x05a6ac, "lhdc5-operations", "codec-operations.md"),
    (0x145a78, 0x145ab8, "xip-l2cap-psm-diagnostic-pointers", "xip-tables.md"),
    (*MAIN_LITERAL_POOL, "main-diagnostic-literals", "byte-evidence.md#why-a-thumb-hit-was-removed"),
    (0x15ceec, 0x15cf08, "xip-hfp-indicator-diagnostic-pointers", "xip-tables.md"),
    (0x1a1bc0, 0x1a1c49, "xip-eq-type-diagnostic-strings", "xip-tables.md"),
    (0x1a4038, 0x1a40c1, "xip-ai-spec-diagnostic-strings", "xip-tables.md"),
    (0x1a4160, 0x1a43f8, "xip-prompt-diagnostic-strings", "xip-tables.md"),
    (0x1a4c38, 0x1a4d11, "xip-l2cap-state-diagnostic-strings", "xip-tables.md"),
    (0x1a4d14, 0x1a4e92, "xip-avrcp-event-diagnostic-strings", "xip-tables.md"),
    (0x1a4eb4, 0x1a4f17, "xip-avdtp-event-diagnostic-strings", "xip-tables.md"),
    (0x1a4f80, 0x1a5518, "xip-hfp-event-diagnostic-strings", "xip-tables.md"),
    (0x1a6328, 0x1a6329, "xip-avrcp-empty-diagnostic", "xip-tables.md"),
    (0x1abc64, 0x1abc6e, "xip-prompt-fallback-diagnostic", "xip-tables.md"),
    (0x1ac420, 0x1ac522, "xip-l2cap-psm-diagnostic-strings", "xip-tables.md"),
    (0x1ac524, 0x1ac527, "xip-shared-bracket-diagnostic", "xip-tables.md"),
    (0x1ac730, 0x1ac770, "xip-hfp-indicator-diagnostic-strings", "xip-tables.md"),
    (0x1ad7e0, 0x1ad8aa, "battery-gauge-thresholds", "battery-reporting.md"),
    (0x1adbcc, 0x1c0168, "sbc-audio-32k", "prompt-assets.md"),
    (0x1c0260, 0x1c0316, "ntc-thresholds", "peripherals.md"),
    (0x1c07ae, 0x1c07b0, "wear-setting-default-pair", "wear-behavior.md"),
    (0x1c1414, 0x1c14e4, "cp-load-bounds", "firmware-map.md#main-image"),
    (0x1c8e58, 0x1c8ea0, "sensor-load-directory", "firmware-map.md#sensor-hub-directory"),
    (0x1d2040, 0x1d2045, "sensor-capture-id-tbb", "sensor-callbacks.md#capture-dispatch"),
    (0x1e0d3c, 0x1e0edc, "sensor-cfft128-permutation", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e0edc, 0x1e124c, "sensor-cfft256-permutation", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e124c, 0x1e12bc, "sensor-cfft64-permutation", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e12bc, 0x1e12ec, "sensor-cfft-descriptors", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e12ec, 0x1e16ec, "sensor-cfft128-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e16ec, 0x1e1eec, "sensor-cfft256-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e1eec, 0x1e20ec, "sensor-cfft64-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e20ec, 0x1e22ec, "sensor-rfft128-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e22ec, 0x1e26ec, "sensor-rfft256-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e26ec, 0x1e2eec, "sensor-rfft512-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e37ec, 0x1e3978, "sensor-trace-module-names", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e3978, 0x1e3a30, "sensor-trace-module-pointers", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e4e78, 0x1e51ec, "sensor-mcpp-diagnostic-names", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e5214, 0x1e521a, "sensor-mcpp-route-prefix", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e521c, 0x1e53ac, "sensor-fir-lms-diagnostic-strings", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e53ac, 0x1e53c0, "sensor-capture-callbacks", "sensor-callbacks.md#capture-dispatch"),
    (0x1e600c, 0x1e6020, "sensor-cp-task8-descriptor", "sensor-callbacks.md"),
    (0x1e6020, 0x1e61a8, "sensor-mode-class-records", "sensor-callbacks.md"),
    (0x1e7f2c, 0x1e7f34, "sensor-fir-input-dispatch-tbb", "sensor-fir.md"),
    (0x1ebf54, 0x1ebf5c, "sensor-fir-stage-dispatch-tbb", "sensor-fir.md"),
    (0x1f085a, 0x1f0861, "sensor-event-dispatch-tbb", "sensor-wind-event.md"),
    (0x1f4e10, 0x1f4e17, "sensor-wind-dispatch-tbb", "sensor-dsp.md"),
    (0x1fe208, 0x1fe210, "opus-version-string", "voice-audio.md"),
    (0x2064e4, 0x2064ec, "audio-mailbox-config-prefix", "runtime-dispatch.md#the-audio-mailbox"),
    (0x206b58, 0x206b74, "xip-eq-type-diagnostic-pointers", "xip-tables.md"),
    (0x208ce8, 0x208cf0, "voice-mailbox-config-prefix", "voice-audio.md"),
    (0x209170, 0x209190, "xip-ai-spec-diagnostic-pointers", "xip-tables.md"),
    (0x2092f8, 0x2093ac, "xip-prompt-diagnostic-pointers", "xip-tables.md"),
    (0x209c98, 0x209d10, "a2dp-delay-and-restream-timer-records", "stream-lifecycle.md#two-timers-per-device-record"),
    (0x209ebc, 0x209ec0, "a2dp-sbc-capabilities", "../README.md#audio-codecs"),
    (0x209ec0, 0x209ecb, "a2dp-lhdc5-capabilities", "../README.md#audio-codecs"),
    (0x209ecc, 0x209ed5, "a2dp-lhdc3-4-capabilities", "../README.md#audio-codecs"),
    (0x209ed8, 0x209ede, "a2dp-aac-capabilities", "../README.md#audio-codecs"),
    (0x20ac38, 0x20ac60, "xip-l2cap-state-diagnostic-pointers", "xip-tables.md"),
    (0x20ac64, 0x20ad08, "xip-avrcp-event-diagnostic-pointers", "xip-tables.md"),
    (0x20ae20, 0x20ae34, "xip-avdtp-event-diagnostic-pointers", "xip-tables.md"),
    (0x20b01c, 0x20b118, "xip-hfp-event-diagnostic-pointers", "xip-tables.md"),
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
    (0x23e2c3, 0x23e2c5, "hearing-session-initial-bytes", "init-data-map.md"),
    (0x23e2c8, 0x23e328, "hearing-six-band-initial-records", "init-data-map.md"),
    (0x23e328, 0x23e378, "hearing-compensation-initial-records", "init-data-map.md"),
    (0x23e378, 0x23e438, "ear-scan-result-initial-records", "init-data-map.md"),
    (0x23ec2c, 0x23ec30, "hearing-cached-result-init", "init-data-map.md"),
    (0x23ec30, 0x23ec48, "hearing-tone-calibration-init", "init-data-map.md"),
    (0x23ec48, 0x23ec50, "hearing-tone-control-pair-init", "init-data-map.md"),
    (0x23ec50, 0x23ec52, "hearing-tone-envelope-denominator-init", "init-data-map.md"),
    (0x23ec54, 0x23ec60, "hearing-tone-generator-init", "init-data-map.md"),
    (0x23ec60, 0x23ed20, "hearing-compensation-lookup-init", "init-data-map.md"),
    (0x23ed2d, 0x23ed2e, "direct-clock-tune-gate-init", "init-data-map.md"),
    (0x23eec8, 0x23eecc, "eq-lane-mask-init", "init-data-map.md"),
    (0x23eef0, 0x23eff0, "spatial-fir-bank-a-index-0", "init-data-map.md"),
    (0x23f2f0, 0x23f3f0, "spatial-fir-bank-a-index-1", "init-data-map.md"),
    (0x23f6f0, 0x23f7f0, "spatial-fir-bank-a-index-2", "init-data-map.md"),
    (0x23faf0, 0x23fbf0, "spatial-fir-bank-b-index-0", "init-data-map.md"),
    (0x23fef0, 0x23fff0, "spatial-fir-bank-b-index-1", "init-data-map.md"),
    (0x2402f0, 0x2403f0, "spatial-fir-bank-b-index-2", "init-data-map.md"),
    (0x24231c, 0x242320, "a2dp-latency-factor-init", "init-data-map.md"),
    (0x243930, 0x243931, "wear-path-selector-init", "init-data-map.md"),
    (0x243934, 0x243938, "wear-history-index-init", "init-data-map.md"),
    (0x24394c, 0x243950, "wear-slot-order-init", "init-data-map.md"),
    (0x243950, 0x243958, "capsensor-two-float-init", "init-data-map.md"),
    (0x243960, 0x243967, "capsensor-seven-state-init", "init-data-map.md"),
    (0x2439cc, 0x2439d0, "playback-sync-skip-count-init", "init-data-map.md"),
    (0x243a7c, 0x243a80, "voice-pcm-default-read-count", "voice-audio.md"),
    (0x243c74, 0x243c94, "voice-opus-config-preset", "voice-audio.md"),
]
# Boundaries and consumer are proved for these payloads, but their interior
# records are not classified. Do not count those bytes as documented data.
OPAQUE_ANNOTATIONS = {"elevoc-model-payload"}
UNPACKED_CLASSES = ("documented-data", "bounded-opaque", "thumb-candidate",
                    "conflict", "unclassified")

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
            if documented:
                kind = "bounded-opaque" if name in OPAQUE_ANNOTATIONS else "documented-data"
                evidence = "conflict" if code else kind
            else:
                evidence = "thumb-candidate" if code else "unclassified"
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
    opts.add_argument("--by-region", action="store_true",
                      help="show evidence byte counts per physical region")
    opts.add_argument("--unclassified", action="store_true",
                      help="output only currently unclassified unpacked ranges")
    opts.add_argument("--offset", type=lambda x: int(x, 0), help="return the range containing this file offset")
    args = parser.parse_args()
    d = args.image.read_bytes()
    if sha256(d).hexdigest() != (OTA_DIGEST if args.ota else DIGEST):
        parser.error("unrecognized image SHA-256 for the selected 1.1.0.90 mode")
    if args.offset is not None and not 0 <= args.offset < len(d):
        parser.error("offset is outside the selected image")
    if args.ota and args.unclassified:
        parser.error("--unclassified applies to the unpacked image only")
    rows = index_ota(d) if args.ota else index(d)
    keys = ("container-field", "compressed-stream") if args.ota else UNPACKED_CLASSES
    if args.summary:
        totals = Counter()
        for row in rows:
            totals[row[5]] += row[2]
        print("evidence\tbytes")
        for key in keys:
            print(key, totals[key], sep="\t")
        print("total", len(d), sep="\t")
    elif args.by_region:
        print("region", *keys, "total", sep="\t")
        totals_by_region = {}
        for row in rows:
            totals_by_region.setdefault(row[3], Counter())[row[5]] += row[2]
        for name, counts in totals_by_region.items():
            print(name, *(counts[k] for k in keys), sum(counts.values()), sep="\t")
    elif args.unclassified:
        print_rows(row for row in rows if row[5] == "unclassified")
    elif args.offset is not None:
        i = bisect_right([r[0] for r in rows], args.offset) - 1
        print_rows(rows[i:i+1], (f"0x{args.offset:06x}", f"0x{d[args.offset]:02x}"))
    else:
        print_rows(rows)


if __name__ == "__main__":
    main()
