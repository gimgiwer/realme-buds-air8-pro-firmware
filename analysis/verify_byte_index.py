#!/usr/bin/env python3
"""Check contiguous OTA/unpacked coverage and the audited Thumb false positive."""
import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_REG_PC

from byte_index import OTA_DIGEST, UNPACKED_CLASSES, index, index_ota
from map_firmware import DIGEST, MAIN_LITERAL_POOL
from coverage_report import render


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def partition(rows, size):
    check(rows[0][0] == 0 and rows[-1][1] == size, "range endpoints")
    check(all(a < b and n == b-a for a, b, n, *_ in rows), "positive lengths")
    check(all(a[1] == b[0] for a, b in zip(rows, rows[1:])), "gap or overlap")
    starts = [r[0] for r in rows]

    def at(pos):
        return rows[bisect_right(starts, pos)-1]

    return at


def verify(d, ota):
    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    check(sha256(ota).hexdigest() == OTA_DIGEST, "OTA SHA-256")
    unpacked = index(d)
    at = partition(unpacked, len(d))
    wrapped = index_ota(ota)
    oa = partition(wrapped, len(ota))
    check(oa(0)[6] == "preamble" and oa(0x163050)[6] == "image-crc-line", "OTA lookup")
    check(oa(len(ota)-1)[6] == "product-id-line", "OTA final byte")
    check(sum(r[6] == "lzma-coded-body" for r in wrapped) == 19, "stream count")
    check(at(0x1ad7e0)[6] == "battery-gauge-thresholds", "typed data lookup")
    check(at(0x1d2040)[6] == "sensor-capture-id-tbb", "capture table lookup")
    check(at(0x042230)[5:7] == ("bounded-opaque", "elevoc-model-payload") and
          at(0x04FD2F)[5] == "bounded-opaque" and
          at(0x04FD30)[6] == "elevoc-model-display-label", "opaque package / label boundary")
    check(at(0x00EDE8)[5:7] == ("documented-data", "ram2-format-output-dispatch") and
          at(0x011A54)[5:7] == ("documented-data", "ram2-format-input-dispatch"),
          "typed Main RAM2 dispatch lookup")

    check(at(0x22c3b0)[5:7] == ("documented-data", "sbc-audio-16k-3"),
          "SBC bytes not visited as code")
    check(at(0)[5] == "unclassified" and at(len(d)-1)[5] == "unclassified",
          "unannotated edge bytes are still indexed")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True
    targets = []
    for address in (0x0C16B41C, 0x0C16B41E, 0x0C16B420):
        p = address - 0x0C018000
        ins = next(cs.disasm(d[p:p+4], address, count=1), None)
        check(ins is not None and ins.mnemonic == "ldr", "literal-load instruction")
        mem = ins.operands[1].mem
        check(mem.base == ARM_REG_PC, "PC-relative literal load")
        targets.append(((address+4) & ~3) + mem.disp - 0x0C018000)
    check(targets == list(range(*MAIN_LITERAL_POOL, 4)), "literal pool reach")
    check(at(targets[0])[5:7] == ("documented-data", "main-diagnostic-literals"),
          "literal-pool classification")
    totals = Counter()
    for row in unpacked:
        totals[row[5]] += row[2]
    docs = Path(__file__).resolve().parents[1] / "docs"
    for src in {r[7] for r in unpacked + wrapped if r[7]}:
        path, _, anchor = src.partition("#")
        content = (docs / path).read_text()
        if anchor:
            headings = re.findall(r"^#{1,6} (.+)$", content, re.MULTILINE)
            slugs = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
            check(anchor in slugs, f"annotation source anchor: {src}")
    for lang, name in (("en", "coverage-report.md"), ("ru", "coverage-report.ru.md")):
        check(render(unpacked, lang) == (docs / name).read_text(),
              f"generated per-region coverage table ({lang})")
    zero_slots = [r for r in unpacked if r[6].endswith("-zero-placeholder")]
    check(len(zero_slots) == 14 and all(d[a:b] == b"\0"*4 for a,b,*_ in zero_slots),
          "fourteen four-byte CP placeholder ranges")
    a,b,*_ = at(0x2444C8)
    build = d[a:b]
    check((a,b)==(0x2444C8,0x244630) and build.endswith(b"\0") and
          b"SW_VER=1.1.0.90" in build and b"KERNEL=RTX5" in build and
          all(c in (9,10,13) or 32<=c<127 for c in build[:-1]),
          "ASCII build record before unknown tail")
    for lang, label, separator in (("md", "Unpacked", ","), ("ru.md", "Распакованный", " ")):
        lines = (docs / f"byte-evidence.{lang}").read_text().splitlines()
        for kind in UNPACKED_CLASSES:
            n = f"{totals[kind]:,}".replace(",", separator)
            check(any(line.startswith(f"| {label} | `{kind}` | {n} |") for line in lines),
                  f"{lang} index count for {kind}")
    print(f"OTA {len(ota)} bytes, unpacked {len(d)} bytes: exact partitions; literal pool and SBC lookups verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        verify(args.unpacked.read_bytes(),
               (root / "realme Buds Air8 Pro&643&1.1.0.90.bin").read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
