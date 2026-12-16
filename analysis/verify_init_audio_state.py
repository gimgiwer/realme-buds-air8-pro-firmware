#!/usr/bin/env python3
"""Verify initialized CP-audio weights, activation tables, and an ENN list."""
import argparse
from hashlib import sha256
import math
from pathlib import Path
from struct import error, unpack_from

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CP0 = 0x00200B80 - 0x01DCA8
FLASH = 0x2C018000
SCOPE = (0x242590, 0x243930)

SPANS = (
    (0x242594, 0x242D88, "elevoc-postfilter-509-float-weights-init"),
    (0x242DB0, 0x242DF8, "enn-register-all-18-pointers-init"),
    (0x242DF8, 0x243300, "enn-sigmoid-interpolation-table-init"),
    (0x243300, 0x243904, "enn-tanh-interpolation-table-init"),
    (0x243904, 0x243908, "enn-tanh-last-neighbor-word-init"),
)

BUILTINS = (
    (0x207300, 0x0002, 0x00208B6D, "CONV1"),
    (0x2072F4, 0x0003, 0x00208B6D, "DCNN1_X"),
    (0x207320, 0x0201, 0x0C1099F5, "DEPTH_CONV1"),
    (0x207420, 0x0004, 0x0C10ABF9, "TCN"),
    (0x20737C, 0x000D, 0x00209249, "GRU"),
    (0x20727C, 0x000E, 0x0C109009, "B_GRU"),
    (0x2073B8, 0x0005, 0x0C10A695, "LSTM"),
    (0x207358, 0x0006, 0x0C109E9D, "FC"),
    (0x207260, 0x000F, 0x0C108FBD, "ADD"),
    (0x207438, 0x010A, 0x00209685, "VMUL"),
    (0x2073E0, 0x0008, 0x0C10A9F1, "MEAN"),
    (0x2073EC, 0x0202, 0x0C10AB89, "MEAN_SQUARE"),
    (0x207288, 0x0102, 0x0C109649, "CHUNK"),
    (0x207408, 0x0105, 0x0020912D, "RESHAPE"),
    (0x2072C4, 0x000A, 0x0C109909, "CONCAT"),
    (0x20739C, 0x0013, 0x0C10A501, "LAYER_NORM2"),
    (0x207364, 0x0200, 0x0C10A47D, "FEATNORM"),
    (0x207340, 0x0203, 0x0C109BDD, "DSTCN_DSCNN"),
)


def verify(image):
    def eq(actual, wanted, label):
        if actual != wanted:
            raise ValueError(f"{label}: expected {wanted!r}, got {actual!r}")

    def code(addr, raw, base=XIP):
        raw = bytes.fromhex(raw)
        p = addr-base
        eq(image[p:p+len(raw)], raw, f"Thumb at {addr:#x}")

    def words(off, *expected):
        eq(unpack_from(f"<{len(expected)}I", image, off), expected, f"words at {off:#x}")

    eq(sha256(image).hexdigest(), DIGEST, "unpacked image SHA-256")
    for addr, raw in (
        (0x002067BC, "40f2 0113 2822 9d42 8260"),
        (0x00206CB6, "cde9 009a 4c4b 4c4a 2969 07f0 aefa"),
        (0x00206CC4, "cde9 009a 484b 494a e968 286a 07f0 a6fa"),
        (0x00206F60, "cde9 00a9 524b 534a e96b 4046 07f0 30f9"),
        (0x0020E1D0, "01b4 0248 8446 01bc 6047 00bf"),
        (0x0020E220, "01b4 0248 8446 01bc 6047 00bf"),
        (0x00202A60, "b2ee 041a 044b f3ee 001a f0ee 410a baee 040a fef7 87b8"),
        (0x00202A7C, "c3f1 0f03 4ff0 010c 0cfa 03f3 02ee 103a b2ee 041a b8ee c22a 044b"),
        (0x00202AA2, "fef7 23b9"),
        (0x00202AAC, "b1ee 081a dfed 041a 044b f0ee 410a b9ee 080a fef7 61b8"),
        (0x00202ACC, "c3f1 0f03 4ff0 010c 0cfa 03f3 02ee 103a b1ee 081a b8ee c22a dfed 041a 044b"),
        (0x00202AF2, "fef7 fbb8"),
        (0x002081F8, "bbfe 400a 7047"),
        (0x00200CCA, "dbed 007a 9bed 017a 37ee 677a e7ee 087a"),
        (0x00200D9C, "d3ed 007a d3ed 016a 76ee e76a"),
        (0x00200E06, "bdee c77a fdee e77a 17ee 10ca 0cf3 0f0c"),
        (0x002093F4, "f9f7 34fb"), (0x00209418, "f9f7 48fb"),
    ):
        code(addr, raw, CP0)
    for addr, w in (
        (0x00206DEC, 0x2001E2B0), (0x00206DF0, 0x200CC610),
        (0x002070B0, 0x2001E2B0), (0x002070B4, 0x200CC610),
        (0x0020E1DC, 0x0C105D71), (0x0020E22C, 0x0C105D25),
        (0x00202A78, 0x200CCE74), (0x00202AA8, 0x200CCE74),
        (0x00202AC4, 0x42000000), (0x00202AC8, 0x200CD37C),
        (0x00202AF8, 0x42000000), (0x00202AFC, 0x200CD37C),
    ):
        words(addr-CP0, w)
    for at, raw in (
        (0x0C105D36, "d0e9 0031 0029"),
        (0x0C105D4C, "fcec 016a beec 017a 9c45 e6ee 877a"),
        (0x0C105D5C, "02eb 8102 0830 8642 e4ec 017a"),
        (0x0C105D9A, "d2e9 0031 0029 f0ec 016a"),
        (0x0C105DB0, "beec 017a dced 007a e7ee 267a 9e45 ecec 017a"),
        (0x0C105DC4, "06eb 8106 0832"),
        (0x0C108DB0, "384d"),
        (0x0C108DC2, "55f8 047b dcf8 8081 002f"),
        (0x0C108DDC, "97e8 0700 03eb 4303 0ceb 8303 83e8 0700"),
        (0x0C108DF0, "122c 26d0 55f8 047b 6fb3"),
        (0x0C108E14, "03eb 4303 0ceb 8303 7968 5b68 8b42 e4d0"),
        (0x0C108E36, "202b 1cd0"),
    ):
        code(at, raw)
    words(0x0C108E94-XIP, 0x200CCE2C)
    words(0x0C108EB8-XIP, 0x20101968)

    runs = [unpack_from("<2I", image, 0x050130+8*n) for n in range(40)]
    eq((runs[0], runs[-1], sum(n for _,n in runs), max(a+n for a,n in runs)),
       ((1,4), (234,23), 509, 257), "post-filter run geometry")
    weights = unpack_from("<509f", image, 0x242594)
    eq(all(0.0 < f <= 1.0 for f in weights), True, "positive post-filter coefficient range")
    eq(sha256(image[0x242594:0x242D88]).hexdigest(),
       "dd5f2e9edd4195fc48f98938c85c697940be31a81c424795014a74a8a924e599", "post-filter coefficient slice")

    words(0x242DB0, *(a+FLASH for a,_,_,_ in BUILTINS))
    for a, op, callback, label in BUILTINS:
        words(a, op, callback)
        start = unpack_from("<I", image, a+8)[0] - FLASH
        name = label.encode("ascii") + b"\0"
        eq(image[start:start+len(name)], name, label + " name")
    linked = set(unpack_from("<4I", image, 0x24252C))
    eq(linked, {FLASH+a for a,_,_,label in BUILTINS if label in ("CONV1","RESHAPE","GRU","VMUL")},
       "four CP-selected registrations within 18-entry list")

    sigmoid = unpack_from("<322f", image, 0x242DF8)
    eq((sigmoid[0], sigmoid[321]), (0.0,1.0), "sigmoid boundary words")
    sig_error = max(abs(v-1/(1+math.exp(10-i/16))) for i,v in enumerate(sigmoid[1:321],1))
    tanh = unpack_from("<385f", image, 0x243300)
    tanh_error = max(abs(v-math.tanh(-6+i/32)) for i,v in enumerate(tanh))
    eq(sig_error < 4e-8 and tanh_error < 4e-8, True, "LUT value fits")
    words(0x243904, 0)

    previous, total = SCOPE[0], 0
    for a,b,label in SPANS:
        if not previous <= a < b <= SCOPE[1]:
            raise ValueError(f"invalid or overlapping range {label}")
        previous = b
        total += b-a
        print(f"{a:#08x}\t{b:#08x}\t{label}")
    eq((len(SPANS),total), (5,4940), "coverage geometry")
    print(f"{len(SPANS)} spans; {total} of {SCOPE[1]-SCOPE[0]} assigned bytes classified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
