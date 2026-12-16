#!/usr/bin/env python3
"""Verify ordered sensor FFT position swaps and mixed-radix identities."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

CASES = (
    (64, 0x1E12DC, 0x1E124C, 0x1E12BC, (8, 8), {1: 8, 2: 28}, (8, 1)),
    (128, 0x1E12BC, 0x1E0D3C, 0x1E0EDC, (2, 8, 8), {1: 4, 2: 2, 3: 4, 4: 6, 6: 2, 12: 6}, (64, 4)),
    (256, 0x1E12CC, 0x1E0EDC, 0x1E124C, (4, 8, 8), {1: 2, 2: 1, 4: 3, 8: 30}, (64, 2)),
)
OPS = """
540ff2 ldrh r1, [r5, #0xc]
540ff4 ldr r0, [r5, #8]
540ff6 cbz r1, #0x54103a
540ff8 mov.w lr, #0
540ffc adds r7, r0, #2
540ffe ldrh.w ip, [r0, lr, lsl #1]
541002 ldrh.w r3, [r7, lr, lsl #1]
541006 lsr.w ip, ip, #2
54100a lsrs r3, r3, #2
54100c ldr.w r2, [r4, r3, lsl #2]
541010 ldr.w sb, [r4, ip, lsl #2]
541014 add.w r8, ip, #1
541018 str.w r2, [r4, ip, lsl #2]
54101c str.w sb, [r4, r3, lsl #2]
541020 adds r2, r3, #1
541022 ldr.w r6, [r4, r2, lsl #2]
541026 ldr.w r3, [r4, r8, lsl #2]
54102a add.w lr, lr, #2
54102e cmp r1, lr
541030 str.w r6, [r4, r8, lsl #2]
541034 str.w r3, [r4, r2, lsl #2]
541038 bhi #0x540ffe
540d8c ldr r0, [r7, #8]
540d8e ldrh r7, [r7, #0xc]
540d90 cmp r7, #0
540d92 beq #0x540d62
540d94 movs r2, #0
540d96 add.w lr, r0, #2
540d9a ldrh.w r1, [r0, r2, lsl #1]
540d9e ldrh.w r3, [lr, r2, lsl #1]
540da2 lsrs r1, r1, #2
540da4 lsrs r3, r3, #2
540da6 ldr.w r8, [r4, r1, lsl #2]
540daa ldr.w r6, [r4, r3, lsl #2]
540dae adds r2, #2
540db0 str.w r6, [r4, r1, lsl #2]
540db4 str.w r8, [r4, r3, lsl #2]
540db8 adds r1, #1
540dba adds r3, #1
540dbc ldr.w r8, [r4, r1, lsl #2]
540dc0 ldr.w r6, [r4, r3, lsl #2]
540dc4 cmp r2, r7
540dc6 str.w r6, [r4, r1, lsl #2]
540dca str.w r8, [r4, r3, lsl #2]
540dce blo #0x540d9a
"""


def reverse_digits(i, radix_lsf):
    out = 0
    for radix in radix_lsf:
        i, digit = divmod(i, radix)
        out = radix*out + digit
    assert i == 0
    return out


def cycle_counts(perm):
    seen = set()
    counts = Counter()
    for start in range(len(perm)):
        cursor = start
        length = 0
        while cursor not in seen:
            seen.add(cursor)
            cursor = perm[cursor]
            length += 1
        if length:
            assert cursor == start
            counts[length] += 1
    return counts


def verify_case(image, m, descriptor, start, end, radix, cycle_lengths, p1):
    length, pointer, count = unpack_from("<H6xIH", image, descriptor)
    assert length == m
    assert pointer == 0x20300140 + start - 0x1E0CA0
    assert end-start == count*2
    raw = unpack_from(f"<{count}H", image, start)
    assert all(offset % 8 == 0 and offset < 8*m for offset in raw)
    # Label both scalar words separately: this tests the actual +1 second-word stores.
    tags = [(i, lane) for i in range(m) for lane in (0, 1)]
    swaps = [(a >> 2, b >> 2) for a, b in zip(raw[::2], raw[1::2], strict=True)]
    original = tags.copy()
    for a, b in swaps:
        tags[a], tags[b] = tags[b], tags[a]
        tags[a+1], tags[b+1] = tags[b+1], tags[a+1]
    result = [reverse_digits(i, radix) for i in range(m)]
    assert tags == [(i, lane) for i in result for lane in (0, 1)]
    assert sorted(result) == list(range(m))
    assert (result[1], result[result[1]]) == p1
    assert cycle_counts(result) == cycle_lengths
    assert len(swaps) == m - sum(cycle_lengths.values())
    assert all(reverse_digits(v, radix[::-1]) == i for i, v in enumerate(result))
    for a, b in reversed(swaps):
        tags[a], tags[b] = tags[b], tags[a]
        tags[a+1], tags[b+1] = tags[b+1], tags[a+1]
    assert tags == original


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ofs = va-0x00540000+0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (p, ins.mnemonic, ins.op_str)
    for case in CASES:
        verify_case(image, *case)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor FFT permutation verification failed: {error}\n")
    print("ok: ordered complete-pair swaps, exact three mixed-radix maps and inverse direction")


if __name__ == "__main__":
    main()
