#!/usr/bin/env python3
"""Verify the capsensor calibration adjustment helpers and their code tables."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

OPS = """
10f524 bl #0xc10ec5c
10f582 bl #0xc10eb98
10f5b0 ldr.w r0, [r8, #0x10]
10f5b4 bl #0xc10eb98
10f4cc ldr.w r0, [r8, #0x10]
10f4d0 bl #0xc10ec5c
10eb9a mov r4, r1
10eba0 add.w r6, r4, #0xc
10eba6 mov r0, r6
10eba8 strh.w r3, [sp, #4]
10ebac strh.w r3, [sp, #6]
10ebb0 bl #0xc09fa14
10ebb8 lsls r1, r5, #0x15
10ebba bpl #0xc10ec10
10ebbc ubfx r5, r5, #0, #0xa
10ebc6 bl #0xc10e988
10ebca ldr r7, [pc, #0x88]
10ebcc add.w r4, r4, r4, lsl #1
10ebd0 uxth r0, r0
10ebd2 add.w r3, r7, r4, lsl #4
10ebd6 cmp r0, #0xb
10ebd8 ldrh r1, [r3, #0x10]
10ebda itet hi
10ebdc subs r0, #0xb
10ebde movs r0, #1
10ebe2 cmp r1, r5
10ebe4 beq #0xc10ebf6
10ebe6 blo #0xc10ec02
10ebe8 mov.w r1, #0x400
10ebee bl #0xc09fad4
10ebf6 adds r4, #2
10ebf8 lsls r4, r4, #4
10ebfa ldrh r1, [r7, r4]
10ebfc cbz r1, #0xc10ec22
10ebfe cmp r1, r5
10ec00 bhs #0xc10ebe8
10ec04 orr r1, r1, #0x400
10ec08 bl #0xc09fad4
10ec10 uxth r0, r4
10ec16 adds r0, #0x14
10ec18 bl #0xc09fa14
10ec1c ldrh.w r5, [sp, #6]
10ec20 b #0xc10ebc4
10ec22 bl #0xc10e9d8
10ec26 lsls r2, r5, #0x16
10ec28 uxth r1, r0
10ec2a bpl #0xc10ec44
10ec2c lsls r3, r0, #0x16
10ec2e bmi #0xc10ec44
10ec32 bl #0xc10e09c
10ec36 vldr s15, [pc, #0x20]
10ec3a vsub.f32 s0, s0, s15
10ec3e bl #0xc10e0f0
10ec44 strh r1, [r7, r4]
10ec48 orr r1, r1, #0x400
10ec4c bl #0xc09fad4
10ec5e mov r4, r1
10ec64 add.w r6, r4, #0xc
10ec6a mov r0, r6
10ec6c strh.w r3, [sp, #4]
10ec70 strh.w r3, [sp, #6]
10ec74 bl #0xc09fa14
10ec7c lsls r1, r5, #0x15
10ec7e bpl #0xc10ecd6
10ec80 ubfx r5, r5, #0, #0xa
10ec8a bl #0xc10e988
10ec8e ldr r7, [pc, #0x8c]
10ec90 add.w r4, r4, r4, lsl #1
10ec94 uxth r0, r0
10ec96 add.w r3, r7, r4, lsl #4
10ec9a cmp.w r0, #0x1fc
10ec9e ldrh r1, [r3, #0x10]
10eca0 itet ls
10eca2 adds r0, #0xb
10eca4 movw r0, #0x207
10ecaa cmp r1, r5
10ecac beq #0xc10ecbe
10ecae bhi #0xc10ecc8
10ecb0 mov.w r1, #0x400
10ecb6 bl #0xc09fad4
10ecbe lsls r4, r4, #4
10ecc0 ldrh r1, [r7, r4]
10ecc2 cbz r1, #0xc10ece8
10ecc4 cmp r1, r5
10ecc6 bls #0xc10ecb0
10ecca orr r1, r1, #0x400
10ecce bl #0xc09fad4
10ecd6 uxth r0, r4
10ecdc adds r0, #0x14
10ecde bl #0xc09fa14
10ece2 ldrh.w r5, [sp, #6]
10ece6 b #0xc10ec88
10ece8 bl #0xc10e9d8
10ecec lsls r2, r5, #0x16
10ecee uxth r1, r0
10ecf0 bmi #0xc10ed0a
10ecf2 lsls r3, r0, #0x16
10ecf4 bpl #0xc10ed0a
10ecf8 bl #0xc10e09c
10ecfc vldr s15, [pc, #0x20]
10ed00 vadd.f32 s0, s0, s15
10ed04 bl #0xc10e0f0
10ed0a strh r1, [r7, r4]
10ed0e orr r1, r1, #0x400
10ed12 bl #0xc09fad4
10e99a ldr r5, [pc, #0x38]
10e9ae lsl.w r3, r8, ip
10e9b2 tst r3, r6
10e9b4 it ne
10e9b6 ldr.w r3, [lr]
10e9ba add.w ip, ip, #1
10e9be it ne
10e9c0 adds r7, r7, r3
10e9c2 cmp.w ip, #0xa
10e9c6 add.w lr, lr, #4
10e9ca bne #0xc10e9ae
10e9e2 mov.w ip, #9
10e9ec ldr.w sb, [pc, #0x3c]
10ea0a ldr r3, [lr, #-0x4]!
10ea0e lsl.w r2, r8, ip
10ea12 cmp r3, r4
10ea14 itt ls
10ea16 subs r4, r4, r3
10ea18 orrs r6, r2
10ea1c add.w ip, ip, #-1
10ea20 bne #0xc10ea0a
10e0fa mov.w ip, #9
10e104 ldr r5, [pc, #0x3c]
10e11a vldmdb lr!, {s15}
10e11e vcmpe.f32 s15, s0
10e122 vmrs apsr_nzcv, fpscr
10e126 lsl.w r3, r8, ip
10e12a itt ls
10e12c vsub.f32 s0, s0, s15
10e130 orrs r6, r3
10e134 add.w ip, ip, #-1
10e138 bne #0xc10e11a
"""


def check(value, label):
    if not value:
        raise ValueError(f"Evidence mismatch: {label}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        suffix, op, args = line.split(maxsplit=2)
        addr = 0x0C000000 + int(suffix, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p+4], addr, count=1), None)
        check(ins is not None and (ins.mnemonic, ins.op_str) == (op, args), line)
    weights = unpack_from("<10I", data, 0x207494)
    check(weights == (1, 2, 4, 8, 8, 16, 32, 64, 128, 256), "integer code weights")
    for pos, words in (
        (0x0F69D4, (0x2C21F494,)),
        (0x0F6A2C, (0x2C21F494,)),
        (0x0F6144, (0x2C21F46C,)),
        (0x0F6C54, (0x20102F78, 0x3FC51EB8)),
        (0x0F6D1C, (0x20102F78, 0x3FC51EB8)),
    ):
        check(unpack_from(f"<{len(words)}I", data, pos) == words, f"literal pool {pos:#x}")

    def greedy(parts, x, rounding):
        out = 0
        for bit in reversed(range(10)):
            if parts[bit] <= x:
                x = rounding(x-parts[bit])
                out |= 1 << bit
        return out

    def choose(up, current, ref, cache):
        in_direction = (lambda code: code > current) if up else (lambda code: code < current)
        if ref != current:
            return (ref if in_direction(ref) else 0) | 0x400, cache
        if cache:
            return (cache if in_direction(cache) else 0) | 0x400, cache
        rank = sum(w for i,w in enumerate(weights) if current & (1 << i))
        moved = min(rank + 11, 519) if up else max(rank - 11, 1)
        candidate = greedy(weights, moved, int)
        old_high, new_high = bool(current & 0x200), bool(candidate & 0x200)
        if old_high != new_high and new_high == up:
            fparts = unpack_from("<10f", data, 0x20746C)
            total = 0.0
            for i, weight in enumerate(fparts):
                if current & (1 << i):
                    total = f32(total + weight)
            offset = unpack_from("<f", data, 0x0F6C58)[0]
            candidate = greedy(fparts, f32(total + (offset if up else -offset)), f32)
        return candidate | 0x400, candidate

    for args, result in (
        ((False, 0x200, 0x200, 0), (0x544, 0x144)),
        ((True, 0x1FF, 0x1FF, 0), (0x6C2, 0x2C2)),
        ((False, 0x20, 0x20, 0), (0x405, 0x005)),
        ((True, 0x20, 0x20, 0), (0x433, 0x033)),
        ((False, 0x1, 0x1, 0), (0x401, 0x001)),
        ((True, 0x3FF, 0x3FF, 0), (0x7FF, 0x3FF)),
        ((False, 0x20, 0x40, 0), (0x400, 0)),
        ((True, 0x20, 0x40, 0), (0x440, 0)),
        ((False, 0x20, 0x20, 0x10), (0x410, 0x10)),
        ((True, 0x20, 0x20, 0x10), (0x400, 0x10)),
    ):
        check(choose(*args) == result, f"adjustment oracle {args}")
    print("Capsensor adjustment branches, greedy codes and 68 data bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
