#!/usr/bin/env python3
"""Check ordinary CP8 post-core PCM staging, packing and byte footprints."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
OPS = """
00206276 ldr r1, [r4, #8]
0020627a cmp r1, #0x20
0020627c it eq
0020627e movs r1, #0x18
00206282 ldr r0, [r4, #0x14]
00206284 bl #0x205df4
0020652c ldr r7, [sp, #0x80]
0020653c mov r5, r1
0020654a mov r6, r0
0020654c cbnz r0, #0x20657e
00206564 str r4, [r7]
00206576 mov r0, r6
002065bc ldr.w sl, [r4, #0x38]
0020660e mov r1, sl
00206612 bl #0x205f08
002066aa ldr r2, [r4, #0x30]
002066ac ldr r3, [r4, #0x14]
002066b4 mov r0, sl
002066b6 movs r1, #0
002066b8 add.w lr, sp, #0x44
002066bc lsl.w ip, r2, #2
002066c0 adds r1, #1
002066c2 cmp r1, r3
002066c4 str r0, [lr], #4
002066c8 add r0, ip
002066ca bne #0x2066c0
002066cc ldr r0, [r4, #8]
002066ce cmp r0, #0x10
002066d0 beq.w #0x206b58
002066d4 cmp r0, #0x20
002066d6 beq.w #0x206b1a
002066da ldrd lr, r0, [sp, #0x44]
002066de ldrb r3, [r4, #0x1c]
002066e0 str r0, [sp, #0x24]
002066e2 and r0, r2, #3
002066e6 str r0, [sp, #0x20]
002066e8 bic ip, r2, #3
002066ec cmp r3, #0
002066ee beq.w #0x20680c
002066f2 cmp r1, #2
002066f4 bne.w #0x20680c
00206702 add.w r0, lr, #0x10
00206706 add.w r1, r3, #0x10
0020670a add.w r3, r5, #0x20
0020670e ldr r2, [r0, #-0x10]
00206712 adds r6, #4
00206714 str r2, [r3, #-0x20]
00206718 ldr r2, [r1, #-0x10]
0020671e str r2, [r3, #-0x1c]
00206722 ldr r2, [r0, #-0xc]
00206726 add.w r1, r1, #0x10
0020672a str r2, [r3, #-0x18]
0020672e ldr r2, [r1, #-0x1c]
00206732 add.w r0, r0, #0x10
00206736 str r2, [r3, #-0x14]
0020673a ldr r2, [r0, #-0x18]
0020673e add.w r3, r3, #0x20
00206742 str r2, [r3, #-0x30]
00206746 ldr r2, [r1, #-0x18]
0020674a str r2, [r3, #-0x2c]
0020674e ldr r2, [r0, #-0x14]
00206752 str r2, [r3, #-0x28]
00206756 ldr r2, [r1, #-0x14]
0020675a str r2, [r3, #-0x24]
0020675e bgt #0x20670e
0020676c add.w lr, lr, r3, lsl #4
00206770 add.w r5, r5, r3, lsl #5
00206774 add.w r3, r1, r3, lsl #4
0020677a ldr r1, [sp, #0x20]
00206788 str r3, [r5]
0020678e str r3, [r5, #4]
0020679a str r3, [r5, #8]
0020679e str r3, [r5, #0xc]
002067a8 str r3, [r5, #0x10]
002067ac str r3, [r5, #0x14]
00206854 vldr d6, [r1, #-0x10]
00206858 vldr d7, [r1, #-8]
00206868 vstr d6, [r3, #-0x20]
0020686c vstr d7, [r3, #-0x18]
00206870 bhi #0x206854
00206876 add.w lr, lr, sl, lsl #4
0020687a add.w r5, r5, sl, lsl #4
0020687e ldr r1, [sp, #0x20]
00206888 str r3, [r5]
00206892 str r3, [r5, #4]
00206894 itt eq
0020689a str r3, [r5, #8]
0020689e add.w r5, r5, r3, lsl #2
002068a2 ldr r3, [r4, #0x14]
002068a4 cmp r3, #2
002068a6 beq.w #0x206a50
002068aa mul r3, r2, r3
002068ae lsls r4, r3, #2
002068ca mov r6, sb
002068cc b #0x206564
00206a8a vldr d7, [r3, #-0x10]
00206a8e ldrd sl, fp, [r3, #-0x8]
00206a9e vstr d7, [r1, #-0x20]
00206aa2 strd sl, fp, [r1, #-0x18]
00206ab4 add.w r5, r5, lr, lsl #4
00206ac4 str r3, [r5]
00206acc str r3, [r5, #4]
00206ace itt eq
00206ad2 str r3, [r5, #8]
00206ad4 ldr r3, [r4, #0x14]
00206ad6 b #0x2068aa
00206ae4 ldr r2, [r3, #-0x10]
00206aea str r2, [r1, #-0x10]
00206af4 str r2, [r1, #-0xc]
00206b00 str r2, [r1, #-0x18]
00206b0c str r2, [r1, #-0x14]
00206b1a ldrb r0, [r4, #0x1c]
00206b1c cbz r0, #0x206b22
00206b1e cmp r1, #2
00206b20 beq #0x206c0c
00206b36 ldr r3, [sl, #4]!
00206b3c lsls r3, r3, #8
00206b40 str r3, [r0], #4
00206b44 bne #0x206b36
00206b48 add r5, ip
00206b50 add.w r6, r6, #4
00206b54 bhi #0x206b28
00206b58 ldrb r0, [r4, #0x1c]
00206b5a cbz r0, #0x206b60
00206b5c cmp r1, #2
00206b5e beq #0x206c40
00206b64 lsl.w lr, r2, #1
00206b76 ldr r1, [r3, #4]!
00206b7a strh r1, [r5], #2
00206b80 bne #0x206b76
00206b88 add.w ip, ip, #4
00206b8c bhi #0x206b68
00206b8e mul r3, r2, r3
00206b92 lsls r4, r3, #1
00206c12 ldr r0, [sp, #0x44]
00206c14 ldr r1, [sp, #0x48]
00206c1a add.w ip, r5, #4
00206c1e ldr r3, [r0, #4]!
00206c22 lsls r3, r3, #8
00206c24 str.w r3, [r5, r6, lsl #3]
00206c28 ldr r3, [r1, #4]!
00206c2c lsls r3, r3, #8
00206c2e str.w r3, [ip, r6, lsl #3]
00206c32 adds r6, #1
00206c34 cmp r2, r6
00206c36 bne #0x206c1e
00206c44 ldr r1, [sp, #0x44]
00206c46 ldr r3, [sp, #0x48]
00206c4c add.w ip, r5, #2
00206c50 ldr r0, [r1, #4]!
00206c54 strh.w r0, [r5, r6, lsl #2]
00206c58 ldr r0, [r3, #4]!
00206c5c strh.w r0, [ip, r6, lsl #2]
00206c60 adds r6, #1
00206c62 cmp r2, r6
00206c64 bne #0x206c50
00206c7a str r3, [r0, #-0x10]
00206c84 str r3, [r0, #-0xc]
00206c90 str r3, [r0, #-0x18]
00206c9c str r3, [r0, #-0x14]
"""

A = (-0x800000, -32769, -32768, -1, 0, 32767, 0x7FFFFF)
B = (0x123456, 32768, 257, -258, 1, -2, 0x654321)
DIGESTS = {
    (16, False): "b11542afa4f1a13dc9512ef73eaaa00895a56453f9930bdc3871b67186a547ca",
    (16, True): "348ad0b9c90bbb66faceacbc4d0e2abd0baad1ae2fc5877528843ec52351a62d",
    (24, False): "cf25118ca3037a596a7b3a603f1c1e05d2e09275a4bcf65aa6d799341e8b5ca7",
    (24, True): "840d94d48926112360acff905a7eb00c52a97ee83289ee2fb855a57783703166",
    (32, False): "0576710bfef6658c376d0c64cd7564e6d563858d89b45628c24977292204f8b2",
    (32, True): "24d124ac0b49a9dee12e1552e576ae6258a1220acb9d1fd055fe509502dd2de7",
}


def require(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def verify_static(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, expected = line.split(" ", 1)
        pc = int(p, 16)
        off = pc - VIEW
        require(0x039888 <= off < 0x042168, f"slot-8 address {p}")
        z = next(md.disasm(data[off:off + 4], pc, count=1), None)
        require(z and f"{z.mnemonic} {z.op_str}" == expected, f"instruction {p}")


def pack_model(words, n, lanes, width, flag):
    """Integer reconstruction for a separate, valid destination; no device work."""
    require(len(words) == n * lanes and lanes in (1, 2) and n > 0, "host fixture geometry")
    s = 2 if width == 16 else 4
    shifted = 8 if width == 32 else 0
    pair = flag != 0 and lanes == 2
    o = bytearray(s * lanes * n)
    q = n & ~3 if width not in (16, 32) else 0
    blocks = [range(i, i + 4) for i in range(0, q, 4)]
    blocks.append(range(q, n))
    for j in range(lanes):
        for run in blocks:
            for i in run:
                src = j * n + i
                dest = (lanes * i + j if pair else src) * s
                o[dest:dest + s] = ((words[src] << shifted) & ((1 << (8 * s)) - 1)).to_bytes(s, "little")
    return bytes(o)


def verify_host():
    for (width, pair), expected in DIGESTS.items():
        out = pack_model(A + B, 7, 2, width, pair)
        require(sha256(out).hexdigest() == expected, f"whole synthetic layout {width}/{pair}")
    for n in (1, 2, 3, 4, 7, 12):
        aa, bb = tuple(A[i % 7] for i in range(n)), tuple(B[i % 7] for i in range(n))
        for width in (16, 24, 32):
            fmt = "H" if width == 16 else "I"
            size = 2 if width == 16 else 4
            if width == 16:
                a, b = [v % 65536 for v in aa], [v % 65536 for v in bb]
            elif width == 32:
                a, b = [v * 256 % 2**32 for v in aa], [v * 256 % 2**32 for v in bb]
            else:
                a, b = [v % 2**32 for v in aa], [v % 2**32 for v in bb]
            for f in (0, 3):
                single = pack_model(aa, n, 1, width, f)
                output = pack_model(aa + bb, n, 2, width, f)
                require(single == pack(f"<{n}{fmt}", *a) and len(output) == 2 * n * size,
                        f"mono and footprint {width}/{n}")
                flat = [v for p in zip(a, b, strict=True) for v in p] if f else a + b
                require(output == pack(f"<{2*n}{fmt}", *flat), f"lane order {width}/{f}/{n}")
    print("Verified three CP8 word encodings, planar/interleaved stores and six host output hashes.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify_static(parser.parse_args().unpacked.read_bytes())
        verify_host()
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
