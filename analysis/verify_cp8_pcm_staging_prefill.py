#!/usr/bin/env python3
"""Check the ordinary CP8 PCM staging base and the independent clear and plane sizes."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack_into, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x00200B80 - 0x039888
BLOCKS = (
    (0x002061c2, 0x002061d2),
    (0x0020625e, 0x0020626c),
    (0x00206302, 0x0020630c),
    (0x002063d4, 0x002063e0),
    (0x002065b2, 0x002065ce),
    (0x0020660a, 0x00206616),
    (0x002066aa, 0x002066cc),
)

OPS = """
002061c2 mov r8, r1
002061c4 mov r6, r2
002061c6 movs r1, #0
002061c8 movs r2, #0x3c
002061ca mov r5, r3
002061cc mov r4, r0
002061ce bl #0x2b028c
0020625e movs r2, #1
00206260 ldr r3, [r4, #0x28]
00206262 add.w r6, r4, #0x4b
00206266 bic r6, r6, #0xf
0020626a strb r2, [r4]
00206302 ldr r3, [sp, #8]
00206304 ldr.w r2, [sb]
00206308 str r6, [r4, #0x38]
0020630a str r3, [r4, #0x30]
002063d4 ldr r3, [sp, #8]
002063d6 mvn r5, #2
002063da str r3, [r4, #0x30]
002063dc str r6, [r4, #0x38]
002063de b #0x206394
002065b2 ldrb r3, [r4]
002065b4 strh r0, [r4, #0x26]
002065b6 cmp r3, #1
002065b8 bne #0x206562
002065ba ldr r2, [r4, #0x14]
002065bc ldr.w sl, [r4, #0x38]
002065c0 rsb r2, r2, r2, lsl #4
002065c4 lsls r2, r2, #8
002065c6 movs r1, #0
002065c8 mov r0, sl
002065ca bl #0x2b028c
0020660a mov r0, r8
0020660c ldr r3, [r4, #0x28]
0020660e mov r1, sl
00206610 add r2, sp, #0x40
00206612 bl #0x205f08
002066aa ldr r2, [r4, #0x30]
002066ac ldr r3, [r4, #0x14]
002066ae cmp r3, #0
002066b0 beq.w #0x2067f0
002066b4 mov r0, sl
002066b6 movs r1, #0
002066b8 add.w lr, sp, #0x44
002066bc lsl.w ip, r2, #2
002066c0 adds r1, #1
002066c2 cmp r1, r3
002066c4 str r0, [lr], #4
002066c8 add r0, ip
002066ca bne #0x2066c0
"""



def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    actual = [f"{va:08x} {m} {o}".rstrip()
              for lo, hi in BLOCKS
              for va, _, m, o in md.disasm_lite(image[lo-BASE:hi-BASE], lo)]
    need(actual == OPS.strip().splitlines(), "exact constructor, fill and view instructions")


def setup_address(base):
    return (base+0x4b)&~15


def fixture(base, n, lanes):
    s = setup_address(base)
    clear = 3840*lanes
    end = s+clear
    fill = bytearray(b"\xa5")*(end+16)
    fill[base:base+60] = bytes(60)
    old = bytes(fill)
    pack_into("<I", fill, base+0x30, n)
    pack_into("<I", fill, base+0x38, s)
    pn, ps = (unpack_from("<I", fill, base+k)[0] for k in (0x30,0x38))
    need(ps == s and pn == n and ps >= base+60, "adjacent but separate local extents")
    fill[s:end] = bytes(clear)
    need(fill[:base] == old[:base] and fill[base+60:s] == old[base+60:s] and
         fill[end:] == old[end:] and not any(fill[s:end]), "exact prefill, outside sentinels unchanged")

    q = 4*pn
    short = bytes(4*n*lanes)+old[s+4*n*lanes:end]
    missed = sum(x!=y for x,y in zip(short,fill[s:end],strict=True))
    for j in range(lanes):
        seq = [1000+3*i if not j else -1000-7*i for i in range(n)]
        pack_into(f"<{n}i", fill, ps+j*q, *seq)
    need(unpack_from("<i", fill, s)[0] == 1000, "producer and packer use same base")
    wrong = 0
    if lanes == 2:
        good_view = unpack_from(f"<{n}i", fill, ps+q)
        wrong_view = unpack_from(f"<{n}i", fill, ps+3840)
        need(good_view == tuple(-1000-7*i for i in range(n)), "second dense view")
        wrong = sum(a!=b for a,b in zip(good_view,wrong_view,strict=True))
    return missed,wrong


def examples():
    for residue, expected in ((0,64),(4,60),(8,72),(12,68)):
        base = 32+residue
        need(setup_address(base)%16==0 and setup_address(base)-base==expected,
             "align-down address above the 60-byte wrapper")
        for (n, gap, wrong) in ((240,2880,240),(480,1920,480),(960,0,0)):
            need(fixture(base,n,1)==(gap,0), "single lane prefill and used extent")
            need(fixture(base,n,2)==(2*gap,wrong), "two-lane prefill and wrong pitch controls")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        examples()
    except (OSError,ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("Verified: CP8 output staging alignment, exact clears, and independent dense PCM stride")


if __name__ == "__main__":
    main()
