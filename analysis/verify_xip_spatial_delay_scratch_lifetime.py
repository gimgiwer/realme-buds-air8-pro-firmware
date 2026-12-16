#!/usr/bin/env python3
"""Verify local spatial scratch allocation, two caller argument sets and release."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_xip_spatial_transition_clears import verify as verify_clears

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000

OPS = """
c0ddf14 mul r4, r1, r4
c0ddf1c movs r2, #4
c0ddf1e mov r1, r4
c0ddf22 bl #0xc1a3594
c0ddf2a mov r2, r4
c0ddf2c movs r1, #0
c0ddf2e bl #0xc1b5ce0
c0ddf3e mov r0, r5
c0defe8 movs r2, #0x60
c0defea bl #0xc1b5710
c0df282 str r3, [r4, #0x70]
c0df2e6 movs r1, #6
c0df2ec movs r0, #4
c0df2ee bl #0xc0ddf10
c0df2f2 mov r3, r0
c0df2f4 movs r1, #6
c0df2f6 str.w r3, [r4, #0xb8]
c0df2fa movs r0, #4
c0df2fc bl #0xc0ddf10
c0df300 mov r3, r0
c0df304 str.w r3, [r4, #0xc0]
c0df37c mov.w r1, #0x468
c0df384 movs r0, #4
c0df386 bl #0xc0ddf10
c0df38a mov r3, r0
c0df38c mov.w r1, #0x468
c0df390 str.w r3, [r4, #0x17c]
c0df394 movs r0, #4
c0df396 bl #0xc0ddf10
c0df39a mov r3, r0
c0df39c mov.w r1, #0x468
c0df3a0 str.w r3, [r4, #0x180]
c0df3a4 movs r0, #4
c0df3a6 bl #0xc0ddf10
c0df3aa ldr r3, [r4, #0x70]
c0df3ac str.w r0, [r4, #0x184]
c0df3b0 cmp r3, #1
c0df3b2 beq #0xc0df41c
c0df3b6 bl #0xc0e06e8
c0df3c4 bl #0xc0defe4
c0df3da cmp r5, #1
c0df3de beq.w #0xc0df280
c0df3e8 movs r3, #1
c0df3ea str r3, [r0, #0x70]
c0df426 movs r1, #6
c0df42c movs r0, #4
c0df42e bl #0xc0ddf10
c0df432 mov r3, r0
c0df436 str.w r3, [r4, #0xbc]
c0df43c bl #0xc0ddf10
c0df442 str.w r0, [r4, #0xc4]
c0df466 mov.w r1, #0x468
c0df46e movs r0, #4
c0df470 bl #0xc0ddf10
c0df474 mov r3, r0
c0df476 mov.w r1, #0x468
c0df47a str.w r3, [r4, #0x1e8]
c0df47e movs r0, #4
c0df480 bl #0xc0ddf10
c0df484 mov r3, r0
c0df486 mov.w r1, #0x468
c0df48a movs r0, #4
c0df48c str.w r3, [r4, #0x1ec]
c0df490 bl #0xc0ddf10
c0df494 str.w r0, [r4, #0x1f0]
c0df498 b #0xc0df3b4
c0df550 ldr r3, [r4, #0x70]
c0df552 cbnz r3, #0xc0df58a
c0df556 bl #0xc0e08e4
c0df602 bl #0xc0e08e4
c0df800 mov.w sl, #0x80
c0df872 lsl.w fp, sb, #9
c0df880 strd sl, r3, [sp, #4]
c0df884 ldr.w r2, [r4, #0x184]
c0df888 ldr.w r3, [r4, #0x80]
c0df88c str r2, [sp, #0x28]
c0df88e ldr.w r2, [r4, #0x180]
c0df892 add r3, fp
c0df894 str r2, [sp, #0x24]
c0df896 ldr.w r2, [r4, #0x17c]
c0df89a str r2, [sp, #0x20]
c0df89c ldr.w r2, [r4, #0xb8]
c0df8a0 str r2, [sp]
c0df8a2 ldrd r1, r2, [r4, #0xa8]
c0df8a6 bl #0xc0e03e0
c0df8aa ldr r3, [r4, #0x70]
c0df8ae bne.w #0xc0dfcd8
c0dfcee str.w sl, [sp, #4]
c0dfcf2 ldr.w r2, [r4, #0x1f0]
c0dfcf6 ldr.w r3, [r4, #0x84]
c0dfcfa str r2, [sp, #0x28]
c0dfcfc ldr.w r2, [r4, #0x1ec]
c0dfd00 add r3, fp
c0dfd02 str r2, [sp, #0x24]
c0dfd04 ldr.w r2, [r4, #0x1e8]
c0dfd0a str r2, [sp, #0x20]
c0dfd0c ldr.w r2, [r4, #0xbc]
c0dfd14 str r2, [sp]
c0dfd3a ldrd r2, r1, [r4, #0xa8]
c0dfd3e bl #0xc0e03e0
c0e03e0 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
c0e03e4 sub sp, #0xc
c0e03e8 ldr r3, [sp, #0x34]
c0e03f6 ldr.w sl, [sp, #0x58]
c0e0408 ldrd r5, lr, [sp, #0x50]
c0e0448 ldr.w sb, [sp, #0x30]
c0e0450 vldr s13, [sb]
c0e0454 vldr s9, [sb, #4]
c0e0458 vldr s14, [sb, #8]
c0e045c vldr s10, [sb, #0xc]
c0e04ae vstr s13, [sb, #4]
c0e04b2 vstr s12, [sb]
c0e04b6 vstr s15, [sb, #8]
c0e04ba vstr s14, [sb, #0xc]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    decoded = {}
    for lo, hi in (
        (0x0C0DDF10, 0x0C0DDF44),
        (0x0C0DEFE4, 0x0C0DEFEE),
        (0x0C0DF258, 0x0C0DF49A),
        (0x0C0DF4B0, 0x0C0DF60E),
        (0x0C0DF7C6, 0x0C0DF80E),
        (0x0C0DF850, 0x0C0DF8B2),
        (0x0C0DFCD8, 0x0C0DFD42),
        (0x0C0E03E0, 0x0C0E04BE),
    ):
        for i in cs.disasm(image[lo-XIP:hi-XIP], lo):
            decoded[i.address] = f"{i.mnemonic} {i.op_str}"

    def expect(p, row):
        require(decoded.get(p) == row, f"{p:#x}: {row}")

    for line in OPS.strip().splitlines():
        p, row = line.split(maxsplit=1)
        expect(int(p, 16), row)
    for base, slots in (
        (0x0C0DF538, (0x17C, 0x180, 0x184)),
        (0x0C0DF5E8, (0x1E8, 0x1EC, 0x1F0)),
    ):
        for j, slot in enumerate(slots):
            p = base + j * 8
            expect(p, f"ldr.w r0, [r4, #{slot:#x}]")
            expect(p+4, "bl #0xc0ddf00")
    expect(0x0C0DF4F8, "ldr.w r0, [r4, #0xb8]")
    expect(0x0C0DF5A8, "ldr.w r0, [r4, #0xbc]")
    expect(0x0C0DF4FC, "bl #0xc0ddf00")
    expect(0x0C0DF5AC, "bl #0xc0ddf00")

    n, capacity, state_words = 128, 0x468, 6
    prefixes = unpack_from("<3i", image, 0x23DC34)
    require(prefixes == (115, 215, 215), "stock prefix lengths")
    require(tuple(n+k for k in prefixes) == (243, 343, 343), "exclusive checked block extent")
    per_set = 3 * capacity * 4
    require((capacity * 4, per_set, per_set * 2, state_words * 4) == (4512, 13536, 27072, 24),
            "scratch and separate state request sizes")
    verify_clears(image)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Spatial delay scratch verification failed: {error}\n")
    print("ok: spatial delay scratch, two separate caller sets and release order")


if __name__ == "__main__":
    main()
