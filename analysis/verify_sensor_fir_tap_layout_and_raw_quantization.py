#!/usr/bin/env python3
"""Verify local Sensor tap readout, clamped layouts and the raw signed-32 conversion."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import from_bits, mul

OPS = """
4c3bb2 str.w r0, [r4, #0x128]
4c3bc4 mov.w r0, #0x1e00
4c3bc8 blx r1
4c3bca str r0, [r4, #0x5c]
4c3bd2 movs r2, #1
4c58c2 ldrb.w r0, [r4, #0x3c]
4c58c6 lsls r0, r0, #0x1e
4c58c8 beq #0x4c58d8
4c58d8 vldr s18, [pc, #0x1b0]
4c58dc movw r5, #0x308
4c58e0 movt r5, #0x2032
4c58e4 vmov.f32 s0, s18
4c58e8 mov r0, r5
4c58ea mov.w r1, #0x780
4c58ee bl #0x5411dc
4c58f4 ldr r0, [r6, #0x5c]!
4c58f8 vmov.f32 s0, s18
4c58fc mov.w r1, #0x780
4c5900 bl #0x5411dc
4c5904 ldrd r1, r0, [r6]
4c5908 bl #0x4c839c
4c590c ldr r0, [r6]
4c590e vldr s2, [pc, #0x180]
4c5912 vldr s0, [r0]
4c5916 add.w r0, r6, #0xcc
4c591a vcmp.f32 s0, s2
4c591e vmrs apsr_nzcv, fpscr
4c5922 bgt.w #0x4c5a98
4c5926 vldr s2, [pc, #0x16c]
4c592a vcmp.f32 s0, s2
4c592e vmrs apsr_nzcv, fpscr
4c5932 blt.w #0x4c5a98
4c5936 movw r8, #0x2108
4c593a vmov.f32 s0, #-1.000000e+00
4c593e add.w r1, r5, #0x60
4c5942 vmov.f32 s2, #1.000000e+00
4c5946 movs r2, #0
4c5948 mov.w r3, #0x26c
4c594c movt r8, #0x2032
4c5950 b #0x4c5976
4c5954 vstr s6, [r1, #0x60]
4c5958 adds r2, #0x14
4c595a ldr r5, [r0]
4c595c cmp.w r2, #0x280
4c5960 add r5, r3
4c5962 vstr s6, [r5]
4c5966 sub.w r3, r3, #0x14
4c596a ldr r5, [r1, #0x60]
4c596c add.w r1, r1, #0xf0
4c5970 str r5, [r7, #0x10]
4c5976 ldr r7, [r6]
4c597c add r7, r2
4c597e vldr s4, [r7]
4c5982 vcmp.f32 s4, s0
4c5986 vmrs apsr_nzcv, fpscr
4c598a blt #0x4c599e
4c598c vcmp.f32 s4, s2
4c5990 vmov.f32 s6, s2
4c5994 vmrs apsr_nzcv, fpscr
4c5998 it le
4c599a vmov.f32 s6, s4
4c599e vstr s6, [r1, #-0x60]
4c59a2 ldr r7, [r0]
4c59a4 add r7, r3
4c59a6 vstr s6, [r7, #0x10]
4c59b2 str.w r7, [r8, r2]
4c59da vstr s6, [r1, #-0x30]
4c59e2 vstr s6, [r7, #0xc]
4c59f2 str r5, [r7, #4]
4c5a18 vstr s6, [r1]
4c5a20 vstr s6, [r5, #8]
4c5a2a str r5, [r7, #8]
4c5a50 vstr s6, [r1, #0x30]
4c5a58 vstr s6, [r5, #4]
4c5a62 str r5, [r7, #0xc]
4c5ba8 mov r0, r4
4c5baa bl #0x4c65ec
4c5bae ldr r0, [r4, #0x5c]
4c5bb0 vldr s0, [pc, #0x350]
4c5bb4 movw r2, #0xbca8
4c5bba movt r2, #0x2031
4c5bbe adds r7, r0, r1
4c5bc0 vldr s2, [r7]
4c5bc4 adds r3, r2, r1
4c5bc6 vmul.f32 s2, s2, s0
4c5bca adds r1, #0x50
4c5bcc vcvt.s32.f32 s2, s2
4c5bd0 cmp.w r1, #0x280
4c5bd4 vstr s2, [r3, #8]
4c5d00 vcvt.s32.f32 s2, s2
4c5d04 vstr s2, [r3, #0x54]
4c5d08 bne.w #0x4c5bbe
4c83a6 ldr r7, [r0, #0x18]
4c83ac ldr r6, [r0, #0x1c]
4c83ae vmov.f32 s2, #1.000000e+00
4c83b4 vmov s0, r6
4c83b8 mov r8, r1
4c83ba vcvt.f32.s32 s0, s0
4c83be lsl.w sb, r6, #2
4c83c2 vdiv.f32 s16, s2, s0
4c83c6 movs r5, #0
4c83c8 ldr r0, [r4, #0x44]
4c83ca ldr.w r1, [r4, #0xa8]
4c83ce vmov.f32 s0, s16
4c83d2 add r0, r5
4c83d4 mov r2, r6
4c83d6 bl #0x542218
4c83da ldrd r0, r2, [r4, #0xa0]
4c83de ldr.w r1, [r4, #0xa8]
4c83e2 bl #0x4c9d34
4c83e6 ldr.w r0, [r4, #0xa4]
4c83ea add.w r1, r8, r5
4c83ee mov r2, r6
4c83f0 bl #0x5410c4
4c83f4 subs r7, #1
4c83f6 add r5, sb
4c83f8 bne #0x4c83c8
4c9d34 ldr r0, [r0, #4]
4c9d36 b.w #0x4ca130
5410c6 lsrs r4, r2, #2
5410d4 vldr s15, [ip, #-0x10]
5410d8 vstr s15, [r3, #-0x10]
54221a lsrs r4, r2, #2
542238 vmul.f32 s12, s0, s12
54223c vmul.f32 s13, s0, s13
542240 vmul.f32 s14, s0, s14
542244 vmul.f32 s15, s15, s0
542254 vstr s12, [r3, #-0x1c]
542258 vstr s13, [r3, #-0x18]
54225c vstr s14, [r3, #-0x14]
542260 vstr s15, [r3, #-0x20]
5411dc lsrs.w ip, r1, #2
5411e8 subs r2, #1
5411ea vstr s0, [r3, #-0x10]
5411ee vstr s0, [r3, #-0xc]
5411f2 vstr s0, [r3, #-8]
5411f6 vstr s0, [r3, #-4]
5411fa add.w r3, r3, #0x10
5411fe bne #0x5411e8
4c665c vldr s0, [pc, #0x20]
4c6660 add.w r0, r4, #0x1d4
4c6664 mov.w r1, #0x1e0
4c6668 bl #0x5411dc
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def layouts(raw, low, high, factor):
    if not low <= raw[0] <= high:
        return None
    clipped = [max(-1., min(1.,t)) for t in raw]
    spaced = [0.] * 1920
    spaced[::12] = clipped
    signed = [int(mul(t,factor)) for t in raw]
    return clipped, clipped[::-1], spaced, signed


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        if address < 0x00540000:
            return address - 0x004C0000 + 0x1E780C
        return address - 0x00540000 + 0x1C8EA0

    def insn(address):
        i = offset(address)
        item = next(cs.disasm(image[i:i+4], address, 1), None)
        require(item is not None, f"decode {address:#x}")
        return item

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = insn(int(p, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    def literal(site, off, expected):
        item = insn(site)
        op = item.operands[-1]
        require(op.mem.base == ARM_REG_PC and offset(((site+4) & ~3) + op.mem.disp) == off,
                f"literal location {site:#x}")
        value = unpack_from("<I", image, off)[0]
        require(value == expected, f"literal word {site:#x}")
        return from_bits(value)

    literal(0x4C58D8, 0x1ED298, 0)
    literal(0x4C665C, 0x1EDE8C, 0)
    high = literal(0x4C590E, 0x1ED29C, 0x3F666666)
    low = literal(0x4C5926, 0x1ED2A0, 0xBF666666)
    factor = literal(0x4C5BB0, 0x1ED710, 0x4AFFFE00)

    require(1920*4 == 0x1E00 and 480 == 3*160 and 1920 == 12*160,
            "clear sizes and spaced/history geometry")
    raw=[0.]*160
    raw[0],raw[1],raw[2],raw[-1] = .5,1.25,-1.25,.25
    accepted=layouts(raw,low,high,factor)
    require(accepted is not None, "only tap zero gates this example")
    forward, reverse, stride, signed = accepted
    require(forward[:3] == [.5,1.,-1.] and reverse[-3:] == [-1.,1.,.5]
            and reverse[0] == .25, "two contiguous views")
    require((stride[0],stride[12],stride[24],stride[1908]) == (.5,1.,-1.,.25)
            and all(value == 0 for i,value in enumerate(stride) if i % 12),
            "spaced positions with cleared holes")
    require(signed[:3] == [4194176,10485440,-10485440] and signed[-1] == 2097088,
            "raw signed words, not saturated copies")
    require(int(mul(forward[1],factor)) == 8388352, "clamped-source counterfactual")

    for raw_zero, ok in ((low,True), (high,True),
                         (from_bits(0x3F666667),False), (from_bits(0xBF666667),False)):
        raw[0] = raw_zero
        require((layouts(raw,low,high,factor) is not None) == ok, "inclusive finite tap-zero gate")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor FIR tap layout verification failed: {error}\n")
    print("ok: 320-word inverse staging, three tap layouts and untouched signed-32 source")


if __name__ == "__main__":
    main()
