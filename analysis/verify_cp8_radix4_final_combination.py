#!/usr/bin/env python3
"""Verify the two ordinary CP8 radix-4 merges for R=240."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x039888, 0x042168, 0x00200B80
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
OPS = """
002016ae mov sb, r1
002016b0 strd r0, r1, [r8]
00201984 ldr r3, [sp, #0x78]
00201986 cmp r3, #4
00201988 beq.w #0x2023d0
00201f72 ldr r3, [sp, #0x28]
00201f74 cmp r3, #3
00201f76 bne.w #0x20197c
002021dc ldr r3, [sp, #0x74]
002021de adds r3, #1
002021e0 str r3, [sp, #0x74]
002021e2 movs r3, #0
002021e4 str r3, [sp, #0x28]
002021e6 ldr r3, [sp, #0x74]
002021e8 cmp r3, #4
002021ea bne.w #0x201984
002021ee mvn r0, #0x3f
002021f2 mvn r4, #0x3b
002021f6 ldr r3, [sp, #0xc]
002021f8 ldr r2, [sp]
002021fa ldr.w r3, [r3, #0x108]
002021fe add.w r8, r2, #0x3c0
00202202 add.w r2, r2, #0x438
00202206 add.w r1, r3, #0x60
0020220a add.w sb, r3, #0x20
0020220e str r2, [sp, #0x2c]
00202210 subs r2, r0, r3
00202212 subs r3, r4, r3
00202214 str r1, [sp, #8]
00202216 str r2, [sp, #0x34]
00202218 str r3, [sp, #0x38]
0020221a b #0x20224e
00202220 subs r1, r2, r0
00202222 add r0, r2
00202224 adds r2, r3, r7
00202226 subs r3, r7, r3
00202228 str.w r1, [r8, #0x70]
0020222c str.w r0, [r8, #0x160]
00202230 str.w r2, [r8, #0x74]
00202234 str.w r3, [r8, #0x164]
00202238 ldr r3, [sp, #8]
0020223a add.w r8, r8, #8
0020223e adds r3, #0x60
00202240 str r3, [sp, #8]
00202242 ldr r3, [sp, #0x2c]
00202244 add.w sb, sb, #0x20
00202248 cmp r8, r3
0020224a beq.w #0x2025a8
0020224e ldr r2, [r8, #-0x8]
00202252 ldr.w r5, [r8, #0x164]
00202256 asr.w ip, r2, #2
0020225a ldr r7, [r8, #-0x4]
0020225e ldr.w r0, [r8, #0xe8]
00202262 ldr.w r2, [r8, #0xec]
00202266 ldr.w r6, [r8, #0x70]
0020226a ldr.w r4, [r8, #0x74]
0020226e ldr.w r3, [r8, #0x160]
00202272 asrs r1, r5, #2
00202274 asrs r7, r7, #2
00202276 asrs r0, r0, #2
00202278 asrs r2, r2, #2
0020227a asrs r6, r6, #2
0020227c asrs r4, r4, #2
0020227e asrs r3, r3, #2
00202280 str ip, [r8, #-0x8]
00202284 str r7, [r8, #-0x4]
00202288 str.w r0, [r8, #0xe8]
0020228c str.w r2, [r8, #0xec]
00202290 str.w r6, [r8, #0x70]
00202294 str.w r4, [r8, #0x74]
00202298 str.w r3, [r8, #0x160]
0020229c str.w r1, [r8, #0x164]
002022a0 ldr r5, [sb, #-0x1c]
002022a4 str r3, [sp, #0x14]
002022a6 mov lr, r5
002022a8 ldr r3, [sp, #0x38]
002022aa str r1, [sp, #0x10]
002022ac ldr.w r1, [r3, sb, lsl #1]
002022b0 ldr r3, [sp, #0x34]
002022b2 str r1, [sp, #0x20]
002022b4 ldr r1, [sp, #8]
002022b6 ldr.w r3, [r3, sb, lsl #1]
002022ba ldr r5, [r1, #-0x5c]
002022be ldr fp, [sb, #-0x20]
002022c2 str r5, [sp, #0x18]
002022c4 mov r5, lr
002022c6 smull lr, sl, lr, r6
002022ca ldr r1, [r1, #-0x60]
002022ce smlal lr, sl, r4, fp
002022d2 str r1, [sp, #0x1c]
002022d4 smull fp, r6, fp, r6
002022d8 smull r1, r4, r5, r4
002022dc subs.w r1, fp, r1
002022e0 sbc.w r4, r6, r4
002022e4 adds.w r1, r1, #0x40000000
002022e8 adc r4, r4, #0
002022ec adds.w lr, lr, #0x40000000
002022f0 adc sl, sl, #0
002022f4 lsr.w r5, lr, #0x1f
002022f8 lsrs r1, r1, #0x1f
002022fa orr.w r1, r1, r4, lsl #1
002022fe orr.w r4, r5, sl, lsl #1
00202302 str r4, [sp, #0x24]
00202304 str r1, [sp, #4]
00202306 ldr r1, [sp, #0x20]
00202308 ldr r5, [sp, #0x18]
0020230a smull r6, lr, r1, r0
0020230e smull r0, sl, r3, r0
00202312 smlal r6, lr, r2, r3
00202316 smull r2, fp, r1, r2
0020231a subs r2, r0, r2
0020231c sbc.w sl, sl, fp
00202320 adds.w r2, r2, #0x40000000
00202324 adc sl, sl, #0
00202328 adds.w r0, r6, #0x40000000
0020232c adc lr, lr, #0
00202330 ldr r3, [sp, #0x14]
00202332 lsrs r2, r2, #0x1f
00202334 lsrs r0, r0, #0x1f
00202336 orr.w r2, r2, sl, lsl #1
0020233a orr.w r0, r0, lr, lsl #1
0020233e add.w r6, r2, ip
00202342 sub.w r2, ip, r2
00202346 add.w ip, r0, r7
0020234a subs r7, r7, r0
0020234c smull r0, lr, r5, r3
00202350 ldr r1, [sp, #0x10]
00202352 ldr r3, [sp, #0x1c]
00202354 ldr r4, [sp, #0x14]
00202356 smlal r0, lr, r1, r3
0020235a smull fp, r5, r5, r1
0020235e smull r3, sl, r3, r4
00202362 subs.w r3, r3, fp
00202366 sbc.w r5, sl, r5
0020236a adds.w r3, r3, #0x40000000
0020236e ldr r1, [sp, #4]
00202370 adc r5, r5, #0
00202374 lsrs r3, r3, #0x1f
00202376 adds.w r0, r0, #0x40000000
0020237a ldr r4, [sp, #0x24]
0020237c orr.w r3, r3, r5, lsl #1
00202380 adc lr, lr, #0
00202384 lsrs r0, r0, #0x1f
00202386 adds r5, r3, r1
00202388 orr.w r0, r0, lr, lsl #1
0020238c subs r3, r1, r3
0020238e adds r1, r0, r4
00202390 subs r0, r4, r0
00202392 subs r4, r6, r5
00202394 str.w r4, [r8, #0xe8]
00202398 sub.w r4, ip, r1
0020239c add r1, ip
0020239e add r5, r6
002023a0 str r1, [r8, #-0x4]
002023a4 ldr r1, [sp, #0xc]
002023a6 str r5, [r8, #-0x8]
002023aa str.w r4, [r8, #0xec]
002023ae ldr r5, [r1, #4]
002023b0 cmp r5, #0
002023b2 bne.w #0x202220
002023b6 adds r1, r0, r2
002023b8 subs r0, r2, r0
002023ba subs r2, r7, r3
002023bc add r3, r7
002023be str.w r1, [r8, #0x70]
002023c2 str.w r0, [r8, #0x160]
002023c6 str.w r2, [r8, #0x74]
002023ca str.w r3, [r8, #0x164]
002023ce b #0x202238
002023d0 mvn r2, #0xf
002023d4 mvn r1, #0xb
002023d8 ldr r3, [sp, #0xc]
002023da ldr r0, [sp]
002023dc ldr.w r3, [r3, #0x108]
002023e0 sub.w r8, r0, #0x1e0
002023e4 subs r2, r2, r3
002023e6 add.w r0, r3, #0x18
002023ea add.w sb, r3, #8
002023ee subs r3, r1, r3
002023f0 str r0, [sp, #8]
002023f2 str r2, [sp, #0x2c]
002023f4 str r3, [sp, #0x34]
002023f6 b #0x202426
002023f8 subs r1, r2, r0
002023fa add r0, r2
002023fc adds r2, r3, r7
002023fe subs r3, r7, r3
00202400 str.w r1, [r8, #0x1d8]
00202404 str.w r0, [r8, #0x598]
00202408 str.w r2, [r8, #0x1dc]
0020240c str.w r3, [r8, #0x59c]
00202410 ldr r3, [sp, #8]
00202412 add.w r8, r8, #8
00202416 adds r3, #0x18
00202418 str r3, [sp, #8]
0020241a ldr r3, [sp]
0020241c add.w sb, sb, #8
00202420 cmp r8, r3
00202422 beq.w #0x20198c
00202426 ldr r2, [r8, #-0x8]
0020242a ldr.w r5, [r8, #0x59c]
0020242e asr.w ip, r2, #2
00202432 ldr r7, [r8, #-0x4]
00202436 ldr.w r0, [r8, #0x3b8]
0020243a ldr.w r2, [r8, #0x3bc]
0020243e ldr.w r6, [r8, #0x1d8]
00202442 ldr.w r4, [r8, #0x1dc]
00202446 ldr.w r3, [r8, #0x598]
0020244a asrs r1, r5, #2
0020244c asrs r7, r7, #2
0020244e asrs r0, r0, #2
00202450 asrs r2, r2, #2
00202452 asrs r6, r6, #2
00202454 asrs r4, r4, #2
00202456 asrs r3, r3, #2
00202458 str ip, [r8, #-0x8]
0020245c str r7, [r8, #-0x4]
00202460 str.w r0, [r8, #0x3b8]
00202464 str.w r2, [r8, #0x3bc]
00202468 str.w r6, [r8, #0x1d8]
0020246c str.w r4, [r8, #0x1dc]
00202470 str.w r3, [r8, #0x598]
00202474 str.w r1, [r8, #0x59c]
00202478 ldr r5, [sb, #-0x4]
0020247c str r3, [sp, #0x14]
0020247e mov lr, r5
00202480 ldr r3, [sp, #0x34]
00202482 str r1, [sp, #0x10]
00202484 ldr.w r1, [r3, sb, lsl #1]
00202488 ldr r3, [sp, #0x2c]
0020248a str r1, [sp, #0x20]
0020248c ldr r1, [sp, #8]
0020248e ldr.w r3, [r3, sb, lsl #1]
00202492 ldr r5, [r1, #-0x14]
00202496 ldr fp, [sb, #-0x8]
0020249a str r5, [sp, #0x18]
0020249c mov r5, lr
0020249e smull lr, sl, lr, r6
002024a2 ldr r1, [r1, #-0x18]
002024a6 smlal lr, sl, r4, fp
002024aa str r1, [sp, #0x1c]
002024ac smull fp, r6, fp, r6
002024b0 smull r1, r4, r5, r4
002024b4 subs.w r1, fp, r1
002024b8 sbc.w r4, r6, r4
002024bc adds.w r1, r1, #0x40000000
002024c0 adc r4, r4, #0
002024c4 adds.w lr, lr, #0x40000000
002024c8 adc sl, sl, #0
002024cc lsr.w r5, lr, #0x1f
002024d0 lsrs r1, r1, #0x1f
002024d2 orr.w r1, r1, r4, lsl #1
002024d6 orr.w r4, r5, sl, lsl #1
002024da str r4, [sp, #0x24]
002024dc str r1, [sp, #4]
002024de ldr r1, [sp, #0x20]
002024e0 ldr r5, [sp, #0x18]
002024e2 smull r6, lr, r1, r0
002024e6 smull r0, sl, r3, r0
002024ea smlal r6, lr, r2, r3
002024ee smull r2, fp, r1, r2
002024f2 subs r2, r0, r2
002024f4 sbc.w sl, sl, fp
002024f8 adds.w r2, r2, #0x40000000
002024fc adc sl, sl, #0
00202500 adds.w r0, r6, #0x40000000
00202504 adc lr, lr, #0
00202508 ldr r3, [sp, #0x14]
0020250a lsrs r2, r2, #0x1f
0020250c lsrs r0, r0, #0x1f
0020250e orr.w r2, r2, sl, lsl #1
00202512 orr.w r0, r0, lr, lsl #1
00202516 add.w r6, r2, ip
0020251a sub.w r2, ip, r2
0020251e add.w ip, r0, r7
00202522 subs r7, r7, r0
00202524 smull r0, lr, r5, r3
00202528 ldr r1, [sp, #0x10]
0020252a ldr r3, [sp, #0x1c]
0020252c ldr r4, [sp, #0x14]
0020252e smlal r0, lr, r1, r3
00202532 smull fp, r5, r5, r1
00202536 smull r3, sl, r3, r4
0020253a subs.w r3, r3, fp
0020253e sbc.w r5, sl, r5
00202542 adds.w r3, r3, #0x40000000
00202546 ldr r1, [sp, #4]
00202548 adc r5, r5, #0
0020254c lsrs r3, r3, #0x1f
0020254e adds.w r0, r0, #0x40000000
00202552 ldr r4, [sp, #0x24]
00202554 orr.w r3, r3, r5, lsl #1
00202558 adc lr, lr, #0
0020255c lsrs r0, r0, #0x1f
0020255e adds r5, r3, r1
00202560 orr.w r0, r0, lr, lsl #1
00202564 subs r3, r1, r3
00202566 adds r1, r0, r4
00202568 subs r0, r4, r0
0020256a subs r4, r6, r5
0020256c str.w r4, [r8, #0x3b8]
00202570 sub.w r4, ip, r1
00202574 add r1, ip
00202576 add r5, r6
00202578 str r1, [r8, #-0x4]
0020257c ldr r1, [sp, #0xc]
0020257e str r5, [r8, #-0x8]
00202582 str.w r4, [r8, #0x3bc]
00202586 ldr r5, [r1, #4]
00202588 cmp r5, #0
0020258a bne.w #0x2023f8
0020258e adds r1, r0, r2
00202590 subs r0, r2, r0
00202592 subs r2, r7, r3
00202594 add r3, r7
00202596 str.w r1, [r8, #0x1d8]
0020259a str.w r0, [r8, #0x598]
0020259e str.w r2, [r8, #0x1dc]
002025a2 str.w r3, [r8, #0x59c]
002025a6 b #0x202410
002025a8 ldr r3, [sp, #0x78]
002025aa adds r3, #1
002025ac str r3, [sp, #0x78]
002025ae movs r3, #0
002025b0 str r3, [sp, #0x74]
002025b2 b.w #0x201984
00207318 movs r1, #0
0020731a str r3, [sp]
0020731c ldr r0, [sp, #0xc]
0020731e add r3, sp, #0x20
00207320 bl #0x201680
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def s32(x):
    return ((x & MASK32) ^ (1 << 31)) - (1 << 31)


def h(x):
    return s32(((x + 0x40000000) & MASK64) >> 31)


def multiply(a, t):
    real, imag = a
    c, s = t
    return h(real * c - imag * s), h(real * s + imag * c)


def add32(a, b):
    return tuple(s32(x + y) for x, y in zip(a, b, strict=True))


def sub32(a, b):
    return tuple(s32(x - y) for x, y in zip(a, b, strict=True))


def butterfly(pairs, twiddles, flag):
    a0, a1, a2, a3 = [tuple(s32(x) >> 2 for x in pair) for pair in pairs]
    u, v, w = [multiply(a, t) for a, t in zip((a1, a2, a3), twiddles, strict=True)]
    A, B = add32(a0, v), sub32(a0, v)
    C, D = add32(u, w), sub32(u, w)
    y0, y2 = add32(A, C), sub32(A, C)
    y1 = s32(B[0] + D[1]), s32(B[1] - D[0])
    y3 = s32(B[0] - D[1]), s32(B[1] + D[0])
    return (y0, y3, y2, y1) if flag else (y0, y1, y2, y3)


def geometry(length, step):
    base = 0x20210000  # invented aligned twiddle address for register algebra
    gear = 8 * step
    relative_real = (-2 * gear - base) & MASK32
    relative_imag = (-2 * gear + 4 - base) & MASK32
    tm3 = base + 3 * gear
    addresses = []
    for p in range(base + gear, base + gear * (length + 1), gear):
        a = p - gear
        b = (relative_real + 2 * p) & MASK32
        imag = (relative_imag + 2 * p) & MASK32
        c = tm3 - 3 * gear
        require(imag - b == 4, "second twiddle complex-pair spacing")
        addresses.append(tuple((x - base) // 8 for x in (a, b, c)))
        tm3 += 3 * gear
    require(addresses == [(step*k, 2*step*k, 3*step*k) for k in range(length)],
            "twiddle loads in each merge")
    p = [(8 + 8*k, k) for k in range(length)]
    require(all(tuple((cursor + o)//8 for o in (-8, 8*length-8, 16*length-8, 24*length-8))
                == tuple(k + j*length for j in range(4)) for cursor, k in p), "same-position lanes")


def synthetic():
    geometry(15, 4)
    geometry(60, 1)
    pairs = ((-1, 3), (4, 0), (8, 0), (0, 4))
    twiddles = ((0x7FFFFFFF, 0),) * 3
    normal = butterfly(pairs, twiddles, 0)
    swapped = butterfly(pairs, twiddles, 1)
    require(normal == ((2, 1), (-4, -1), (0, -1), (-2, 1)), "signed ASR and ordinary signs")
    require(swapped == (normal[0], normal[3], normal[2], normal[1]), "nonzero sign branch only swaps 1 and 3")
    require(butterfly(((0, 3), *pairs[1:]), twiddles, 0) != normal, "negative odd shift differs from truncation")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def off(addr):
        p = addr - EXEC + FILE_START
        require(FILE_START <= p < FILE_END, "CP8 overlay address")
        return p

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    for lo, hi in ((0x20224E, 0x2022A0), (0x202426, 0x202478)):
        block = cs.disasm(data[off(lo):off(hi)], lo)
        shifts = [i for i in block if i.mnemonic.startswith("asr") and i.op_str.endswith("#2")]
        require(len(shifts) == 8, "eight signed quarter shifts per merge")
    synthetic()
    print("CP8 radix-4: two nominal merges, address geometry, signed shifts and sign-swap branch verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
