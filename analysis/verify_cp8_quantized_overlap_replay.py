#!/usr/bin/env python3
"""Replay ordinary CP8 overlap followed by the finite local PCM word conversion."""

from argparse import ArgumentParser
from hashlib import sha256
from math import floor, pi, sin
from pathlib import Path
from struct import pack, unpack_from

import verify_cp8_imdct_overlap as overlap
import verify_cp8_local_audio_math as conversion
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
RANGES = ((0x2058C6, 0x205904), (0x205948, 0x2059C8), (0x2059C8, 0x205A28))
SINGLE = {
    0x204A86: "str r3, [sp, #0x30]",
    0x204B2C: "ldr.w r3, [fp, #0x998]",
    0x204B32: "str r3, [sp, #0x34]",
    0x204C30: "ldr.w r3, [fp, #0x24]",
    0x204C34: "str r3, [sp, #0x18]",
    0x204C46: "ldr r0, [sp, #0x18]",
    0x2073B4: "ldr r3, [r0, #0x24]",
    0x2073B8: "ldr r6, [r3]",
    0x2073BC: "str r6, [sp, #0x20]",
    0x2073C2: "str r1, [sp, #8]",
    0x2073EC: "ldr r2, [sp, #0x30]",
    0x2073F0: "add.w r2, r0, r2, lsl #2",
    0x2073F4: "str r2, [sp, #0x24]",
    0x207D02: "ldr r4, [sp, #0x20]",
    0x207D0E: "ldr r5, [sp, #0x24]",
}
OPS = """
002058c6 movs r2, #1
002058c8 ldr r1, [sp, #0x34]
002058ca ldr.w r0, [fp, #0x180]
002058ce ldr.w r5, [fp, #0x9ac]
002058d2 ldr.w r4, [fp, #0x9b0]
002058d6 bl #0x2073a0
002058da ldr.w r3, [fp, #0x24]
002058de ldr.w r2, [fp, #0x1c]
002058e2 bic r7, r3, #3
002058e6 cmp r7, #0
002058e8 ldr.w r6, [fp, #0x20]
002058ec and ip, r3, #3
002058f0 ble #0x2059c8
002058f2 ldr r3, [sp, #0x34]
002058f4 ldr.w lr, [sp, #0x18]
002058f8 add.w r0, r3, #0x10
002058fc ldr r3, [sp, #0x30]
002058fe add.w r1, r3, #0x10
00205902 b #0x205948
00205948 ldr r3, [r0, #-0x10]
0020594c add r3, r4
0020594e asrs r3, r5
00205950 cmp r2, r3
00205952 blt #0x205904
00205954 cmp r6, r3
00205956 ite le
00205958 strle r3, [r1, #-0x10]
0020595c strgt r6, [r1, #-0x10]
00205960 ldr r3, [r0, #-0xc]
00205964 add r3, r4
00205966 asrs r3, r5
00205968 cmp r2, r3
0020596a blt #0x205914
0020596c cmp r6, r3
0020596e ite le
00205970 strle r3, [r1, #-0xc]
00205974 strgt r6, [r1, #-0xc]
00205978 ldr r3, [r0, #-0x8]
0020597c add r3, r4
0020597e asrs r3, r5
00205980 cmp r2, r3
00205982 blt #0x205924
00205984 cmp r6, r3
00205986 ite le
00205988 strle r3, [r1, #-0x8]
0020598c strgt r6, [r1, #-0x8]
00205990 ldr r3, [r0, #-0x4]
00205994 add r3, r4
00205996 asrs r3, r5
00205998 cmp r2, r3
0020599a blt #0x205934
0020599c cmp r6, r3
0020599e add.w lr, lr, #4
002059a2 ite le
002059a4 strle r3, [r1, #-0x4]
002059a8 strgt r6, [r1, #-0x4]
002059ac cmp r7, lr
002059ae add.w r0, r0, #0x10
002059b2 add.w r1, r1, #0x10
002059b6 bgt #0x205948
002059b8 ldr r3, [sp, #0x34]
002059ba add.w r3, r3, r7, lsl #2
002059be str r3, [sp, #0x34]
002059c0 ldr r3, [sp, #0x30]
002059c2 add.w r3, r3, r7, lsl #2
002059c6 str r3, [sp, #0x30]
002059c8 cmp.w ip, #0
002059cc beq.w #0x204c30
002059d0 ldr r3, [sp, #0x34]
002059d2 ldr r3, [r3]
002059d4 add r3, r4
002059d6 asrs r3, r5
002059d8 cmp r3, r2
002059da bgt.w #0x205c32
002059de cmp r3, r6
002059e0 it lt
002059e2 movlt r3, r6
002059e4 ldr r1, [sp, #0x30]
002059e6 str r3, [r1]
002059e8 cmp.w ip, #1
002059ec beq.w #0x204c30
002059f0 ldr r3, [sp, #0x34]
002059f2 ldr r3, [r3, #4]
002059f4 add r3, r4
002059f6 asrs r3, r5
002059f8 cmp r3, r2
002059fa bgt.w #0x205c72
002059fe cmp r3, r6
00205a00 it lt
00205a02 movlt r3, r6
00205a04 ldr r1, [sp, #0x30]
00205a06 str r3, [r1, #4]
00205a08 cmp.w ip, #3
00205a0c bne.w #0x204c30
00205a10 ldr r3, [sp, #0x34]
00205a12 ldr r3, [r3, #8]
00205a14 add r4, r3
00205a16 asr.w r5, r4, r5
00205a1a cmp r2, r5
00205a1c bge.w #0x205cde
00205a20 ldr r3, [sp, #0x30]
00205a22 str r2, [r3, #8]
00205a24 b.w #0x204c30
"""
# First output of A/B; maximum word difference vs ideal rounded A/B; number
# and maximum difference when prematurely quantizing the carried history; hash.
EXPECTED = {
    (120, 16): ((0,15),(0,1),93,127,
                "f4010bac5c1465f7d6b2d99e8bdd11908d3972d0910bd6cbf1a99b5cb933332c"),
    (120, 24): ((3,3756),(2,4),95,32399,
                "02f9d7178eced6df003541a18e07ea662325df218c0029ca9435a720dd9b2c6d"),
    (240, 16): ((0,7),(1,1),184,128,
                "5e224611f0e55df6f11831cff489cef9659274513b42c09c349fd34d43234df9"),
    (240, 24): ((1,1877),(3,7),191,32495,
                "743c74fd728e8de6b614b6c07a5ffbc5eb8e72729c03d60ff1396a4ec8b7f46f"),
    (480, 16): ((0,4),(1,1),365,128,
                "27042f87ce82ace2dc9f1ecabe8635839e0a90229481f328d2b137001d8cfb14"),
    (480, 24): ((0,939),(6,15),382,32505,
                "0bb929cdb0de723f7da521123f58a0d9aa191c415ccb1e815b1e52b236c7703c"),
}


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def signed_word(x):
    return ((x + 2**31) & 0xFFFFFFFF) - 2**31


def clip(value, width):
    k = 1 << (width-1)
    return max(-k, min(k-1,value))


def pcm_word(value, width):
    shift = 31-width
    bias = 1 << (shift-1)
    return clip(signed_word(value+bias) >> shift, width)


def divider_reference(value, width):
    step = 1 << (31-width)
    need(-2**31 <= value+step//2 < 2**31, "independent no-overflow specimen")
    q, remainder = divmod(value, step)
    return clip(q + (remainder >= step//2), width)


def limits():
    for width in (16,24):
        shift = 31-width
        b = 1 << (shift-1)
        vals = (-b-1, -b, b-1, b, -(2**30 + 2**16), 2**30 + 2**16)
        ref = (-1, 0, 0, 1, -(1 << (width-1)), (1 << (width-1))-1)
        need(tuple(pcm_word(v,width) for v in vals) == ref, "half steps and both clip limits")
        need(tuple(divider_reference(v,width) for v in vals) == ref, "integer divider control")


def ideal_overlay(direct, p, w, start):
    win = [sin(pi/2 * sin(pi/2*(i+.5)/w)**2) for i in range(w)]
    a, b = [v[start:start+p] for v in direct]
    for i in range(w):
        a[i] *= win[i]
        b[i] = b[i]*win[i] + direct[0][start+p+i]*win[w-1-i]
    return a,b


def cases(d):
    ratio = unpack_from("<I", d, 0x3D768)[0]
    for r, ptr in ((120,0x5A6C0),(240,0x5A6D8),(480,0x5A708)):
        p,n,w = overlap.win.setup(400*r,50,ratio)
        need(p == 2*r and n == 4*r and p % 4 == 0, "ordinary full quartet counts")
        start = (p-w)//2
        tables = (overlap.real.coefficients(d,r,.25), overlap.real.coefficients(d,r,0),
                  overlap.factory.roots(d,r)[0])
        perm = d[ptr:ptr+r//5]
        pairs = ([2**22 if i == 17 else 0 for i in range(p)],
                 [(7919*i*i+23*i+17)%2000003-1000001 for i in range(p)])
        t0,t1 = (overlap.turns.expand(overlap.real.synth(x,tables,perm)) for x in pairs)
        weights = overlap.window(d,w)
        a,h = overlap.splice(t0,[0]*w,weights)
        b,hnext = overlap.splice(t1,h,weights)
        ideal = ideal_overlay([overlap.full(x) for x in pairs],p,w,start)
        need(h == t0[start+p:start+p+w] and hnext == t1[start+p:start+p+w], "raw carried slices")
        for width in (16,24):
            qa,qb = ([pcm_word(y,width) for y in u] for u in (a,b))
            need((qa,qb) == tuple([divider_reference(y,width) for y in u] for u in (a,b)),
                 "independent all-word conversion")
            loss,hc = overlap.splice(t1,[pcm_word(y,width) for y in h],weights)
            alt = [pcm_word(y,width) for y in loss]
            need(qb[w:] == alt[w:] and hc == hnext, "only next output prefix changes")
            changed = sum(x!=y for x,y in zip(qb,alt,strict=True))
            worst = max(abs(x-y) for x,y in zip(qb,alt,strict=True))
            peak = tuple(
                max(abs(x-clip(floor(y/2**(31-width)+.5),width)) for x,y in zip(u,v,strict=True))
                for u,v in zip((qa,qb),ideal,strict=True)
            )
            key = ((qa[0],qb[0]),peak,changed,worst,sha256(pack(f"<{2*p}i",*qa,*qb)).hexdigest())
            need(key == EXPECTED[(r,width)], f"P={p}, width={width}: cases and fingerprint")
            print(f"P={p} width={width}: first {key[0]}, ideal peak {peak}, "
                  f"early quantized history changes {changed}/{w}, peak {worst}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    rows = []
    for lo,hi in RANGES:
        cursor = lo
        for ins in cs.disasm(d[lo-VIEW:hi-VIEW],lo):
            need(ins.address == cursor, f"instruction {cursor:#x}")
            rows.append(f"{ins.address:08x} {ins.mnemonic} {ins.op_str}".rstrip())
            cursor += ins.size
        need(cursor == hi, "complete witness span")
    need(rows == OPS.strip().splitlines(), "ordered output bridge and signed conversion")
    for addr, expected in SINGLE.items():
        p = addr - VIEW
        ins = next(cs.disasm(d[p:p+4],addr,count=1),None)
        need(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"instruction {addr:#x}")
    conversion.verify(d)
    overlap.verify(d)
    limits()
    cases(d)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
