#!/usr/bin/env python3
"""Verify ANC Assist pilot configuration, copies and local numeric consumers."""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

BASE = 0x241C50
BANK = (
    0x40B47AE1, 0x3FC84B5E, 0x3F3212D7, 0x3EEF34D7, 0x3ED15B57, 0x3E89EECC,
    0x3E3DBF48, 0x3E0C985F, 0x3D80D1B7, 0x3D051EB8, 0x3B8CE704,
)
PROMOTIONS = (
    (0x241EA4, 0x241EB0, "ratio-config"),
    (0x241EB0, 0x241EB4, "bucket-enable"),
    (0x241EB4, 0x241EE0, "bucket-bank-nonzero"),
    (0x241EE0, 0x241F0C, "bucket-bank-zero"),
)

# Selected direct witnesses only: copies, half-rate layout, ratio, and the
# scalar setup/threshold consumers. No target execution is involved.
OPS = """
0c1b4c3c movw r2, #0x5ec
0c1b4c4a bl #0xc1b5710
0c1b4ce4 ldr r3, [r4, #0x2c]
0c1b4ce6 cbnz r3, #0xc1b4cf8
0c1b4d06 bl #0xc0e3404
0c0e2220 ldr r2, [r4, #0x28]
0c0e2222 ldr r3, [r5, #0x28]
0c0e2226 beq #0xc0e2236
0c0e2228 movs r2, #0x48
0c0e222a add.w r1, r5, #0x208
0c0e222e add.w r0, r4, #0x208
0c0e2232 bl #0xc1b5710
0c0e2240 ldr r2, [r4, #0x2c]
0c0e2242 ldr r3, [r5, #0x2c]
0c0e2246 bne #0xc0e2260
0c0e2248 ldr.w r2, [r4, #0x260]
0c0e224c ldr.w r3, [r5, #0x260]
0c0e2252 bne #0xc0e2260
0c0e2254 ldr.w r2, [r4, #0x2bc]
0c0e2258 ldr.w r3, [r5, #0x2bc]
0c0e225e beq #0xc0e2280
0c0e2260 movs r2, #0xbc
0c0e2262 add.w r1, r5, #0x250
0c0e2266 add.w r0, r4, #0x250
0c0e226a bl #0xc1b5710
0c0e227c bl #0xc0e3404
0c0e2280 movw r2, #0x5ec
0c0e2288 bl #0xc1b5710
0c0e3406 mov r4, r0
0c0e3408 movs r2, #0xbc
0c0e340a add.w r1, r3, #0x250
0c0e340e bl #0xc1b5710
0c0e3412 ldr r2, [r4, #4]
0c0e23f6 ldr r3, [r4, #0x2c]
0c0e23fa beq #0xc0e2490
0c0e23fc cmp r7, #0
0c0e23fe beq #0xc0e2490
0c0e2420 str.w sl, [sp]
0c0e242a mov r1, r4
0c0e2430 bl #0xc0e3584
0c0e35e6 asr.w lr, r4, #1
0c0e35ee vstr s14, [lr]
0c0e3622 adds r4, #4
0c0e362a vstr s15, [lr, #4]
0c0e362e bgt #0xc0e35b6
0c0e369c asr.w lr, r4, #1
0c0e36a4 vstr s14, [lr]
0c0e36d8 adds r4, #4
0c0e36e0 vstr s15, [lr, #4]
0c0e36e4 bgt #0xc0e366c
0c0e36fe ldr.w r6, [r0, #0xb50]
0c0e3702 add.w r5, r5, r5, lsr #31
0c0e3706 adds r6, #1
0c0e3708 str.w r6, [r0, #0xb50]
0c0e370c ldr.w r4, [r1, #0x254]
0c0e3710 asrs r5, r5, #1
0c0e3718 add.w lr, r0, #0x168
0c0e371e add.w lr, lr, r5, lsl #2
0c0e3722 vldmia lr!, {s15}
0c0e372c vstmia r7!, {s15}
0c0e373c add.w lr, r0, #0x168
0c0e3740 add.w r4, lr, r4, lsl #2
0c0e3744 ldr r7, [r3], #4
0c0e374e str r7, [r4], #4
0c0e37be vldmia r4!, {s13}
0c0e37ca vfma.f32 s10, s15, s13
0c0e37ce vfma.f32 s11, s13, s13
0c0e37d4 ldr.w r3, [r1, #0x258]
0c0e37da bgt #0xc0e382e
0c0e37e4 vadd.f32 s10, s10, s14
0c0e37e8 vadd.f32 s11, s11, s15
0c0e37ec vstr s10, [r0, #0xec]
0c0e37f0 vstr s11, [r0, #0x164]
0c0e37f8 cmp r6, r3
0c0e37fa bne #0xc0e382e
0c0e37fc vdiv.f32 s15, s10, s11
0c0e3800 vmov.f32 s14, #1.000000e+01
0c0e3804 vcmpe.f32 s15, s14
0c0e3808 vmrs apsr_nzcv, fpscr
0c0e380c bpl #0xc0e3820
0c0e380e vmov.f32 s14, #-1.000000e+01
0c0e3812 vcmpe.f32 s15, s14
0c0e3816 vmrs apsr_nzcv, fpscr
0c0e381a it gt
0c0e381c vstr s15, [r0, #0xf0]
0c0e3822 str.w r3, [r0, #0x164]
0c0e3826 str.w r3, [r0, #0xec]
0c0e3834 beq #0xc0e387c
0c0e387c vldr s12, [r0, #0xf8]
0c0e3880 vldr s11, [r0, #0xfc]
0c0e3884 vldr s10, [r0, #0x100]
0c0e388c vldr s9, [r0, #0x104]
0c0e3894 vldr s7, [r0, #0x108]
0c0e389c vldr s6, [r0, #0x10c]
0c0e38b4 vldr s13, [r0, #0xf4]
0c0e38b8 vldr s8, [r0, #0xf0]
0c0e38f6 str.w r4, [r0, #0xb50]
0c0e351e ldr r2, [r4, #0xc]
0c0e3520 bl #0xc0e3ba0
0c0e3538 ldr r2, [r4, #0xc]
0c0e353a bl #0xc0e3ba0
0c0e3ba0 lsls r2, r2, #3
0c0e3ba2 vmov s15, r2
0c0e3baa vcvt.f32.u32 s15, s15
0c0e3bb8 vdiv.f32 s13, s14, s15
0c0e3bc2 vstr s15, [r4]
0c0e3be4 vstr s13, [r4]
0c0e3cda vldr s2, [r3]
0c0e3d42 vsub.f32 s15, s4, s10
0c0e3d56 vcmpe.f32 s2, #0
0c0e3d62 vminnm.f32 s15, s15, s2
0c0e3d66 vadd.f32 s10, s10, s15
0c0e39d4 ldr.w r3, [r1, #0x260]
0c0e39da beq.w #0xc0e3ae4
0c0e39de ldr.w r3, [r1, #0x7d4]
0c0e39e4 beq.w #0xc0e3b12
0c0e39e8 add.w r8, r1, #0x264
0c0e39f0 vldmia r3!, {s15}
0c0e39f4 vcmpe.f32 s8, s15
0c0e39fc bls #0xc0e3a7e
0c0e39fe vcmpe.f32 s15, s13
0c0e3a06 bge #0xc0e3a7e
0c0e3a08 vcmpe.f32 s15, s12
0c0e3a10 bge #0xc0e3a7e
0c0e3a12 vcmpe.f32 s15, s11
0c0e3a1a bge #0xc0e3a7e
0c0e3a1c vcmpe.f32 s15, s10
0c0e3a24 bge #0xc0e3a7e
0c0e3a26 vcmpe.f32 s15, s9
0c0e3a2e bge #0xc0e3a7e
0c0e3a30 vcmpe.f32 s15, s7
0c0e3a38 bge #0xc0e3a7e
0c0e3a3a vcmpe.f32 s15, s6
0c0e3a42 bge #0xc0e3a7e
0c0e3a46 strh.w r4, [r0, #0x11c]
0c0e3a50 add.w r2, r0, #0x146
0c0e3a54 add.w r6, r0, #0x11e
0c0e3a58 ldrsh r5, [r2, #-0x2]!
0c0e3a68 cmp r7, #0x14
0c0e3a6a beq #0xc0e3b18
0c0e3a80 cmp r4, #0xb
0c0e3a82 bne #0xc0e39f0
0c0e3a84 vldr s15, [r8, #0x28]
0c0e3a88 vcmpe.f32 s8, s15
0c0e3a90 bge #0xc0e3ade
0c0e3a92 vcmpe.f32 s15, s13
0c0e3a9a bls #0xc0e3ade
0c0e3a9c vcmpe.f32 s15, s12
0c0e3aa4 bls #0xc0e3ade
0c0e3aa6 vcmpe.f32 s15, s11
0c0e3aae bls #0xc0e3ade
0c0e3ab0 vcmpe.f32 s15, s10
0c0e3ab8 bls #0xc0e3ade
0c0e3aba vcmpe.f32 s15, s9
0c0e3ac2 bls #0xc0e3ade
0c0e3ac4 vcmpe.f32 s15, s7
0c0e3acc bls #0xc0e3ade
0c0e3ace vcmpe.f32 s15, s6
0c0e3ad6 it hi
0c0e3ad8 strh.w r4, [r0, #0x11c]
0c0e3adc bhi #0xc0e3a4a
0c0e3ade ldrsh.w r4, [r0, #0x11c]
0c0e3b12 add.w r8, r1, #0x290
0c0e3b16 b #0xc0e39ec
0c0e3b32 strh.w r4, [r0, #0x146]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def ratio_update(previous, cross, energy):
    ratio = f32(cross / energy)
    return ratio if -10 < ratio < 10 else previous


def bucket(history, previous, thresholds, enabled):
    if not enabled:
        return previous
    for i, t in enumerate(thresholds):
        if all(r > t for r in history):
            return i
    return len(thresholds) if all(r < thresholds[-1] for r in history) else previous


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def decode(v):
        p = v - 0x0C018000
        return next(md.disasm(image[p:p+4], v, count=1), None)

    def literal(v, p, x):
        it = decode(v)
        need(it is not None and it.mnemonic.split(".")[0] == "ldr", f"literal {v:#x}")
        o = it.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC literal {v:#x}")
        need(((v+4) & ~3)+o.mem.disp-0x0C018000 == p, f"literal offset {v:#x}")
        need(unpack_from("<I", image, p)[0] == x, f"literal value {v:#x}")

    for line in OPS.strip().splitlines():
        p, m, o = line.split(maxsplit=2)
        it = decode(int(p, 16))
        need(it is not None and (it.mnemonic, it.op_str) == (m, o), line)
    literal(0x0C0E3BC0,0x0CBC1C,0x200CA77C)
    literal(0x0C0E3BE2,0x0CBC38,0x200DEAB8)
    literal(0x0C0E3CD6,0x0CBFC4,0x200DEAB8)
    need(0x23E104+0x200CBCCC-0x200C8180 == BASE, "initialized configuration mapping")
    delay, window, generator, enabled = unpack_from("<4I", image, BASE+0x254)
    need((delay,window,generator,enabled) == (4,25,300,0), "initial words")
    for p in (BASE+0x264, BASE+0x290):
        need(unpack_from("<11I", image, p) == BANK, f"threshold words at {p:#x}")
    need(all(b <= c for (_, b, _), (c, _, _) in pairwise(PROMOTIONS)), "disjoint promotions")
    need(sum(b-a for a,b,_ in PROMOTIONS) == 104, "promoted byte total")
    need(all(BASE+0x198 <= a < b <= BASE+0x2BC for a,b,_ in PROMOTIONS), "assigned scope")

    # Ordinary fixtures, not a reconstruction of other input paths.
    n = 120 // 2
    new = list(range(100,160))
    buf = list(range(n))[-delay:] + new
    need(buf[:n] == [56,57,58,59]+list(range(100,156)), "delayed ordinary block")
    need(buf[n:] == [156,157,158,159], "retained delay tail")
    old = 0
    completions = []
    for frame in range(1,2*window+1):
        old += 1
        if old == window:
            completions.append(frame)
            old = 0
    need(completions == [25,50], "ratio block interval")
    need(ratio_update(1, 10, 5) == 2, "normal ratio")
    need(ratio_update(1, 50, 5) == ratio_update(1, -50, 5) == 1, "strict ratio bounds")
    need(generator << 3 == 2400 and f32(1/(generator << 3)) == f32(1/2400), "generator seed")
    thresholds = unpack_from("<11f", image, BASE+0x264)
    need(bucket([.75]*8, 6, thresholds, enabled) == 6, "initial comparison disabled")
    need(bucket([.75]*8, 6, thresholds, 1) == 2, "first strict threshold")
    need(bucket([thresholds[2]]+[.75]*7, 6, thresholds, 1) == 3, "newest equality continues")
    need(bucket([.75]*7+[thresholds[2]], 6, thresholds, 1) == 3, "oldest equality continues")
    need(bucket([0]*8, 6, thresholds, 1) == 11, "strict below-last fallback")
    need(bucket([thresholds[-1]]+[0]*7, 6, thresholds, 1) == 6, "last equality retains index")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("OK: ANC Assist pilot delay, ratio interval and thresholds; 4 promotions / 104 bytes")


if __name__ == "__main__":
    main()
