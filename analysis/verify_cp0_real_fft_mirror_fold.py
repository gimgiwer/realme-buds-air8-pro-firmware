#!/usr/bin/env python3
"""Check ordinary CP0 real FFT mirror folds, endpoints and finite rounding."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp0_audio_transform import verify as verify_fft
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
OPS = """
203af4 movs r3, #1
203af6 cmp r0, #2
203af8 vpush {d8, d9}
203afc mov r8, r1
203afe str r0, [r1]
203b00 str r3, [r1, #4]
203b02 bgt #0x203b0c
203ba4 cmp r0, #1
203ba6 str r0, [r1, #4]
203ba8 bgt #0x203bac
203c2c push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
203c30 ldr r6, [r3, #4]
203c32 ldr r7, [r3], #8
203c36 sub sp, #0xc
203c38 mov ip, r1
203c3a cmp.w ip, #0
203c3e lsl.w r1, r6, #1
203c42 str r7, [sp]
203c44 ldr.w r8, [sp, #0x30]
203c48 str r1, [sp, #4]
203c4a mov r4, r0
203c4c mov r5, r2
203c4e asr.w r7, r0, #1
203c52 blt.w #0x203d8e
203c56 mov r1, r3
203cce cmp r7, #2
203cd0 ldr r3, [sp, #4]
203cd2 sdiv r1, r3, r7
203cd6 ble #0x203d70
203cd8 ldr r3, [sp]
203cda subs r6, r6, r1
203cdc subs r7, #3
203cde adds r2, r1, r3
203ce0 add r6, r3
203ce2 rsb r1, r1, r1, lsl #30
203ce6 lsrs r7, r7, #1
203ce8 add.w r0, r5, #8
203cec lsls r1, r1, #2
203cee add.w r6, r8, r6, lsl #2
203cf2 add.w r2, r8, r2, lsl #2
203cf6 add.w r4, r5, r4, lsl #2
203cfa vmov.f32 s8, #5.000000e-01
203cfe add.w r0, r0, r7, lsl #3
203d02 mov r3, r5
203d04 vldr s12, [r3, #8]
203d08 vldr s13, [r3, #0xc]
203d0c vldr s9, [r4, #-8]
203d10 vldr s11, [r4, #-4]
203d14 vldr s15, [r2]
203d18 vldr s10, [r6]
203d1c vsub.f32 s9, s12, s9
203d20 vadd.f32 s11, s13, s11
203d24 vsub.f32 s10, s8, s10
203d28 vnmul.f32 s14, s11, s15
203d2c vmul.f32 s15, s15, s9
203d30 vfma.f32 s14, s10, s9
203d34 adds r3, #8
203d36 cmp r0, r3
203d38 vfma.f32 s15, s10, s11
203d3c add r6, r1
203d3e sub.w r2, r2, r1
203d42 vsub.f32 s12, s12, s14
203d46 vsub.f32 s13, s13, s15
203d4a vstr s12, [r3]
203d4e vstr s13, [r3, #4]
203d52 vldr s12, [r4, #-8]
203d56 vldr s13, [r4, #-4]
203d5a vadd.f32 s14, s12, s14
203d5e vsub.f32 s15, s13, s15
203d62 vstr s14, [r4, #-8]
203d66 vstr s15, [r4, #-4]
203d6a sub.w r4, r4, #8
203d6e bne #0x203d04
203d70 vldr s15, [r5]
203d74 vldr s14, [r5, #4]
203d78 vadd.f32 s13, s15, s14
203d7c vsub.f32 s15, s15, s14
203d80 vstr s13, [r5]
203d84 vstr s15, [r5, #4]
203d8e vldr s14, [r2]
203d92 vldr s15, [r2, #4]
203d96 vsub.f32 s15, s14, s15
203d9a vmov.f32 s8, #5.000000e-01
203d9e vmul.f32 s15, s15, s8
203da2 add.w ip, r7, #1
203da6 vsub.f32 s14, s14, s15
203daa cmp r7, #2
203dac vneg.f32 s15, s15
203db0 lsl.w r1, r6, #1
203db4 vstr s14, [r2]
203db8 vstr s15, [r2, #4]
203dbc add.w ip, r2, ip, lsl #2
203dc0 sdiv lr, r1, r7
203dc4 ble.w #0x2040e6
203dc8 ldr r2, [sp]
203dca sub.w r6, r6, lr
203dce subs r7, #3
203dd0 add.w r1, lr, r2
203dd4 add r6, r2
203dd6 lsrs r7, r7, #1
203dd8 rsb lr, lr, lr, lsl #30
203ddc add.w sb, r5, #8
203de0 add.w sb, sb, r7, lsl #3
203de4 add.w r2, r5, r0, lsl #2
203de8 lsl.w lr, lr, #2
203dec add.w r6, r8, r6, lsl #2
203df0 add.w r1, r8, r1, lsl #2
203df4 mov r7, r5
203df6 mov r0, r5
203df8 vldr s12, [r0, #8]
203dfc vldr s13, [r0, #0xc]
203e00 vldr s9, [r2, #-8]
203e04 vldr s11, [r2, #-4]
203e08 vldr s15, [r1]
203e0c vldr s10, [r6]
203e10 vsub.f32 s9, s12, s9
203e14 vadd.f32 s11, s13, s11
203e18 vsub.f32 s10, s8, s10
203e1c vmul.f32 s14, s15, s11
203e20 vnmul.f32 s15, s9, s15
203e24 vfma.f32 s14, s10, s9
203e28 adds r0, #8
203e2a add r6, lr
203e2c vfma.f32 s15, s10, s11
203e30 sub.w r1, r1, lr
203e34 subs r2, #8
203e36 vsub.f32 s12, s12, s14
203e3a vsub.f32 s13, s15, s13
203e3e vstr s12, [r0]
203e42 vstr s13, [r0, #4]
203e46 vldr s13, [r2]
203e4a vldr s12, [r2, #4]
203e4e vadd.f32 s14, s13, s14
203e52 vsub.f32 s15, s15, s12
203e56 cmp sb, r0
203e58 vstr s14, [r2]
203e5c vstr s15, [r2, #4]
203e60 bne #0x203df8
203e62 vldr s15, [ip]
203e66 vneg.f32 s15, s15
203e6a mov r1, r3
203e6c vstr s15, [ip]
203e70 mov r2, r5
203e72 mov r0, r4
203e74 bl #0x20313c
203f10 cmp r1, #0
203f12 bgt.w #0x203c6a
203f16 ldr r3, [sp, #4]
203f18 sdiv r1, r3, r7
203f1c b #0x203cd8
2040b0 ldr r3, [sp, #4]
2040b2 sdiv r1, r3, r7
2040b6 b #0x203cd8
204152 bne #0x20413e
204154 mov sl, r5
204156 mov.w fp, #0x80
20415a mov.w sb, #0x800
20415e mov.w r1, #0x400
204162 ldr r6, [pc, #0xc4]
204164 str r5, [r4]
204190 str r5, [r4]
204192 ldr r3, [r6]
204194 mov sl, r5
204196 mov.w fp, #0x40
20419a mov.w sb, #0x400
2041d8 mov r2, r5
2041da mov r1, r0
2041dc mov r0, fp
2041de bl #0x203af0
2041e2 add.w r2, r5, sl
2041e6 mov r1, r8
2041e8 mov r0, fp
2041ea bl #0x203ba4
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        a = int(anchor, 16)
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        actual = f"{i.mnemonic} {i.op_str}" if i else "undecodable"
        need(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    verify_fft(image)


def pair(left, right, alpha, beta, inverse, separate=False):
    ar, ai = left
    br, bi = right
    d, s, w = f32(ar - br), f32(ai + bi), f32(Q(1, 2) - beta)
    p0, q0 = f32(alpha * s), f32(alpha * d)
    if inverse:
        q0 = -q0
    else:
        p0 = -p0
    if separate:
        p, q = (f32(f32(w*d) + p0), f32(f32(w*s) + q0))
    else:
        p, q = fma(w, d, p0), fma(w, s, q0)
    return ((f32(ar - p), f32(q - ai if inverse else ai - q)),
            (f32(br + p), f32(q - bi if inverse else bi - q)))


def dc_split(one, two, inverse):
    if inverse:
        t = f32(f32(one - two) * Q(1, 2))
        return f32(one - t), -t
    return (f32(one + two), f32(one - two))


def bounds(n):
    k, m = n//2, n//4
    step = (2*m)//k
    count = ((k - 3) >> 1) + 1
    return [(g, k-g, g*step, m-g*step) for g in range(1, count+1)]


def examples():
    for n, count in ((256, 63), (512, 127)):
        m, k = n//4, n//2
        walk = bounds(n)
        need(len(walk) == count and walk[0] == (1, k-1, 1, m-1)
             and walk[-1] == (m-1, m+1, m-1, 1), f"nominal mirrored bounds N={n}")
        covered = {v for a, b, _, _ in walk for v in (a, b)}
        need(covered == set(range(1, k)) - {m}, "DC slot and midpoint not paired")

    a, b = (Q(3), Q(-5)), (Q(-2), Q(7))
    alpha, beta = Q(1, 4), Q(1, 8)
    need(pair(a, b, alpha, beta, False) == ((Q(13, 8), -7), (Q(-5, 8), 5)), "forward mirrored words")
    need(pair(a, b, alpha, beta, True) == ((Q(5, 8), Q(9, 2)), (Q(3, 8), Q(-15, 2))), "inverse mirrored words")
    need(dc_split(Q(9), Q(-2), False) == (7, 11), "forward DC and Nyquist words")

    left, right = Q(1), from_bits(0xBF7FFFFF)
    need(tuple(map(bits_of, dc_split(left, right, True))) == (0, 0xBF800000), "inverse actual subtraction")
    need(bits_of(f32(f32(left + right) * Q(1, 2))) == 0x33000000, "separate half-sum contrast")

    v, w, ca, cb = (f32(x) for x in (Q(13, 10), Q(-17, 10), Q(33, 100), Q(13, 100)))
    a, b = (v, v), (w, v)
    forward = pair(a, b, ca, cb, False)
    separate = pair(a, b, ca, cb, False, separate=True)
    need(tuple(bits_of(p[1]) for p in forward) == (0xBF26E97A,)*2, "fused scratch imaginary outputs")
    need(tuple(bits_of(p[1]) for p in separate) == (0xBF26E978,)*2, "unfused negative control")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: exact CP0 256/512 real mirror bounds, forward/inverse FMA signs and endpoint words.")


if __name__ == "__main__":
    main()
