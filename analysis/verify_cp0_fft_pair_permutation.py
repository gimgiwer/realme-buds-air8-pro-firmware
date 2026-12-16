#!/usr/bin/env python3
"""Check whole-pair bit reversal on ordinary CP0 FFT table and signal sizes."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp0_audio_transform import verify as verify_fft

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ROWS = (
    (64, 4, 16, 12, "d6361ea8d7494fded1d8024aec5404e6497d04690527845df75fec699ec6a061"),
    (128, 4, 32, 28, "1afefa4f4ea36f50d116ade929578ed7b27d399423017486baae9c2ece520b7d"),
    (256, 8, 32, 56, "1bef98ab900b2f8a3e302fe5bcd49cee1c258f74c27f34befddd003d7f3f35a1"),
    (512, 8, 64, 120, "21b860e7eeb7981e8b7bb3931c36a3b5aa1e3a1939e010df27c215cb64780df2"),
)
OPS = """
20313c push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
203140 movs r3, #0
203142 cmp r0, #8
203144 sub sp, #0x1c
203146 str r3, [r1]
203148 ble.w #0x2033ac
20314c mov.w r8, #1
203150 mvn r6, #0xc0000000
203154 cmp.w r8, #0
203158 asr.w r0, r0, #1
20315c ble #0x203190
20315e vmov s15, r0
203162 add.w r5, r8, r6
203166 add.w r4, r1, r5, lsl #2
20316a vcvt.f32.s32 s14, s15
20316e subs r3, r1, #4
203170 mov r5, r4
203172 vldr s15, [r3, #4]
203176 vcvt.f32.s32 s15, s15
20317a adds r3, #4
20317c vadd.f32 s15, s15, s14
203180 cmp r5, r3
203182 vcvt.s32.f32 s15, s15
203186 vmov r7, s15
20318a str r7, [r4, #4]!
20318e bne #0x203172
203190 lsl.w r3, r8, #4
203194 cmp r3, r0
203196 lsl.w ip, r8, #1
20319a bge #0x2031a0
20319c mov r8, ip
20319e b #0x203154
2031a0 lsl.w r3, r8, #2
2031a4 beq #0x20323a
2031a6 cmp.w ip, #1
2031aa ble #0x203234
2031ac sub.w sb, r1, #4
2031b0 add.w r8, sb, r8, lsl #3
2031b4 mov.w lr, #2
2031b8 ldr r6, [r1, #4]
2031ba adds r4, r6, r3
2031bc add.w r7, r2, r6, lsl #2
2031c0 mov r6, r7
2031c2 mov ip, sb
2031c4 add.w r4, r2, r4, lsl #2
2031c8 adds r7, #4
2031ca ldr r0, [ip, #4]!
2031ce vldr s15, [r7, #-4]
2031d2 ldr.w fp, [r6, #4]
2031d6 add r0, lr
2031d8 add.w r5, r2, r0, lsl #2
2031dc vldr s14, [r5, #4]
2031e0 vldr s13, [r5]
2031e4 add r0, r3
2031e6 vstr s13, [r7, #-4]
2031ea vstr s14, [r6, #4]
2031ee vstr s15, [r5]
2031f2 str.w fp, [r5, #4]
2031f6 add.w r5, r2, r0, lsl #2
2031fa vldr s14, [r5]
2031fe vldr s15, [r5, #4]
203202 ldr.w fp, [r4]
203206 ldr.w sl, [r4, #4]
20320a vstr s14, [r4]
20320e cmp ip, r1
203210 vstr s15, [r4, #4]
203214 add.w r6, r6, #8
203218 add.w r7, r7, #8
20321c str.w fp, [r5]
203220 add.w r4, r4, #8
203224 str.w sl, [r5, #4]
203228 bne #0x2031ca
20322a adds r1, #4
20322c cmp r8, r1
20322e add.w lr, lr, #2
203232 bne #0x2031b8
203234 add sp, #0x1c
203236 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
20323a cmp.w ip, #0
20323e ble #0x203234
203240 lsl.w sl, r8, #3
203244 mov fp, r1
203246 cmp.w ip, #1
20324a ldr r4, [fp], #-4
20324e add r4, r3
203250 add.w r0, r3, r4
203254 add.w r6, r2, r4, lsl #2
203258 add.w r5, r2, r0, lsl #2
20325c ldr.w lr, [r6]
203260 ldr.w sb, [r5]
203264 ldr r7, [r6, #4]
203266 ldr.w r8, [r5, #4]
20326a str.w r8, [r6, #4]
20326e str.w sb, [r6]
203272 str.w lr, [r5]
203276 str r7, [r5, #4]
203278 beq #0x203234
20327a strd ip, fp, [sp, #4]
20327e mov r6, r1
203280 movs r0, #1
203282 adds r1, r3, #2
203284 mov lr, r1
203286 mov sb, r0
203288 mov r1, r6
20328a mov r8, fp
20328c ldr r7, [r1, #4]!
203290 str r7, [sp, #0x14]
203292 adds r4, r3, r7
203294 adds r0, r4, r3
203296 strd r1, lr, [sp, #0xc]
20329a adds r5, r0, r3
20329c lsl.w fp, sb, #1
2032a0 add.w r4, r2, r4, lsl #2
2032a4 add.w r0, r2, r0, lsl #2
2032a8 add.w r5, r2, r5, lsl #2
2032ac add.w r6, r2, r7, lsl #2
2032b0 mov.w ip, #0
2032b4 ldr r1, [r8, #4]!
2032b8 vldr s14, [r6]
2032bc vldr s15, [r6, #4]
2032c0 add r1, fp
2032c2 add.w r7, r2, r1, lsl #2
2032c6 vldr s12, [r7]
2032ca vldr s13, [r7, #4]
2032ce vstr s12, [r6]
2032d2 add r1, sl
2032d4 vstr s13, [r6, #4]
2032d8 vstr s14, [r7]
2032dc vstr s15, [r7, #4]
2032e0 add.w r7, r2, r1, lsl #2
2032e4 vldr s14, [r4]
2032e8 vldr s15, [r4, #4]
2032ec vldr s12, [r7]
2032f0 vldr s13, [r7, #4]
2032f4 vstr s12, [r4]
2032f8 subs r1, r1, r3
2032fa vstr s13, [r4, #4]
2032fe vstr s14, [r7]
203302 vstr s15, [r7, #4]
203306 add.w r7, r2, r1, lsl #2
20330a vldr s14, [r0]
20330e vldr s15, [r0, #4]
203312 vldr s12, [r7]
203316 vldr s13, [r7, #4]
20331a vstr s12, [r0]
20331e add r1, sl
203320 vstr s13, [r0, #4]
203324 vstr s14, [r7]
203328 vstr s15, [r7, #4]
20332c add.w r7, r2, r1, lsl #2
203330 vldr s15, [r5]
203334 vldr s13, [r7]
203338 vldr s14, [r7, #4]
20333c ldr.w lr, [r5, #4]
203340 vstr s13, [r5]
203344 add.w ip, ip, #1
203348 cmp ip, sb
20334a vstr s14, [r5, #4]
20334e add.w r6, r6, #8
203352 vstr s15, [r7]
203356 add.w r4, r4, #8
20335a add.w r0, r0, #8
20335e str.w lr, [r7, #4]
203362 add.w r5, r5, #8
203366 blt #0x2032b4
203368 ldrd r1, lr, [sp, #0xc]
20336c ldr r7, [sp, #0x14]
20336e add r7, lr
203370 adds r0, r3, r7
203372 add.w r4, r2, r0, lsl #2
203376 add.w r5, r2, r7, lsl #2
20337a ldr r0, [sp, #4]
20337c ldr.w ip, [r5]
203380 ldr.w fp, [r4]
203384 ldr r6, [r5, #4]
203386 ldr.w r8, [r4, #4]
20338a str.w r8, [r5, #4]
20338e add.w sb, sb, #1
203392 cmp r0, sb
203394 str.w fp, [r5]
203398 add.w lr, lr, #2
20339c str.w ip, [r4]
2033a0 str r6, [r4, #4]
2033a2 ble.w #0x203234
2033a6 ldr.w r8, [sp, #8]
2033aa b #0x20328c
203b90 mov r2, sb
203b92 add.w r1, r8, #8
203b96 mov r0, r4
203b98 pop.w {r4, r5, r6, r7, r8, sb, sl, lr}
203b9c b.w #0x20313c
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
203e6a mov r1, r3
203e6c vstr s15, [ip]
203e70 mov r2, r5
203e72 mov r0, r4
203e74 bl #0x20313c
203c58 bl #0x20313c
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


def schedule(n):
    l, m = n, 1
    # Same 64-byte metadata allocation; the first two words are not the work array.
    header = [n, 1] if n in (64, 128) else [n//4]*2
    md = header + [None]*14
    md[2] = 0
    while 8*m < l:
        l //= 2
        for j in range(m):
            md[2+m+j] = md[2+j] + l
        m *= 2
    need(md[:2] == header and md[2+m:] == [None]*(14-m), "only metadata work prefix changes")
    o = md[2:2+m]
    s = 2*m
    swaps = []
    if 8*m == l:
        for k in range(m):
            for j in range(k):
                a, b = 2*j + o[k], 2*k + o[j]
                swaps.extend(((a, b), (a+s, b+2*s), (a+2*s, b+s), (a+3*s, b+3*s)))
            a = 2*k + o[k] + s
            swaps.append((a, a+s))
    else:
        for k in range(1, m):
            for j in range(k):
                a, b = 2*j + o[k], 2*k + o[j]
                swaps.extend(((a, b), (a+s, b+s)))
    return m, l, o, swaps


def examples():
    for n, m, l, count, digest in ROWS:
        got_m, got_l, o, swaps = schedule(n)
        need((got_m, got_l, len(o), len(swaps)) == (m, l, m, count), f"N={n}: exact shape")
        pairs = [(j, j ^ 0x01000000) for j in range(n//2)]
        scratch = [w for p in pairs for w in p]
        touched = set()
        for a, b in swaps:
            need(a != b and a % 2 == b % 2 == 0 and 0 <= a < n-1 and 0 <= b < n-1
                 and a not in touched and b not in touched, f"N={n}: disjoint in-bounds pairs")
            touched.update((a, b))
            scratch[a:a+2], scratch[b:b+2] = scratch[b:b+2], scratch[a:a+2]

        width = (n//2).bit_length()-1
        reverse = [int(f"{k:0{width}b}"[::-1], 2) for k in range(n//2)]
        need(scratch == [w for k in reverse for w in pairs[k]], f"N={n}: whole-pair bit reversal")
        labels = scratch[::2]
        need(sha256(pack(f"<{n//2}H", *labels)).hexdigest() == digest, f"N={n}: label digest")
        for a, b in swaps:
            scratch[a:a+2], scratch[b:b+2] = scratch[b:b+2], scratch[a:a+2]
        need(scratch == [w for p in pairs for w in p], f"N={n}: involution")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: CP0 whole-pair bit reversal for 64/128 coefficient and 256/512 signal words.")


if __name__ == "__main__":
    main()
