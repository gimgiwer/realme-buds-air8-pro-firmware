#!/usr/bin/env python3
"""Check ordinary CP0 first-stage radix-4 loops and their exact float arithmetic."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import pack

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp0_audio_transform import verify as verify_fft
from verify_ram2_pcm_log_exp import bits_of, f32, fma

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
SOURCE = (0x002033BC, 0x002036AE)
OPS = """
2033bc vldr s8, [r1, #8]
2033c0 vldr s3, [r1, #0xc]
2033c4 vldr s4, [r1, #0x18]
2033c8 vldr s1, [r1]
2033cc vldr s9, [r1, #4]
2033d0 vldr s12, [r1, #0x10]
2033d4 vldr s15, [r1, #0x1c]
2033d8 vldr s5, [r1, #0x28]
2033dc vldr s10, [r1, #0x14]
2033e0 vldr s14, [r1, #0x20]
2033e4 vldr s11, [r1, #0x2c]
2033e8 vldr s0, [r1, #0x30]
2033ec vldr s6, [r1, #0x38]
2033f0 vldr s13, [r1, #0x34]
2033f4 vldr s2, [r1, #0x3c]
2033f8 vpush {d8, d9}
2033fc vadd.f32 s7, s1, s8
203400 vldr s16, [r1, #0x24]
203404 vsub.f32 s1, s1, s8
203408 vadd.f32 s8, s9, s3
20340c vsub.f32 s9, s9, s3
203410 vadd.f32 s3, s12, s4
203414 vsub.f32 s12, s12, s4
203418 vadd.f32 s4, s10, s15
20341c vsub.f32 s10, s10, s15
203420 vsub.f32 s15, s14, s5
203424 vadd.f32 s14, s14, s5
203428 vsub.f32 s5, s16, s11
20342c vadd.f32 s16, s16, s11
203430 vsub.f32 s11, s0, s6
203434 vadd.f32 s0, s0, s6
203438 vsub.f32 s6, s13, s2
20343c vadd.f32 s13, s13, s2
203440 vadd.f32 s2, s7, s3
203444 vsub.f32 s7, s7, s3
203448 vstr s2, [r1]
20344c vsub.f32 s3, s1, s10
203450 vadd.f32 s2, s8, s4
203454 vadd.f32 s10, s1, s10
203458 vsub.f32 s8, s8, s4
20345c vsub.f32 s4, s9, s12
203460 vadd.f32 s9, s9, s12
203464 vsub.f32 s12, s15, s6
203468 vadd.f32 s15, s15, s6
20346c vadd.f32 s6, s5, s11
203470 vsub.f32 s11, s11, s5
203474 vstr s7, [r1, #0x10]
203478 vstr s8, [r1, #0x14]
20347c vstr s9, [r1, #0xc]
203480 vstr s2, [r1, #4]
203484 vstr s3, [r1, #8]
203488 vstr s10, [r1, #0x18]
20348c vstr s4, [r1, #0x1c]
203490 vldr s10, [r2, #8]
203494 vsub.f32 s8, s12, s6
203498 vsub.f32 s9, s11, s15
20349c vadd.f32 s12, s12, s6
2034a0 vadd.f32 s15, s15, s11
2034a4 vadd.f32 s6, s14, s0
2034a8 vadd.f32 s7, s16, s13
2034ac vsub.f32 s14, s14, s0
2034b0 vsub.f32 s13, s13, s16
2034b4 vmul.f32 s8, s8, s10
2034b8 vmul.f32 s12, s12, s10
2034bc vmul.f32 s11, s9, s10
2034c0 vmul.f32 s15, s15, s10
2034c4 cmp r0, #0x10
2034c6 vstr s6, [r1, #0x20]
2034ca vstr s7, [r1, #0x24]
2034ce vstr s13, [r1, #0x30]
2034d2 vstr s14, [r1, #0x34]
2034d6 vstr s8, [r1, #0x28]
2034da vstr s12, [r1, #0x2c]
2034de vstr s11, [r1, #0x38]
2034e2 vstr s15, [r1, #0x3c]
2034e6 ble.w #0x2036a8
2034ea subs r0, #0x11
2034ec add.w r3, r2, #0x10
2034f0 bic r0, r0, #0xf
2034f4 add r0, r3
2034f6 mov r3, r2
2034f8 vldr s10, [r2, #0xc]
2034fc vldr s14, [r3, #0x14]
203500 vldr s6, [r3, #0x10]
203504 vldr s1, [r1, #0x48]
203508 vldr s2, [r1, #0x4c]
20350c vldr s3, [r1, #0x58]
203510 vldr s4, [r1, #0x5c]
203514 vldr s12, [r1, #0x40]
203518 vldr s13, [r1, #0x44]
20351c vldr s15, [r1, #0x50]
203520 vldr s9, [r1, #0x54]
203524 vadd.f32 s5, s10, s10
203528 vmov.f32 s11, s14
20352c vfnms.f32 s11, s5, s6
203530 adds r3, #0x10
203532 adds r2, #8
203534 vadd.f32 s7, s12, s1
203538 vadd.f32 s8, s13, s2
20353c vsub.f32 s12, s12, s1
203540 vsub.f32 s13, s13, s2
203544 vadd.f32 s1, s15, s3
203548 vadd.f32 s2, s9, s4
20354c vsub.f32 s15, s15, s3
203550 vsub.f32 s9, s9, s4
203554 vmov.f32 s0, s6
203558 vfms.f32 s0, s5, s14
20355c adds r1, #0x40
20355e vsub.f32 s18, s8, s2
203562 vsub.f32 s17, s12, s9
203566 vadd.f32 s16, s13, s15
20356a vsub.f32 s19, s7, s1
20356e vadd.f32 s12, s12, s9
203572 vsub.f32 s13, s13, s15
203576 vnmul.f32 s3, s18, s10
20357a vldr s15, [r2]
20357e vnmul.f32 s5, s16, s14
203582 vnmul.f32 s9, s13, s11
203586 vmul.f32 s4, s10, s19
20358a vmul.f32 s14, s14, s17
20358e vmul.f32 s11, s11, s12
203592 vfma.f32 s4, s15, s18
203596 vfma.f32 s5, s6, s17
20359a vfma.f32 s14, s6, s16
20359e vfma.f32 s9, s0, s12
2035a2 vfma.f32 s11, s0, s13
2035a6 vfma.f32 s3, s15, s19
2035aa vadd.f32 s7, s7, s1
2035ae vadd.f32 s8, s8, s2
2035b2 vstr s7, [r1]
2035b6 vstr s8, [r1, #4]
2035ba vstr s3, [r1, #0x10]
2035be vstr s4, [r1, #0x14]
2035c2 vstr s9, [r1, #0x18]
2035c6 vstr s11, [r1, #0x1c]
2035ca vstr s5, [r1, #8]
2035ce vstr s14, [r1, #0xc]
2035d2 vldr s14, [r3, #0xc]
2035d6 vldr s5, [r3, #8]
2035da vldr s12, [r1, #0x20]
2035de vldr s13, [r1, #0x24]
2035e2 vldr s2, [r1, #0x28]
2035e6 vldr s3, [r1, #0x2c]
2035ea vldr s0, [r1, #0x38]
2035ee vldr s1, [r1, #0x3c]
2035f2 vldr s9, [r1, #0x30]
2035f6 vldr s8, [r1, #0x34]
2035fa vadd.f32 s4, s15, s15
2035fe vmov.f32 s11, s14
203602 vadd.f32 s6, s12, s2
203606 vadd.f32 s7, s13, s3
20360a vfnms.f32 s11, s4, s5
20360e cmp r0, r3
203610 vsub.f32 s12, s12, s2
203614 vsub.f32 s13, s13, s3
203618 vadd.f32 s2, s9, s0
20361c vadd.f32 s3, s8, s1
203620 vsub.f32 s9, s9, s0
203624 vsub.f32 s8, s8, s1
203628 vadd.f32 s0, s13, s9
20362c vsub.f32 s18, s6, s2
203630 vsub.f32 s17, s7, s3
203634 vsub.f32 s13, s13, s9
203638 vmov.f32 s1, s5
20363c vfms.f32 s1, s4, s14
203640 vsub.f32 s16, s12, s8
203644 vadd.f32 s12, s12, s8
203648 vnmul.f32 s4, s17, s15
20364c vnmul.f32 s9, s13, s11
203650 vmul.f32 s15, s15, s18
203654 vnmul.f32 s8, s0, s14
203658 vmul.f32 s11, s11, s12
20365c vmul.f32 s14, s14, s16
203660 vfms.f32 s4, s10, s18
203664 vfms.f32 s15, s10, s17
203668 vmov.f32 s10, s9
20366c vfma.f32 s8, s5, s16
203670 vfma.f32 s14, s5, s0
203674 vfma.f32 s10, s1, s12
203678 vfma.f32 s11, s1, s13
20367c vadd.f32 s6, s6, s2
203680 vadd.f32 s7, s7, s3
203684 vstr s6, [r1, #0x20]
203688 vstr s7, [r1, #0x24]
20368c vstr s4, [r1, #0x30]
203690 vstr s15, [r1, #0x34]
203694 vstr s8, [r1, #0x28]
203698 vstr s14, [r1, #0x2c]
20369c vstr s10, [r1, #0x38]
2036a0 vstr s11, [r1, #0x3c]
2036a4 bne.w #0x2034f8
2036a8 vpop {d8, d9}
2036ac bx lr
203ee4 mov r2, r8
203ee6 mov r1, r5
203ee8 mov r0, r4
203eea bl #0x2033bc
2040b8 mov r2, r8
2040ba mov r1, r5
2040bc mov r0, r4
2040be bl #0x2033bc
"""
CASES = (
    (256, "bca5ce00b34cd935c47641646740894764796bb1d32a8fa5541b4c130d53bb51",
     "54d6a45751bd2f1ac23ead5a9c97f7be4e2003c9cd31c428ec843db2a0ca022a", 41),
    (512, "994568138cac24e1cb597dddca083bbea3daf71f817f0c34d795e1c6a2b19f04",
     "30e31f9e32152bd5e88808126573fa29fb6de0620c43aa6e1132d42d59581053", 99),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    lo, hi = SOURCE
    walked = tuple(md.disasm(image[lo-CP0:hi-CP0], lo))
    need(sum(i.size for i in walked) == hi-lo == 754, "complete first-stage leaf")
    seen = {i.address: i for i in walked}
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        a = int(anchor, 16)
        p = a - CP0
        i = seen.get(a) if lo <= a < hi else next(md.disasm(image[p:p+4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == expected, f"0x{anchor}: {expected}")
    verify_fft(image)


def add(a, b):
    return tuple(f32(u+v) for u, v in zip(a, b, strict=True))


def sub(a, b):
    return tuple(f32(u-v) for u, v in zip(a, b, strict=True))


def pieces(group):
    a, b, c, d = group
    return add(a,b), add(c,d), sub(a,b), sub(c,d)


def butterfly(group):
    s, t, d, e = pieces(group)
    return add(s,t), add(d,(-e[1],e[0])), sub(s,t), add(d,(e[1],-e[0]))


def block_zero_upper(group, h):
    s, t, d, e = pieces(group)
    a, b = f32(d[0]-e[1]), f32(d[1]+e[0])
    u, v = f32(d[0]+e[1]), f32(e[0]-d[1])
    return (add(s,t), (f32(f32(a-b)*h), f32(f32(a+b)*h)),
            (f32(t[1]-s[1]), f32(s[0]-t[0])),
            (f32(f32(v-u)*h), f32(f32(u+v)*h)))


def rotate(z, w, fn):
    r, i = z
    c, s = w
    return fn(c, r, -f32(s*i)), fn(c, i, f32(s*r))


def derived(c, s, t, fn):
    return fn(-t, s, c), fn(t, c, -s)


def stage(n, separate=False):
    def plain(a,b,c):
        return f32(f32(a*b)+c)

    fn = plain if separate else fma
    x = [(f32(Q((73*k+5*n)%97-48,23)), f32(Q((37*k+11)%79-39,17))) for k in range(n//2)]
    w = [f32(Q((17*i)%47+9,64)) for i in range(n//4)]
    out = [*butterfly(x[:4]), *block_zero_upper(x[4:8], w[2])]
    for j in range(1, n//16):
        a,b = w[2*j:2*j+2]
        c,s,d,e = w[4*j:4*j+4]
        lower = butterfly(x[8*j:8*j+4])
        upper = butterfly(x[8*j+4:8*j+8])
        l3 = derived(c, s, f32(b+b), fn)
        u3 = derived(d, e, f32(a+a), fn)
        u2 = (fn(-b, upper[2][0], -f32(a*upper[2][1])), fn(-b, upper[2][1], f32(a*upper[2][0])))
        out.extend((lower[0], rotate(lower[1], (c,s), fn), rotate(lower[2], (a,b), fn), rotate(lower[3], l3, fn),
                    upper[0], rotate(upper[1], (d,e), fn), u2, rotate(upper[3], u3, fn)))
    return [bits_of(z) for p in out for z in p]


def signature(words):
    return sha256(pack(f"<{len(words)}I", *words)).hexdigest()


def examples():
    for n, expected, split, changes in CASES:
        work = stage(n)
        separate = stage(n, separate=True)
        need(len(work) == len(separate) == n, "every scratch word overwritten once")
        need(signature(work) == expected and signature(separate) == split, "complete synthetic outputs")
        need(sum(a != b for a,b in zip(work,separate,strict=True)) == changes, "fused contrast count")
        need(work[:16] == separate[:16], "the special first block has no FMA")
        if n == 256:
            need((work[21], separate[21]) == (0x3EC5D4C8, 0x3EC5D4C7), "one-ULP representative")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: complete CP0 first radix-4 stage and exact synthetic 256/512-word outputs.")


if __name__ == "__main__":
    main()
