#!/usr/bin/env python3
"""Check the shared sensor radix-8 arithmetic and finite binary32 examples."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

OPS = """
540176 vldr s23, [pc, #0x314]
5401ec vldr s11, [r0, #-4]
5401f0 vldr s9, [r2]
5401f4 vldr s8, [r6]
5401f8 vldr s12, [r5]
5401fc vldr s7, [r1]
540200 vldr s10, [r7]
540204 vldr s14, [ip, #-4]
540208 vldr s15, [r4, #-4]
54020c vadd.f32 s1, s9, s8
540210 vadd.f32 s0, s15, s10
540214 vadd.f32 s13, s11, s12
540218 vsub.f32 s6, s11, s12
54021c vsub.f32 s12, s12, s11
540220 vadd.f32 s11, s14, s7
540224 vsub.f32 s15, s15, s10
540228 vsub.f32 s14, s14, s7
54022c vadd.f32 s10, s11, s13
540230 vadd.f32 s7, s0, s1
540234 vsub.f32 s13, s11, s13
540238 vadd.f32 s5, s10, s7
54023c vsub.f32 s11, s15, s9
540240 vsub.f32 s10, s10, s7
540244 vsub.f32 s15, s15, s8
540248 vstr s5, [ip, #-4]
54024c vadd.f32 s15, s15, s9
540250 vstr s10, [r1]
540254 vadd.f32 s11, s11, s8
540258 vmov.f32 s3, s14
54025c vldr s9, [r4]
540260 vfms.f32 s3, s11, s23
540264 vfma.f32 s14, s11, s23
540268 vfma.f32 s12, s15, s23
54026c vldr s11, [r7, #4]
540270 vldr s16, [r2, #4]
540274 vldr s7, [ip]
540278 vldr s10, [r0]
54027c vldr s20, [r6, #4]
540280 vldr s8, [r1, #4]
540284 vldr s18, [r5, #4]
540288 vmov.f32 s5, s12
54028c vsub.f32 s12, s9, s11
540290 vadd.f32 s9, s9, s11
540294 vadd.f32 s21, s10, s18
540298 vadd.f32 s11, s7, s8
54029c vsub.f32 s2, s12, s16
5402a0 vsub.f32 s8, s7, s8
5402a4 vsub.f32 s19, s13, s9
5402a8 vadd.f32 s7, s16, s20
5402ac vsub.f32 s17, s10, s18
5402b0 vadd.f32 s2, s2, s20
5402b4 vsub.f32 s18, s18, s10
5402b8 vsub.f32 s12, s12, s20
5402bc vsub.f32 s10, s11, s21
5402c0 vsub.f32 s13, s13, s7
5402c4 vadd.f32 s11, s11, s21
5402c8 vadd.f32 s19, s19, s7
5402cc vadd.f32 s21, s9, s7
5402d0 vmov.f32 s7, s8
5402d4 vadd.f32 s12, s12, s16
5402d8 vadd.f32 s13, s13, s9
5402dc vsub.f32 s16, s10, s0
5402e0 vfms.f32 s7, s2, s23
5402e4 vmov.f32 s9, s8
5402e8 vsub.f32 s10, s10, s1
5402ec vfma.f32 s9, s2, s23
5402f0 vadd.f32 s1, s16, s1
5402f4 vmov.f32 s4, s6
5402f8 vmov.f32 s16, s7
5402fc vmov.f32 s2, s17
540300 vmov.f32 s20, s3
540304 vmov.f32 s8, s18
540308 vfma.f32 s4, s15, s23
54030c vfma.f32 s2, s12, s23
540310 vadd.f32 s22, s11, s21
540314 vfms.f32 s20, s12, s23
540318 vsub.f32 s11, s11, s21
54031c vfma.f32 s8, s12, s23
540320 vfms.f32 s16, s15, s23
540324 vstr s22, [ip]
540328 vadd.f32 s10, s10, s0
54032c vstr s11, [r1, #4]
540330 vsub.f32 s12, s9, s4
540334 vstr s13, [r0, #-4]
540338 vadd.f32 s0, s14, s2
54033c vadd.f32 s11, s17, s20
540340 vsub.f32 s14, s14, s2
540344 vadd.f32 s13, s3, s8
540348 vadd.f32 s9, s4, s9
54034c vadd.f32 s7, s7, s5
540350 vadd.f32 s15, s6, s16
540354 add lr, fp
540356 cmp sl, lr
540358 vstr s19, [r5]
54035c add ip, r3
54035e vstr s1, [r0]
540362 add r1, r3
540364 vstr s10, [r5, #4]
540368 add r0, r3
54036a vstr s0, [r4, #-4]
54036e add r5, r3
540370 vstr s14, [r6]
540374 vstr s11, [r7]
540378 vstr s13, [r2]
54037c vstr s12, [r4]
540380 vstr s9, [r6, #4]
540384 add r4, r3
540386 vstr s7, [r7, #4]
54038a add r6, r3
54038c vstr s15, [r2, #4]
540390 add r7, r3
540392 add r2, r3
540394 bhi.w #0x5401ec
5403fc add r8, r2
5403fe ldr r2, [sp, #0x3c]
540400 sub.w r1, r8, r8, lsl #2
540404 add.w r2, r2, r8, lsl #3
540408 vldr s29, [r2]
54040c add.w r2, r2, r8, lsl #3
540410 vldr s28, [r2]
540414 add.w r2, r2, r8, lsl #3
540418 vldr s27, [r2]
54041c add.w r2, r2, r8, lsl #3
540420 vldr s26, [r2]
540424 add.w r2, r2, r8, lsl #3
540428 vldr s25, [r2]
54042c add.w r2, r2, r8, lsl #3
540430 vldr s24, [r2]
540434 add.w r2, r2, r8, lsl #3
540438 vldr s22, [r2]
54043c vldr s21, [r2, #4]
540440 add.w r2, r2, r1, lsl #4
540444 vldr s20, [r2, #4]
540448 add.w r2, r2, r8, lsl #3
54044c vldr s15, [r2, #4]
540450 add.w r2, r2, r8, lsl #3
540454 vstr s15, [sp, #4]
540458 vldr s15, [r2, #4]
54045c add.w r2, r2, r8, lsl #3
540460 vstr s15, [sp, #8]
540464 vldr s15, [r2, #4]
540468 add.w r2, r2, r8, lsl #3
54046c vstr s15, [sp]
540470 vldr s15, [r2, #4]
540474 add.w r2, r2, r8, lsl #3
540478 vstr s15, [sp, #0xc]
54047c vldr s15, [r2, #4]
540490 vldr s12, [r5]
540494 vldr s14, [ip, #-4]
540498 vldr s15, [r6]
54049c vldr s11, [r0]
5404a0 vldr s7, [r4]
5404a4 vldr s8, [r7, #-4]
5404a8 vldr s9, [r2]
5404ac vldr s10, [r1]
5404b0 vsub.f32 s17, s14, s7
5404b4 vadd.f32 s1, s12, s15
5404b8 vadd.f32 s0, s10, s11
5404bc vadd.f32 s13, s14, s7
5404c0 vsub.f32 s7, s7, s14
5404c4 vadd.f32 s14, s8, s9
5404c8 vsub.f32 s10, s10, s11
5404cc vadd.f32 s6, s14, s13
5404d0 vsub.f32 s13, s14, s13
5404d4 vadd.f32 s14, s0, s1
5404d8 vsub.f32 s9, s8, s9
5404dc vadd.f32 s11, s6, s14
5404e0 vsub.f32 s8, s10, s12
5404e4 vstr s11, [r7, #-4]
5404e8 vsub.f32 s10, s10, s15
5404ec vmov.f32 s19, s9
5404f0 vadd.f32 s15, s8, s15
5404f4 vldr s5, [r1, #4]
5404f8 vadd.f32 s10, s10, s12
5404fc vsub.f32 s6, s6, s14
540500 vldr s12, [r0, #4]
540504 vfms.f32 s19, s15, s23
540508 vfma.f32 s9, s15, s23
54050c vldr s15, [sp]
540510 vldr s18, [r7]
540514 vldr s31, [r4, #4]
540518 vldr s3, [r6, #4]
54051c vldr s14, [ip]
540520 vldr s11, [r2, #4]
540524 vsub.f32 s8, s5, s12
540528 vnmul.f32 s2, s6, s15
54052c vldr s15, [r5, #4]
540530 vadd.f32 s4, s18, s11
540534 vadd.f32 s30, s15, s3
540538 vadd.f32 s12, s5, s12
54053c vsub.f32 s11, s18, s11
540540 vadd.f32 s5, s14, s31
540544 vsub.f32 s18, s14, s31
540548 vsub.f32 s14, s31, s14
54054c vsub.f32 s31, s8, s15
540550 vsub.f32 s8, s8, s3
540554 vadd.f32 s3, s31, s3
540558 vsub.f32 s31, s13, s30
54055c vsub.f32 s13, s13, s12
540560 vadd.f32 s8, s8, s15
540564 vadd.f32 s13, s30, s13
540568 vsub.f32 s15, s4, s5
54056c vadd.f32 s5, s4, s5
540570 vadd.f32 s4, s12, s30
540574 vmov.f32 s30, s11
540578 vadd.f32 s12, s31, s12
54057c vfms.f32 s30, s3, s23
540580 vfma.f32 s11, s3, s23
540584 vmov.f32 s31, s19
540588 vmov.f32 s3, s18
54058c vfms.f32 s31, s8, s23
540590 vfma.f32 s3, s8, s23
540594 vmov.f32 s16, s17
540598 vfma.f32 s14, s8, s23
54059c vmov.f32 s8, s30
5405a0 vfma.f32 s16, s10, s23
5405a4 vfma.f32 s7, s10, s23
5405a8 vfms.f32 s8, s10, s23
5405ac vsub.f32 s10, s15, s1
5405b0 vsub.f32 s15, s15, s0
5405b4 vadd.f32 s7, s30, s7
5405b8 vadd.f32 s14, s14, s19
5405bc vadd.f32 s18, s31, s18
5405c0 vsub.f32 s19, s5, s4
5405c4 vadd.f32 s1, s15, s1
5405c8 vadd.f32 s5, s5, s4
5405cc vldr s15, [sp, #0xc]
5405d0 vsub.f32 s4, s11, s16
5405d4 vadd.f32 s11, s16, s11
5405d8 vldr s16, [sp, #0x10]
5405dc vadd.f32 s30, s9, s3
5405e0 vadd.f32 s0, s0, s10
5405e4 vldr s31, [sp, #4]
5405e8 vsub.f32 s9, s9, s3
5405ec vmul.f32 s10, s15, s7
5405f0 vnmul.f32 s3, s13, s16
5405f4 vnmul.f32 s15, s18, s15
5405f8 vadd.f32 s8, s17, s8
5405fc vfma.f32 s15, s25, s7
540600 vnmul.f32 s17, s12, s31
540604 vldr s7, [sp]
540608 vfma.f32 s3, s24, s0
54060c vmul.f32 s0, s16, s0
540610 vfma.f32 s2, s26, s19
540614 vfma.f32 s17, s28, s1
540618 vfma.f32 s0, s24, s13
54061c vmul.f32 s7, s7, s19
540620 vldr s13, [sp, #8]
540624 vmul.f32 s1, s31, s1
540628 vstr s5, [r7]
54062c vfma.f32 s7, s26, s6
540630 vstr s2, [r2, #4]
540634 vfma.f32 s1, s28, s12
540638 vmul.f32 s6, s20, s4
54063c vmul.f32 s12, s13, s8
540640 vnmul.f32 s16, s30, s20
540644 vmul.f32 s2, s21, s11
540648 vnmul.f32 s5, s9, s21
54064c vnmul.f32 s13, s14, s13
540650 vfma.f32 s10, s25, s18
540654 vfma.f32 s12, s27, s14
540658 vfma.f32 s13, s27, s8
54065c vfma.f32 s6, s29, s30
540660 vfma.f32 s16, s29, s4
540664 vfma.f32 s2, s22, s9
540668 vfma.f32 s5, s22, s11
54066c add lr, fp
54066e cmp sl, lr
540670 vstr s7, [r2]
540674 add r7, r3
540676 vstr s1, [ip, #-4]
54067a vstr s17, [ip]
54067e add r2, r3
540680 vstr s0, [r4]
540684 vstr s3, [r4, #4]
540688 add ip, r3
54068a vstr s6, [r1]
54068e vstr s16, [r1, #4]
540692 add r4, r3
540694 vstr s2, [r6]
540698 add r1, r3
54069a vstr s5, [r6, #4]
54069e vstr s10, [r0]
5406a2 vstr s15, [r0, #4]
5406a6 add r6, r3
5406a8 vstr s12, [r5]
5406ac vstr s13, [r5, #4]
5406b0 add r0, r3
5406b2 add r5, r3
5406b4 bhi.w #0x540490
"""


def from_bits(u):
    return unpack("<f", pack("<I", u))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def rne(frac):
    # The adjacent three candidates include the nearest binary32 even if
    # the intermediate conversion to binary64 first rounded across a tie.
    if not frac:
        return 0.0
    u = bits(float(abs(frac)))
    rounded = min(
        (v for v in (u-1, u, u+1) if 0 <= v < 0x7F800000),
        key=lambda v: (abs(Fraction(from_bits(v))-abs(frac)), v & 1),
    )
    return from_bits(rounded | (0x80000000 if frac < 0 else 0))


def add(a, b):
    return rne(Fraction(a)+Fraction(b))


def sub(a, b):
    return rne(Fraction(a)-Fraction(b))


def mul(a, b):
    return rne(Fraction(a)*Fraction(b))


def fma(a, b, d):
    return rne(Fraction(a)*Fraction(b)+Fraction(d))


def sums(v):
    x04, x26 = add(v[0], v[4]), add(v[2], v[6])
    x15, x37 = add(v[1], v[5]), add(v[3], v[7])
    return add(x04,x26), add(x15,x37), sub(x04,x26), x15, x37


def differences(v):
    x15 = sub(v[1],v[5])
    return (
        sub(v[0],v[4]), sub(v[2],v[6]), sub(v[6],v[2]),
        add(sub(x15,v[7]),v[3]), add(sub(x15,v[3]),v[7]),
    )


def zero_group(v, t, fused=True):
    r, i = zip(*v, strict=True)
    er, odd_r, even_diff_r, r15, r37 = sums(r)
    ei, odd_i, even_diff_i, i15, i37 = sums(i)
    vr, ur, nr, pr, qr = differences(r)
    vi, ui, ni, pi, qi = differences(i)

    def mix(y, x, k):
        return fma(x,k,y) if fused else add(y,mul(x,k))

    a, b = mix(vr,qr,-t), mix(vr,qr,t)
    c, d = mix(nr,pr,t), mix(ur,pr,t)
    e, f = mix(vi,qi,-t), mix(vi,qi,t)
    g, h = mix(ui,pi,t), mix(ni,pi,t)
    return (
        (add(er,odd_r), add(ei,odd_i)),
        (add(b,g), sub(f,d)),
        (add(sub(even_diff_r,i37),i15), add(sub(even_diff_i,r15),r37)),
        (add(a,h), add(ur,mix(e,pr,-t))),
        (sub(er,odd_r), sub(ei,odd_i)),
        (add(ui,mix(a,pi,-t)), add(e,c)),
        (add(sub(even_diff_r,i15),i37), add(sub(even_diff_i,r37),r15)),
        (sub(b,g), add(d,f)),
    )


def twiddle(re, im, c, s):
    return (fma(re,c,mul(im,s)), fma(im,c,mul(-re,s)))


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ofs = va-0x00540000+0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (p, ins.mnemonic, ins.op_str)
    t = unpack_from("<f", image, 0x1C932C)[0]
    assert bits(t) == 0x3F3504F3
    # Eight finite complex inputs; round their decimal spelling independently.
    tenths = ((1,2), (3,-4), (-5,6), (7,-8), (-2,1), (4,3), (-6,-5), (8,7))
    data = [(rne(Fraction(r,10)), rne(Fraction(i,10))) for r,i in tenths]
    y = zero_group(data,t)
    assert tuple(tuple(map(bits,pair)) for pair in y) == (
        (0x3F800000,0x3E4CCCCE), (0xBE1F5EBE,0x3F3504F1), (0x3F800000,0x3F7FFFFF),
        (0xC016C2B9,0xBE65A576), (0xC059999A,0x3F19999A), (0x403D2920,0xBF3504F2),
        (0x3F800000,0xBF199998), (0x3F41714A,0x3F1FCFC5),
    )
    separate = zero_group(data,t,fused=False)
    assert tuple(map(bits,separate[1])) == (0xBE1F5EC2,0x3F3504F2)
    assert tuple(map(bits,zero_group([(1.,0.)]*8,t)[0])) == (0x41000000,0)
    # First nonzero branch, j=1, on equivalent grids for factors 1/2/4.
    c, s = unpack_from("<ff", image, 0x1E1EEC+8)
    assert (bits(c),bits(s)) == (0x3F7EC46D,0x3DC8BD36)
    assert unpack_from("<ff", image, 0x1E12EC+16) == (c,s)
    assert unpack_from("<ff", image, 0x1E16EC+32) == (c,s)
    assert tuple(map(bits,twiddle(*y[1],c,s))) == (0xBDAF42EB,0x3F380D8A)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor radix-8 butterfly verification failed: {error}\n")
    print("ok: eight ordered radix-8 outputs and the separately rounded sine product before FMA")


if __name__ == "__main__":
    main()
