#!/usr/bin/env python3
"""Verify Sensor gain-dependent peak/shelf forms and exact local rounded examples."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import cos, pi, sin, sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_base10_approximations import exp_like, rational
from verify_sensor_biquad_band_notch_allpass import (
    COSINE,
    SINE,
    div,
    response,
    small_angle,
)
from verify_sensor_complex_fft_radix8_butterfly import add, bits, from_bits, mul, sub

GAIN_LITERALS = (0x3DAA152D,0,0xC2FC0000,0x42F28C51,0x409AF5F8,0x41DDD2FE,0xBFBEBC8D,0x4B000000)
DISPATCH = ((8,0x0054B6AC), (9,0x0054B788), (10,0x0054B8A4))
EXPECTED = (
    (-6,0x3F353C40,0x3F185512,(
        (0xBF93DA5D,0x3EAAE755,0x3F5576FB,0xBF93DA5D,0x3EFFF95D),
        (0xBF943C10,0x3ED6C6FF,0x3F61F440,0xBF9C945F,0x3EF17D40),
        (0xBFB16686,0x3F08CCEA,0x3F115DEE,0xBF2858D1,0x3E73EB09),
    )),
    (0,0x3F800000,0x3F350BF3,(
        (0xBFA3C958,0x3EF47F54,0x3F800000,0xBFA3C958,0x3EF47F54),
    )*3),
    (6,0x3FB4CE40,0x3F572CC5,(
        (0xBFB15092,0x3F197DA7,0x3F9981A1,0xBFB15092,0x3ECCF4C9),
        (0xBFB166A2,0x3F08CD0A,0x3F91056D,0xBFA7F22A,0x3EF3563E),
        (0xBF943BEC,0x3ED6C6BE,0x3FE16B8A,0xC01C35B9,0x3F70EB5A),
    )),
)
OPS = """
54b3bc push {r4, lr}
54b3be vpush {d8, d9, d10, d11, d12, d13}
54b3c2 subs r3, #2
54b3c4 cmp r3, #8
54b3c6 mov r4, r0
54b3c8 bhi #0x54b460
54b3ca vmov.f32 s16, s1
54b3ce vmov.f32 s18, s0
54b3d2 tbh [pc, r3, lsl #1]
54b6ac vmov s0, r2
54b6b0 vldr s2, [pc, #0x320]
54b6b4 vcvt.f32.s32 s0, s0
54b6b8 vmul.f32 s0, s0, s2
54b6bc vmov s2, r1
54b6c0 vcvt.f32.s32 s2, s2
54b6c4 vdiv.f32 s20, s0, s2
54b6c8 vmov.f32 s0, s20
54b6cc bl #0x54f5a4
54b6d0 vldr s2, [pc, #0x304]
54b6d4 vldr s4, [pc, #0x308]
54b6d8 vmul.f32 s2, s18, s2
54b6dc vldr s6, [pc, #0x2fc]
54b6e0 vcmp.f32 s2, #0
54b6e4 vmaxnm.f32 s2, s2, s4
54b6e8 vmov.f32 s18, #1.000000e+00
54b6ec vrintz.f32 s4, s2
54b6f0 vmrs apsr_nzcv, fpscr
54b6f4 it lt
54b6f6 vmov.f32 s6, s18
54b6fa vsub.f32 s4, s2, s4
54b6fe vldr s8, [pc, #0x2ec]
54b702 vadd.f32 s4, s4, s6
54b706 vldr s6, [pc, #0x2e0]
54b70a vsub.f32 s6, s6, s4
54b70e vdiv.f32 s6, s8, s6
54b712 vadd.f32 s8, s16, s16
54b716 vdiv.f32 s16, s0, s8
54b71a vldr s0, [pc, #0x2c8]
54b71e vldr s8, [pc, #0x2d0]
54b722 vadd.f32 s0, s2, s0
54b726 vmul.f32 s2, s4, s8
54b72a vadd.f32 s0, s0, s2
54b72e vldr s2, [pc, #0x2c4]
54b732 vadd.f32 s0, s0, s6
54b736 vmul.f32 s0, s0, s2
54b73a vcvt.u32.f32 s22, s0
54b73e vmov.f32 s0, s20
54b742 vmul.f32 s24, s16, s22
54b746 vadd.f32 s26, s24, s18
54b74a bl #0x54f5a8
54b74e vdiv.f32 s2, s16, s22
54b752 vmov.f32 s4, #-2.000000e+00
54b756 vmul.f32 s0, s0, s4
54b75a vsub.f32 s4, s18, s24
54b75e vadd.f32 s6, s2, s18
54b762 vsub.f32 s2, s18, s2
54b766 vdiv.f32 s8, s26, s6
54b76a vdiv.f32 s10, s0, s6
54b76e vdiv.f32 s4, s4, s6
54b772 vdiv.f32 s0, s2, s6
54b776 vstr s8, [r4, #8]
54b77a vstr s10, [r4, #0xc]
54b77e vstr s10, [r4]
54b782 vstr s4, [r4, #0x10]
54b786 b #0x54b9be
54b788 vmov s0, r2
54b78c vldr s2, [pc, #0x244]
54b790 vcvt.f32.s32 s0, s0
54b794 vmul.f32 s0, s0, s2
54b798 vmov s2, r1
54b79c vcvt.f32.s32 s2, s2
54b7a0 vdiv.f32 s20, s0, s2
54b7a4 vmov.f32 s0, s20
54b7a8 bl #0x54f5a4
54b7ac vldr s2, [pc, #0x228]
54b7b0 vldr s6, [pc, #0x22c]
54b7b4 vmul.f32 s2, s18, s2
54b7b8 vldr s8, [pc, #0x220]
54b7bc vcmp.f32 s2, #0
54b7c0 vmaxnm.f32 s2, s2, s6
54b7c4 vmov.f32 s4, #1.000000e+00
54b7c8 vrintz.f32 s6, s2
54b7cc vmrs apsr_nzcv, fpscr
54b7d0 it lt
54b7d2 vmov.f32 s8, s4
54b7d6 vsub.f32 s6, s2, s6
54b7da vldr s10, [pc, #0x210]
54b7de vadd.f32 s6, s6, s8
54b7e2 vldr s8, [pc, #0x204]
54b7e6 vldr s12, [pc, #0x208]
54b7ea vsub.f32 s8, s8, s6
54b7ee vmul.f32 s6, s6, s12
54b7f2 vdiv.f32 s8, s10, s8
54b7f6 vldr s10, [pc, #0x1ec]
54b7fa vadd.f32 s22, s16, s16
54b7fe vadd.f32 s2, s2, s10
54b802 vmov.f32 s16, s0
54b806 vadd.f32 s2, s2, s6
54b80a vldr s6, [pc, #0x1e8]
54b80e vmov.f32 s0, s20
54b812 vadd.f32 s2, s2, s8
54b816 vmul.f32 s2, s2, s6
54b81a vcvt.u32.f32 s18, s2
54b81e vmov.f32 s2, #-1.000000e+00
54b822 vadd.f32 s24, s18, s4
54b826 vadd.f32 s26, s18, s2
54b82a bl #0x54f5a8
54b82e vsqrt.f32 s2, s18
54b832 vmul.f32 s4, s26, s0
54b836 vmul.f32 s0, s24, s0
54b83a vsub.f32 s6, s24, s4
54b83e vsub.f32 s8, s26, s0
54b842 vadd.f32 s4, s4, s24
54b846 vadd.f32 s8, s8, s8
54b84a vadd.f32 s0, s0, s26
54b84e vmov.f32 s14, #-2.000000e+00
54b852 vmul.f32 s8, s18, s8
54b856 vmul.f32 s0, s0, s14
54b85a vadd.f32 s2, s2, s2
54b85e vmul.f32 s2, s16, s2
54b862 vdiv.f32 s2, s2, s22
54b866 vadd.f32 s10, s2, s6
54b86a vsub.f32 s6, s6, s2
54b86e vmul.f32 s10, s10, s18
54b872 vmul.f32 s6, s6, s18
54b876 vadd.f32 s12, s2, s4
54b87a vsub.f32 s2, s4, s2
54b87e vdiv.f32 s4, s10, s12
54b882 vdiv.f32 s8, s8, s12
54b886 vdiv.f32 s6, s6, s12
54b88a vdiv.f32 s10, s0, s12
54b88e vdiv.f32 s0, s2, s12
54b892 vstr s4, [r4, #8]
54b896 vstr s8, [r4, #0xc]
54b89a vstr s6, [r4, #0x10]
54b89e vstr s10, [r4]
54b8a2 b #0x54b9be
54b8a4 vmov s0, r2
54b8a8 vldr s2, [pc, #0x128]
54b8ac vcvt.f32.s32 s0, s0
54b8b0 vmul.f32 s0, s0, s2
54b8b4 vmov s2, r1
54b8b8 vcvt.f32.s32 s2, s2
54b8bc vdiv.f32 s20, s0, s2
54b8c0 vmov.f32 s0, s20
54b8c4 bl #0x54f5a4
54b8c8 vldr s2, [pc, #0x10c]
54b8cc vldr s6, [pc, #0x110]
54b8d0 vmul.f32 s2, s18, s2
54b8d4 vldr s8, [pc, #0x104]
54b8d8 vcmp.f32 s2, #0
54b8dc vmaxnm.f32 s2, s2, s6
54b8e0 vmov.f32 s4, #1.000000e+00
54b8e4 vrintz.f32 s6, s2
54b8e8 vmrs apsr_nzcv, fpscr
54b8ec it lt
54b8ee vmov.f32 s8, s4
54b8f2 vsub.f32 s6, s2, s6
54b8f6 vldr s10, [pc, #0xf4]
54b8fa vadd.f32 s6, s6, s8
54b8fe vldr s8, [pc, #0xe8]
54b902 vldr s12, [pc, #0xec]
54b906 vsub.f32 s8, s8, s6
54b90a vmul.f32 s6, s6, s12
54b90e vdiv.f32 s8, s10, s8
54b912 vldr s10, [pc, #0xd0]
54b916 vadd.f32 s22, s16, s16
54b91a vadd.f32 s2, s2, s10
54b91e vmov.f32 s16, s0
54b922 vadd.f32 s2, s2, s6
54b926 vldr s6, [pc, #0xcc]
54b92a vmov.f32 s0, s20
54b92e vadd.f32 s2, s2, s8
54b932 vmul.f32 s2, s2, s6
54b936 vcvt.u32.f32 s18, s2
54b93a vmov.f32 s2, #-1.000000e+00
54b93e vadd.f32 s24, s18, s4
54b942 vadd.f32 s26, s18, s2
54b946 bl #0x54f5a8
54b94a vsqrt.f32 s2, s18
54b94e vmul.f32 s4, s26, s0
54b952 vmul.f32 s0, s24, s0
54b956 vadd.f32 s6, s4, s24
54b95a vmov.f32 s10, #-2.000000e+00
54b95e vmul.f32 s10, s18, s10
54b962 vadd.f32 s12, s0, s26
54b966 vsub.f32 s4, s24, s4
54b96a vsub.f32 s0, s26, s0
54b96e vmul.f32 s10, s10, s12
54b972 vadd.f32 s0, s0, s0
54b976 vadd.f32 s2, s2, s2
54b97a vmul.f32 s2, s16, s2
54b97e vdiv.f32 s2, s2, s22
54b982 vadd.f32 s8, s2, s6
54b986 vsub.f32 s6, s6, s2
54b98a vmul.f32 s8, s8, s18
54b98e vmul.f32 s6, s6, s18
54b992 vadd.f32 s12, s2, s4
54b996 vsub.f32 s2, s4, s2
54b99a vdiv.f32 s4, s8, s12
54b99e vdiv.f32 s8, s10, s12
54b9a2 vdiv.f32 s6, s6, s12
54b9a6 vdiv.f32 s10, s0, s12
54b9aa vdiv.f32 s0, s2, s12
54b9ae vstr s4, [r4, #8]
54b9b2 vstr s8, [r4, #0xc]
54b9b6 vstr s6, [r4, #0x10]
54b9ba vstr s10, [r4]
54b9be mov r0, r4
54b9c0 vstr s0, [r4, #4]
54b9c4 movs r1, #1
"""


def r_sqrt(x):
    # Compare against the squared exact midpoint between adjacent f32 words.
    u = bits(sqrt(x))
    q = Fraction(x)
    lo = u-1 if rational(u)**2 > q else u
    hi = lo+1
    mid = (rational(lo)+rational(hi))/2
    if q < mid**2:
        return from_bits(lo)
    if q > mid**2:
        return from_bits(hi)
    return from_bits(lo if lo % 2 == 0 else hi)


def rows(a,s,c,q,rounded=False):
    ad,su,mu,di,sq = (add,sub,mul,div,r_sqrt) if rounded else (
        lambda x,y: x+y, lambda x,y: x-y, lambda x,y: x*y, lambda x,y: x/y, sqrt,
    )
    two_q = ad(q,q)
    alpha = di(s,two_q)
    pa,ma = mu(alpha,a),di(alpha,a)
    common = mu(-2.,c)
    d8 = ad(ma,1.)
    peak = tuple(di(v,d8) for v in (common,su(1.,ma),ad(pa,1.),common,su(1.,pa)))

    root = sq(a)
    beta = di(mu(s,ad(root,root)),two_q)
    p,m = ad(a,1.),su(a,1.)
    pc,mc = mu(p,c),mu(m,c)
    plus,minus = ad(mc,p),su(p,mc)
    midsum,middiff = ad(pc,m),su(m,pc)
    d9 = ad(beta,plus)
    d10 = ad(beta,minus)
    low = tuple(di(v,d9) for v in (
        mu(-2.,midsum),su(plus,beta),mu(ad(beta,minus),a),mu(a,ad(middiff,middiff)),mu(su(minus,beta),a),
    ))
    high = tuple(di(v,d10) for v in (
        ad(middiff,middiff),su(minus,beta),mu(ad(beta,plus),a),mu(mu(-2.,a),midsum),mu(su(plus,beta),a),
    ))
    return beta,(peak,low,high)


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p,expected = line.split(maxsplit=1)
        va = int(p,16)
        ofs = va-0x00540000+0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert (ins.mnemonic + " " + ins.op_str).strip() == expected, (p, ins.mnemonic,ins.op_str)
    calls = unpack_from("<9H",image,0x1D4276)
    for kind,va in DISPATCH:
        assert 0x0054B3D6+2*calls[kind-2] == va
    assert unpack_from("<9I",image,0x1D4874) == (0x40C90FDB,*GAIN_LITERALS)
    assert unpack_from("<6I",image,0x1DD700) == SINE
    assert unpack_from("<6I",image,0x1DCFF0) == COSINE
    gwords = tuple(map(rational,GAIN_LITERALS))
    theta = div(mul(4000.,from_bits(0x40C90FDB)),48000.)
    s,c = small_angle(theta,SINE,COSINE)
    assert (bits(theta),bits(s),bits(c)) == (0x3F060A92,0x3F000000,0x3F5DB3D8)
    q = from_bits(0x3F34FDF4)
    for g,aw,bw,want_rows in EXPECTED:
        a = float(exp_like(Fraction(g),gwords)[0])
        beta,built = rows(a,s,c,q,rounded=True)
        assert (bits(a),bits(beta)) == (aw,bw)
        assert tuple(tuple(map(bits,row)) for row in built) == want_rows
        center = pi/6
        ideal_a = 10**(g/40)
        _,ideal_rows = rows(ideal_a,sin(center),cos(center),q)
        expectations = ((1.,ideal_a**2,1.),(ideal_a**2,ideal_a,1.),(1.,ideal_a,ideal_a**2))
        for ideal,actual,want in zip(ideal_rows,built,expectations,strict=True):
            pts = (0.,center,pi)
            assert all(abs(response(ideal,w)-y) < 1e-13 for w,y in zip(pts,want,strict=True))
            assert all(abs(response(actual,w)-y) < 2.5e-5 for w,y in zip(pts,want,strict=True))
        if g == 0:
            assert all((1.,row[0],row[1]) == row[2:] for row in built)
        if g == 6:
            aq = div(s,add(q,q))
            assert bits(mul(add(r_sqrt(a),r_sqrt(a)),aq)) == 0x3F572CC6
            assert bits(beta) == 0x3F572CC5


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"sensor peak/shelf verification failed: {error}\n")
    print("ok: Sensor peak and shelf type rows, exact gain-word construction, and synthetic rounded responses")


if __name__ == "__main__":
    main()
