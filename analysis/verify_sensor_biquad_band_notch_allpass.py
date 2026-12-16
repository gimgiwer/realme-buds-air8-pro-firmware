#!/usr/bin/env python3
"""Verify four local generated sensor biquad forms and a rounded small-angle example."""
from argparse import ArgumentParser
from cmath import exp
from fractions import Fraction
from hashlib import sha256
from math import cos, pi, sin
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import (
    add,
    bits,
    fma,
    from_bits,
    mul,
    rne,
    sub,
)

SINE = (0x2F2EC9D3,0xB2D72F34,0x3638EF1B,0xB9500D01,0x3C088889,0xBE2AAAAB)
COSINE = (0xAD47D74E,0x310F74F6,0xB493F27C,0x37D00D01,0xBAB60B61,0x3D2AAAAB)
BANDS = (
    (4,0x0054B4F0,(0x3E638E39,0x00000000,0xBE638E39)),
    (5,0x0054B56C,(0x3DE38E39,0x00000000,0xBDE38E39)),
    (6,0x0054B5E0,(0x3F638E39,0xBFC511A4,0x3F638E39)),
    (7,0x0054B648,(0x3F471C72,0xBFC511A4,0x3F800000)),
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
54b4f0 vmov s0, r2
54b4f4 vldr s2, [pc, #0xe4]
54b4f8 vcvt.f32.s32 s0, s0
54b4fc vmul.f32 s0, s0, s2
54b500 vmov s2, r1
54b504 vcvt.f32.s32 s2, s2
54b508 vdiv.f32 s18, s0, s2
54b50c vmov.f32 s0, s18
54b510 bl #0x54f5a4
54b514 vadd.f32 s2, s16, s16
54b518 vmov.f32 s24, #1.000000e+00
54b51c vdiv.f32 s16, s0, s2
54b520 vmov.f32 s2, #5.000000e-01
54b524 vmul.f32 s20, s0, s2
54b528 vmov.f32 s2, #-5.000000e-01
54b52c vmul.f32 s22, s0, s2
54b530 vmov.f32 s0, s18
54b534 vadd.f32 s26, s16, s24
54b538 bl #0x54f5a8
54b53c vmov.f32 s2, #-2.000000e+00
54b540 movs r0, #0
54b542 vmul.f32 s0, s0, s2
54b546 vdiv.f32 s4, s20, s26
54b54a vdiv.f32 s6, s22, s26
54b54e vdiv.f32 s8, s0, s26
54b552 vsub.f32 s2, s24, s16
54b556 str r0, [r4, #0xc]
54b558 vdiv.f32 s0, s2, s26
54b55c vstr s4, [r4, #8]
54b560 vstr s6, [r4, #0x10]
54b564 vstr s8, [r4]
54b568 b #0x54b9be
54b56c vmov s0, r2
54b570 vldr s2, [pc, #0x68]
54b574 vcvt.f32.s32 s0, s0
54b578 vmul.f32 s0, s0, s2
54b57c vmov s2, r1
54b580 vcvt.f32.s32 s2, s2
54b584 vdiv.f32 s18, s0, s2
54b588 vmov.f32 s0, s18
54b58c bl #0x54f5a4
54b590 vadd.f32 s2, s16, s16
54b594 vmov.f32 s20, #1.000000e+00
54b598 vdiv.f32 s16, s0, s2
54b59c vmov.f32 s0, s18
54b5a0 vadd.f32 s22, s16, s20
54b5a4 vneg.f32 s24, s16
54b5a8 bl #0x54f5a8
54b5ac vmov.f32 s2, #-2.000000e+00
54b5b0 movs r0, #0
54b5b2 vmul.f32 s0, s0, s2
54b5b6 vdiv.f32 s4, s16, s22
54b5ba vdiv.f32 s6, s24, s22
54b5be vdiv.f32 s8, s0, s22
54b5c2 vsub.f32 s2, s20, s16
54b5c6 str r0, [r4, #0xc]
54b5c8 vdiv.f32 s0, s2, s22
54b5cc vstr s4, [r4, #8]
54b5d0 vstr s6, [r4, #0x10]
54b5d4 vstr s8, [r4]
54b5d8 b #0x54b9be
54b5da nop
54b5e0 vmov s0, r2
54b5e4 vldr s2, [pc, #-0xc]
54b5e8 vcvt.f32.s32 s0, s0
54b5ec vmul.f32 s0, s0, s2
54b5f0 vmov s2, r1
54b5f4 vcvt.f32.s32 s2, s2
54b5f8 vdiv.f32 s18, s0, s2
54b5fc vmov.f32 s0, s18
54b600 bl #0x54f5a4
54b604 vadd.f32 s2, s16, s16
54b608 vdiv.f32 s16, s0, s2
54b60c vmov.f32 s0, s18
54b610 bl #0x54f5a8
54b614 vmov.f32 s2, #-2.000000e+00
54b618 vmul.f32 s0, s0, s2
54b61c vmov.f32 s2, #1.000000e+00
54b620 vadd.f32 s4, s16, s2
54b624 vsub.f32 s6, s2, s16
54b628 vdiv.f32 s2, s2, s4
54b62c vdiv.f32 s8, s0, s4
54b630 vdiv.f32 s0, s6, s4
54b634 vstr s2, [r4, #8]
54b638 vstr s2, [r4, #0x10]
54b63c vstr s8, [r4, #0xc]
54b640 vstr s8, [r4]
54b644 b #0x54b9be
54b648 vmov s0, r2
54b64c vldr s2, [pc, #0x384]
54b650 vcvt.f32.s32 s0, s0
54b654 vmul.f32 s0, s0, s2
54b658 vmov s2, r1
54b65c vcvt.f32.s32 s2, s2
54b660 vdiv.f32 s18, s0, s2
54b664 vmov.f32 s0, s18
54b668 bl #0x54f5a4
54b66c vadd.f32 s2, s16, s16
54b670 vmov.f32 s20, #1.000000e+00
54b674 vdiv.f32 s16, s0, s2
54b678 vmov.f32 s0, s18
54b67c vsub.f32 s22, s20, s16
54b680 bl #0x54f5a8
54b684 vmov.f32 s2, #-2.000000e+00
54b688 mov.w r0, #0x3f800000
54b68c vadd.f32 s4, s16, s20
54b690 vmul.f32 s2, s0, s2
54b694 vdiv.f32 s0, s22, s4
54b698 vdiv.f32 s2, s2, s4
54b69c str r0, [r4, #0x10]
54b69e vstr s0, [r4, #8]
54b6a2 vstr s2, [r4, #0xc]
54b6a6 vstr s2, [r4]
54b6aa b #0x54b9be
54b9be mov r0, r4
54b9c0 vstr s0, [r4, #4]
54b9c4 movs r1, #1
54ac00 ldr r0, [sp, #0x20]
54ac02 add.w r1, r2, fp
54ac06 str.w r0, [r2, fp]
54ac0a ldr r0, [sp, #0x24]
54ac0c adds r4, #1
54ac0e str r0, [r1, #4]
54ac10 ldr r0, [sp, #0x28]
54ac12 adds r6, #0x18
54ac14 str r0, [r1, #8]
54ac16 vldr s0, [sp, #0x18]
54ac1a add.w fp, fp, #0x14
54ac1e vneg.f32 s0, s0
54ac22 add.w sl, sl, #0x10
54ac26 vstr s0, [r1, #0xc]
54ac2a vldr s0, [sp, #0x1c]
54ac2e vneg.f32 s0, s0
54ac32 vstr s0, [r1, #0x10]
54f5a4 b.w #0x552878
54f5a8 b.w #0x5527f0
5527f0 vmov r3, s0
5527f4 ldr r2, [pc, #0x78]
5527f6 bic r3, r3, #0x80000000
5527fa cmp r3, r2
5527fc ble #0x552836
552836 vldr s1, [pc, #0x3c]
55283a b.w #0x55406c
552878 vmov r3, s0
55287c ldr r2, [pc, #0x7c]
55287e bic r3, r3, #0x80000000
552882 cmp r3, r2
552884 ble #0x5528c0
5528c0 movs r0, #0
5528c2 vldr s1, [pc, #0x3c]
5528c6 b.w #0x5547ec
55406c vmov r3, s0
554070 bic r3, r3, #0x80000000
554074 cmp.w r3, #0x32000000
554078 bge #0x5540d4
5540d4 vmul.f32 s14, s0, s0
5540d8 vldr s13, [pc, #0x74]
5540dc vldr s10, [pc, #0x74]
5540e0 vldr s11, [pc, #0x74]
5540e4 vfma.f32 s10, s14, s13
5540e8 vldr s12, [pc, #0x70]
5540ec vldr s15, [pc, #0x70]
5540f0 vldr s13, [pc, #0x70]
5540f4 ldr r2, [pc, #0x70]
5540f6 cmp r3, r2
5540f8 vfma.f32 s11, s10, s14
5540fc vfma.f32 s12, s11, s14
554100 vfma.f32 s15, s12, s14
554104 vfma.f32 s13, s15, s14
554108 vmul.f32 s13, s13, s14
55410c ble #0x5540ba
55410e ldr r2, [pc, #0x5c]
554110 cmp r3, r2
554112 bgt #0x55413e
554114 add.w r3, r3, #-0x1000000
554118 vmov.f32 s12, #1.000000e+00
55411c vmov s15, r3
554120 vsub.f32 s12, s12, s15
554124 vmov.f32 s11, #5.000000e-01
554128 vnmul.f32 s1, s1, s0
55412c vfnms.f32 s15, s14, s11
554130 vfma.f32 s1, s14, s13
554134 vsub.f32 s1, s15, s1
554138 vsub.f32 s0, s12, s1
55413c bx lr
5547ec vmov r3, s0
5547f0 bic r3, r3, #0x80000000
5547f4 cmp.w r3, #0x32000000
5547f8 bge #0x554804
554804 vmul.f32 s15, s0, s0
554808 vldr s10, [pc, #0x54]
55480c vldr s11, [pc, #0x54]
554810 vldr s12, [pc, #0x54]
554814 vfma.f32 s11, s15, s10
554818 vldr s13, [pc, #0x50]
55481c vldr s14, [pc, #0x50]
554820 vmul.f32 s10, s0, s15
554824 vfma.f32 s12, s11, s15
554828 vfma.f32 s13, s12, s15
55482c vfma.f32 s14, s13, s15
554830 cbnz r0, #0x554840
554832 vldr s13, [pc, #0x40]
554836 vfma.f32 s13, s15, s14
55483a vfma.f32 s0, s13, s10
55483e bx lr
"""


def div(a,b):
    return rne(Fraction(a)/Fraction(b))


def horner(z, words):
    p,*coefficients = map(from_bits,words)
    for constant in coefficients:
        p = fma(z,p,constant)
    return p


def small_angle(theta,sine,cosine):
    # This positive fixture takes the wrapper's zero-tail path and the
    # midpoint-range cosine compensation, not either range-reduction routine.
    assert 0x3E999999 < bits(theta) < 0x3F480000
    z = mul(theta,theta)
    s = fma(mul(z,theta),horner(z,sine),theta)
    qx = from_bits(bits(theta)-0x01000000)
    correction = fma(z,mul(z,horner(z,cosine)),0.0)
    half_minus_qx = fma(z,0.5,-qx)
    c = sub(sub(1.0,qx),sub(half_minus_qx,correction))
    return s,c


def math_row(which,s,c,q,rounded=False):
    rd = div if rounded else lambda a,b: a/b
    sm = add if rounded else lambda a,b: a+b
    df = sub if rounded else lambda a,b: a-b
    pr = mul if rounded else lambda a,b: a*b
    alpha = rd(s,sm(q,q))
    d = sm(1.,alpha)
    a1,a2 = rd(pr(c,-2.),d),rd(df(1.,alpha),d)
    if which == 4:
        b = rd(pr(s,0.5),d),0.0,rd(pr(s,-0.5),d)
    elif which == 5:
        b = rd(alpha,d),0.0,rd(-alpha,d)
    elif which == 6:
        b = rd(1.,d),a1,rd(1.,d)
    else:
        assert which == 7
        b = a2,a1,1.0
    return (a1,a2,*b)


def response(row,w):
    a1,a2,b0,b1,b2 = row
    z = exp(-1j*w)
    return abs((b0+b1*z+b2*z*z)/(1+a1*z+a2*z*z))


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
    assert unpack_from("<2I",image,0x1DB710) == unpack_from("<2I",image,0x1DB79C) == (0x3F490FD8,0)
    assert unpack_from("<6I",image,0x1DD700) == SINE
    assert unpack_from("<6I",image,0x1DCFF0) == COSINE
    assert unpack_from("<2I",image,0x1DD008) == (0x3E999999,0x3F480000)
    assert unpack_from("<I",image,0x1D447C) == unpack_from("<I",image,0x1D4874) == (0x40C90FDB,)
    two_pi = unpack_from("<f",image,0x1D447C)[0]
    theta = div(mul(4000.,two_pi),48000.)
    s,c = small_angle(theta,SINE,COSINE)
    assert (bits(theta),bits(s),bits(c)) == (0x3F060A92,0x3F000000,0x3F5DB3D8)
    assert bits(cos(theta)) == 0x3F5DB3D7
    ideal_center = pi/6
    expect_ideal = {4:(0,2,0),5:(0,1,0),6:(1,0,1),7:(1,1,1)}
    expect_actual = {4:2.000000134109295,5:1.0000000670546474,6:1.078575273442113e-6,7:1.0}
    for kind,va,numerator in BANDS:
        assert 0x0054B3D6+2*calls[kind-2] == va
        actual = math_row(kind,s,c,2.,rounded=True)
        assert tuple(map(bits,actual)) == (0xBFC511A4,0x3F471C72,*numerator)
        ideal = math_row(kind,sin(ideal_center),cos(ideal_center),2.)
        values = (response(ideal,0),response(ideal,ideal_center),response(ideal,pi))
        assert all(abs(a-b) < 5e-14 for a,b in zip(values,expect_ideal[kind],strict=True))
        assert abs(response(actual,ideal_center)-expect_actual[kind]) < 1e-12
        if kind == 7:
            assert all(abs(response(actual,pi*i/64)-1.0) < 5e-14 for i in range(65))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"sensor biquad band/notch/all-pass verification failed: {error}\n")
    print("ok: four sensor biquad forms and exact positive-frequency binary32 coefficient fixture")


if __name__ == "__main__":
    main()
