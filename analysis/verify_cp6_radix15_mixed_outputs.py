#!/usr/bin/env python3
"""Verify the eight remaining CP6 radix-15 outputs and join all fifteen local pairs."""

from argparse import ArgumentParser
from cmath import exp
from fractions import Fraction
from hashlib import sha256
from math import tau
from pathlib import Path
from struct import pack, unpack, unpack_from

import verify_cp6_radix15_fifth_harmonics as fifth
import verify_cp6_radix15_third_harmonics as third

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x02D13C, 0x039884, 0x00200B80
OPS = """
00203458 vpush {d8, d9, d10, d11, d12, d13, d14, d15}
0020345c vldr s14, [r0, #0x68]
00203460 vldr s31, [r0, #8]
00203464 vldr s30, [r0, #0x10]
00203468 vldr s0, [r0, #0x20]
0020346c vldr s19, [r0, #0x40]
00203470 vldr s16, [r0, #0x38]
00203474 vldr s29, [r0, #0x58]
00203478 vldr s8, [r0, #0x24]
0020347c vldr s28, [r0, #0x14]
00203480 vldr s15, [r0, #0x6c]
00203484 vldr s22, [r0, #0x5c]
00203488 vldr s21, [r0, #0x28]
0020348c vldr s24, [r0, #0x2c]
00203490 vldr s10, [r0, #0x18]
00203494 vldr s23, [r0, #0x30]
00203498 vldr s11, [r0, #0x1c]
0020349c vldr s27, [r0, #0x34]
002034a0 vldr s1, [r0, #0x70]
002034a4 vldr s4, [r0, #0xc]
002034a8 vldr s2, [r0, #0x44]
002034ac vldr s3, [r0, #0x3c]
002034b0 vldr s5, [r0, #0x74]
002034b4 vldr s9, [r0, #0x50]
002034b8 vldr s7, [r0, #0x54]
002034bc vldr s12, [r0, #0x60]
002034c0 vldr s17, [r0, #0x48]
002034c4 vldr s13, [r0, #0x64]
002034c8 vldr s18, [r0, #0x4c]
002034cc vadd.f32 s6, s31, s0
002034d0 vsub.f32 s0, s31, s0
002034d4 vadd.f32 s31, s30, s19
002034d8 vsub.f32 s19, s30, s19
002034dc vadd.f32 s30, s16, s14
002034e0 vsub.f32 s16, s16, s14
002034e4 vadd.f32 s14, s29, s1
002034e8 vsub.f32 s1, s29, s1
002034ec vadd.f32 s29, s4, s8
002034f0 vsub.f32 s4, s4, s8
002034f4 vadd.f32 s8, s28, s2
002034f8 vsub.f32 s2, s28, s2
002034fc vadd.f32 s28, s3, s15
00203500 vsub.f32 s3, s3, s15
00203504 vadd.f32 s15, s22, s5
00203508 vsub.f32 s5, s22, s5
0020350c vadd.f32 s22, s21, s9
00203510 vsub.f32 s9, s21, s9
00203514 vadd.f32 s21, s24, s7
00203518 vsub.f32 s7, s24, s7
0020351c vadd.f32 s24, s10, s12
00203520 vsub.f32 s12, s10, s12
00203524 vadd.f32 s10, s23, s17
00203528 vsub.f32 s17, s23, s17
0020352c vadd.f32 s23, s11, s13
00203530 vsub.f32 s13, s11, s13
00203534 vadd.f32 s11, s27, s18
00203538 vsub.f32 s18, s27, s18
0020353c vadd.f32 s27, s6, s31
00203540 vsub.f32 s6, s6, s31
00203544 vadd.f32 s31, s19, s16
00203548 vsub.f32 s19, s19, s16
0020354c sub sp, #0x20
0020354e vstr s19, [sp, #0xc]
00203552 vadd.f32 s19, s0, s1
00203556 vsub.f32 s1, s0, s1
0020355a vadd.f32 s0, s2, s3
0020355e vsub.f32 s3, s2, s3
00203562 vadd.f32 s16, s30, s14
00203566 vadd.f32 s2, s4, s5
0020356a vsub.f32 s14, s30, s14
0020356e vstr s3, [sp, #4]
00203572 vsub.f32 s30, s4, s5
00203576 vadd.f32 s3, s28, s15
0020357a vsub.f32 s5, s13, s0
0020357e vsub.f32 s28, s28, s15
00203582 vadd.f32 s17, s17, s19
00203586 vsub.f32 s15, s12, s31
0020358a vldr s13, [pc, #0x3c0]
0020358e vldr s26, [pc, #0x3c0]
00203592 vmul.f32 s12, s15, s13
00203596 vadd.f32 s15, s17, s15
0020359a vldr s13, [pc, #0x3b8]
0020359e vfma.f32 s12, s15, s26
002035a2 vadd.f32 s18, s18, s2
002035a6 vnmul.f32 s17, s13, s17
002035aa vldr s13, [pc, #0x3ac]
002035ae vstr s1, [sp, #8]
002035b2 vmul.f32 s13, s5, s13
002035b6 vstr s12, [sp, #0x18]
002035ba vadd.f32 s5, s18, s5
002035be vldr s12, [pc, #0x39c]
002035c2 vldr s4, [pc, #0x39c]
002035c6 vadd.f32 s1, s29, s8
002035ca vfma.f32 s13, s5, s12
002035ce vsub.f32 s8, s29, s8
002035d2 vnmul.f32 s18, s4, s18
002035d6 vadd.f32 s29, s27, s16
002035da vfma.f32 s17, s15, s26
002035de vsub.f32 s16, s27, s16
002035e2 vfma.f32 s18, s5, s12
002035e6 vmov.f32 s27, s13
002035ea vadd.f32 s5, s8, s28
002035ee vsub.f32 s15, s8, s28
002035f2 vldr s13, [pc, #0x370]
002035f6 vsub.f32 s8, s2, s0
002035fa vadd.f32 s4, s1, s3
002035fe vadd.f32 s22, s22, s29
00203602 vmul.f32 s8, s8, s13
00203606 vldr s13, [r0]
0020360a vstr s17, [sp, #0x1c]
0020360e vmov.f32 s26, s18
00203612 vadd.f32 s17, s21, s4
00203616 vadd.f32 s18, s24, s10
0020361a vsub.f32 s24, s24, s10
0020361e vadd.f32 s10, s22, s13
00203622 vldr s13, [r0, #4]
00203626 vsub.f32 s3, s1, s3
0020362a vadd.f32 s1, s23, s11
0020362e vsub.f32 s23, s23, s11
00203632 vadd.f32 s11, s17, s13
00203636 vldr s13, [pc, #0x330]
0020363a vadd.f32 s21, s6, s14
0020363e vsub.f32 s7, s5, s7
00203642 vsub.f32 s14, s6, s14
00203646 vmul.f32 s5, s5, s13
0020364a vldr s6, [pc, #0x320]
0020364e vldr s13, [pc, #0x320]
00203652 vsub.f32 s9, s21, s9
00203656 vsub.f32 s12, s15, s23
0020365a vmul.f32 s21, s21, s13
0020365e vmul.f32 s15, s15, s6
00203662 vsub.f32 s13, s14, s24
00203666 vmov.f32 s23, s8
0020366a vmul.f32 s14, s14, s6
0020366e vldr s6, [pc, #0x304]
00203672 vfma.f32 s23, s0, s6
00203676 vldr s6, [pc, #0x300]
0020367a vfnms.f32 s8, s2, s6
0020367e vmov.f32 s24, s8
00203682 vldr s8, [pc, #0x2f8]
00203686 vadd.f32 s10, s10, s18
0020368a vadd.f32 s11, s11, s1
0020368e vmul.f32 s13, s13, s8
00203692 vmul.f32 s12, s12, s8
00203696 vldr s6, [pc, #0x2e8]
0020369a vsub.f32 s8, s19, s31
0020369e vadd.f32 s2, s18, s29
002036a2 vmul.f32 s8, s8, s6
002036a6 vmov.f32 s18, #-1.500000e+00
002036aa vmov.f32 s6, s10
002036ae vmov.f32 s0, s11
002036b2 vfma.f32 s6, s22, s18
002036b6 vfma.f32 s0, s17, s18
002036ba vldr s22, [pc, #0x2c8]
002036be vmov.f32 s18, s8
002036c2 vfma.f32 s18, s31, s22
002036c6 vldr s22, [pc, #0x2c0]
002036ca vldr s28, [pc, #0x2c0]
002036ce vfnms.f32 s8, s19, s22
002036d2 vmov.f32 s22, s6
002036d6 vfms.f32 s6, s7, s28
002036da vfma.f32 s22, s7, s28
002036de vldr s7, [pc, #0x2b0]
002036e2 vmov.f32 s28, s0
002036e6 vfms.f32 s0, s9, s7
002036ea vmov.f32 s25, #-1.250000e+00
002036ee vstr s0, [r0, #0x2c]
002036f2 vmov.f32 s0, s13
002036f6 vfma.f32 s0, s2, s25
002036fa vstr s18, [sp, #0x10]
002036fe vfnms.f32 s13, s2, s25
00203702 vmov.f32 s18, s0
00203706 vldr s2, [pc, #0x28c]
0020370a vmov.f32 s0, s14
0020370e vadd.f32 s1, s1, s4
00203712 vfma.f32 s0, s3, s2
00203716 vfms.f32 s14, s3, s2
0020371a vmov.f32 s3, s12
0020371e vmov.f32 s20, #1.875000e+00
00203722 vstr s6, [r0, #0x28]
00203726 vfma.f32 s3, s1, s25
0020372a vmov.f32 s6, s5
0020372e vfma.f32 s28, s9, s7
00203732 vldr s31, [sp, #8]
00203736 vldr s19, [sp, #0xc]
0020373a vfnms.f32 s5, s29, s20
0020373e vfnms.f32 s12, s1, s25
00203742 vldr s9, [sp, #4]
00203746 vfma.f32 s6, s29, s20
0020374a vmov.f32 s17, s3
0020374e vmov.f32 s1, s15
00203752 vldr s3, [pc, #0x244]
00203756 vmov.f32 s29, s15
0020375a vfma.f32 s1, s16, s3
0020375e vfms.f32 s29, s16, s3
00203762 vstr s8, [sp, #0x14]
00203766 vldr s3, [pc, #0x234]
0020376a vadd.f32 s8, s31, s19
0020376e vadd.f32 s9, s30, s9
00203772 vmul.f32 s8, s8, s3
00203776 vmul.f32 s9, s9, s3
0020377a vmov.f32 s7, s21
0020377e vldr s3, [r0, #0x28]
00203782 vldr s15, [sp, #0x18]
00203786 vstr s22, [r0, #0x50]
0020378a vfma.f32 s7, s4, s20
0020378e vfnms.f32 s21, s4, s20
00203792 vadd.f32 s6, s6, s22
00203796 vldr s4, [sp, #0x1c]
0020379a vadd.f32 s22, s5, s3
0020379e vldr s16, [pc, #0x200]
002037a2 vldr s5, [r0, #0x2c]
002037a6 vmov.f32 s20, s8
002037aa vadd.f32 s3, s13, s27
002037ae vadd.f32 s21, s21, s5
002037b2 vfma.f32 s20, s19, s16
002037b6 vadd.f32 s5, s17, s4
002037ba vadd.f32 s7, s7, s28
002037be vsub.f32 s17, s17, s4
002037c2 vldr s25, [pc, #0x1e0]
002037c6 vadd.f32 s4, s12, s15
002037ca vmov.f32 s19, s9
002037ce vsub.f32 s12, s12, s15
002037d2 vldr s15, [sp, #4]
002037d6 vfnms.f32 s8, s31, s25
002037da vfma.f32 s19, s15, s16
002037de vsub.f32 s31, s22, s14
002037e2 vsub.f32 s16, s6, s0
002037e6 vadd.f32 s15, s29, s21
002037ea vadd.f32 s6, s0, s6
002037ee vadd.f32 s14, s14, s22
002037f2 vsub.f32 s0, s7, s1
002037f6 vadd.f32 s22, s10, s3
002037fa vadd.f32 s7, s1, s7
002037fe vsub.f32 s1, s21, s29
00203802 vldr s21, [sp, #0x10]
00203806 vadd.f32 s2, s18, s26
0020380a vfnms.f32 s9, s30, s25
0020380e vsub.f32 s18, s18, s26
00203812 vadd.f32 s25, s23, s20
00203816 vsub.f32 s13, s13, s27
0020381a vsub.f32 s20, s23, s20
0020381e vstr s22, [r0, #0x30]
00203822 vsub.f32 s23, s24, s8
00203826 vadd.f32 s22, s11, s4
0020382a vadd.f32 s8, s24, s8
0020382e vadd.f32 s24, s21, s19
00203832 vsub.f32 s19, s21, s19
00203836 vldr s21, [sp, #0x14]
0020383a vadd.f32 s27, s10, s13
0020383e vadd.f32 s26, s11, s12
00203842 vstr s22, [r0, #0x34]
00203846 vsub.f32 s22, s21, s9
0020384a vadd.f32 s9, s21, s9
0020384e vadd.f32 s21, s3, s16
00203852 vadd.f32 s16, s13, s16
00203856 vadd.f32 s3, s3, s31
0020385a vadd.f32 s13, s13, s31
0020385e vadd.f32 s31, s4, s0
00203862 vadd.f32 s0, s12, s0
00203866 vadd.f32 s4, s4, s1
0020386a vadd.f32 s12, s12, s1
0020386e vadd.f32 s1, s2, s14
00203872 vadd.f32 s14, s18, s14
00203876 vadd.f32 s30, s10, s18
0020387a vstr s10, [r0]
0020387e vstr s11, [r0, #4]
00203882 vadd.f32 s29, s11, s17
00203886 vadd.f32 s10, s10, s2
0020388a vadd.f32 s11, s11, s5
0020388e vadd.f32 s14, s14, s23
00203892 vadd.f32 s2, s2, s6
00203896 vadd.f32 s6, s18, s6
0020389a vadd.f32 s18, s5, s15
0020389e vadd.f32 s5, s5, s7
002038a2 vadd.f32 s15, s17, s15
002038a6 vadd.f32 s7, s17, s7
002038aa vstr s14, [r0, #0x40]
002038ae vadd.f32 s21, s21, s25
002038b2 vsub.f32 s16, s16, s25
002038b6 vadd.f32 s3, s3, s20
002038ba vsub.f32 s13, s13, s20
002038be vadd.f32 s31, s31, s24
002038c2 vsub.f32 s0, s0, s24
002038c6 vadd.f32 s4, s4, s19
002038ca vsub.f32 s12, s12, s19
002038ce vsub.f32 s1, s1, s23
002038d2 vsub.f32 s2, s2, s8
002038d6 vadd.f32 s6, s6, s8
002038da vsub.f32 s14, s18, s22
002038de vadd.f32 s15, s15, s22
002038e2 vsub.f32 s5, s5, s9
002038e6 vadd.f32 s7, s7, s9
002038ea vstr s21, [r0, #8]
002038ee vstr s30, [r0, #0x18]
002038f2 vstr s29, [r0, #0x1c]
002038f6 vstr s16, [r0, #0x20]
002038fa vstr s31, [r0, #0xc]
002038fe vstr s0, [r0, #0x24]
00203902 vstr s1, [r0, #0x10]
00203906 vstr s2, [r0, #0x38]
0020390a vstr s27, [r0, #0x48]
0020390e vstr s26, [r0, #0x4c]
00203912 vstr s28, [r0, #0x54]
00203916 vstr s3, [r0, #0x58]
0020391a vstr s4, [r0, #0x5c]
0020391e vstr s10, [r0, #0x60]
00203922 vstr s11, [r0, #0x64]
00203926 vstr s6, [r0, #0x68]
0020392a vstr s13, [r0, #0x70]
0020392e vstr s14, [r0, #0x14]
00203932 vstr s15, [r0, #0x44]
00203936 vstr s5, [r0, #0x3c]
0020393a vstr s7, [r0, #0x6c]
0020393e vstr s12, [r0, #0x74]
00203942 add sp, #0x20
00203944 vpop {d8, d9, d10, d11, d12, d13, d14, d15}
00203948 bx lr
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def word(x):
    return unpack("<I", pack("<f", x))[0]


def f32(x):
    return unpack("<f", pack("<I", word(x)))[0]


def fused(c, x, g):
    exact = Fraction(c) + Fraction(x) * Fraction(g)
    bridge = float(exact)
    require(Fraction(bridge) == exact, "binary64 bridge does not pre-round this finite fixture")
    return f32(bridge)


def padd(a, b):
    return tuple(f32(x+y) for x, y in zip(a, b, strict=True))


def psub(a, b):
    return tuple(f32(x-y) for x, y in zip(a, b, strict=True))


def remaining(x,k,third,fifth,base_skews):
    w0,w1=padd(padd(x[1],x[4]),padd(x[2],x[8])),padd(padd(x[7],x[13]),padd(x[11],x[14]))
    e0=psub(padd(x[1],x[4]),padd(x[2],x[8]))
    e1=psub(padd(x[7],x[13]),padd(x[11],x[14]))
    ws,wd,es,ed=padd(w0,w1),psub(w0,w1),padd(e0,e1),psub(e0,e1)
    h=(f32(es[1]*k[0x3968]),f32(es[0]*k[0x3970]))
    j_plus=tuple(fused(t,s,1.875) for t,s in zip(h,ws,strict=True))
    j_minus=tuple(fused(-t,s,1.875) for t,s in zip(h,ws,strict=True))
    t=tuple(f32(val*k[0x396c]) for val in ed)
    l_plus=(fused(t[0],wd[1],k[0x3994]),fused(t[1],wd[0],k[0x3998]))
    l_minus=(fused(t[0],wd[1],-k[0x3994]),fused(t[1],wd[0],-k[0x3998]))
    p_plus=padd(j_plus,third[2])
    p_minus=padd(j_minus,third[1])

    u0,u1=psub(x[1],x[4]),psub(x[11],x[14])
    v0,v1=psub(x[2],x[8]),psub(x[7],x[13])
    us,ud,vs,vd=padd(u0,u1),psub(u0,u1),padd(v0,v1),psub(v0,v1)
    a,b=psub(us,vs),padd(ud,vd)
    d=(f32(a[0]*k[0x3980]),f32(a[1]*k[0x3964]))
    e=tuple(f32(q*k[0x399c]) for q in b)
    n_plus=(fused(d[1],vs[1],k[0x3974]),fused(d[0],vs[0],k[0x3984]))
    n_minus=(fused(-d[1],us[1],k[0x3978]),fused(-d[0],us[0],k[0x3988]))
    o_plus=tuple(fused(q,s,k[0x39a0]) for q,s in zip(e,vd,strict=True))
    o_minus=tuple(fused(-q,s,k[0x39a4]) for q,s in zip(e,ud,strict=True))
    q1,q2=padd(n_plus,o_plus),psub(n_plus,o_plus)
    q3,q4=padd(n_minus,o_minus),psub(n_minus,o_minus)

    a0,a1=padd(fifth[0],base_skews[0]),psub(fifth[0],base_skews[0])
    b0,b1=padd(fifth[1],base_skews[1]),psub(fifth[1],base_skews[1])
    y1=padd(padd(b0,psub(p_plus,l_plus)),q1)
    y4=psub(padd(b1,psub(p_plus,l_plus)),q1)
    y11=padd(padd(b0,psub(p_minus,l_minus)),q2)
    y14=psub(padd(b1,psub(p_minus,l_minus)),q2)
    y2=psub(padd(a0,padd(p_minus,l_minus)),q4)
    y8=padd(padd(a1,padd(p_minus,l_minus)),q4)
    y7=psub(padd(a0,padd(p_plus,l_plus)),q3)
    y13=padd(padd(a1,padd(p_plus,l_plus)),q3)
    return (b1, p_plus, l_plus, q1), dict(zip((1,2,4,7,8,11,13,14),(y1,y2,y4,y7,y8,y11,y13,y14),strict=True))


def skews(x, params):
    krb, krs, kra, kib, kis, kia, _ = params
    d0 = padd(psub(x[6], x[9]), padd(psub(x[1], x[4]), psub(x[11], x[14])))
    d1 = psub(psub(x[3], x[12]), padd(psub(x[2], x[8]), psub(x[7], x[13])))
    s = padd(d0, d1)
    a = (fused(-f32(d0[1]*kia), s[1], kis), fused(-f32(d0[0]*kra), s[0], krs))
    b = (fused(f32(d1[1]*kib), s[1], kis), fused(f32(d1[0]*krb), s[0], krs))
    return a, b


def joined(x, constants, g, m, other):
    y3 = third.subset(x, g, m)
    y5, (_, _, _, center_plus, center_minus) = fifth.subset(x, other)
    aux, out = remaining(x, constants, y3, (center_plus, center_minus), skews(x, other))
    require(len(out) == 8 and not (set(out) & {0, 3, 5, 6, 9, 10, 12}), "disjoint remaining slots")
    out.update(zip((0, 5, 10), y3, strict=True))
    out.update(zip((3, 6, 9, 12), y5, strict=True))
    require(set(out) == set(range(15)), "complete natural local output")
    return [out[k] for k in range(15)], aux


def host_examples(constants, g, m, other):
    x = [(0, 0)] * 15
    x[1] = (1, 0)
    y, (b1, p, l, q) = joined(x, constants, g, m, other)
    require(word(y[4][0]) == 0xBDD612F8, "one round before adding b1")
    alt = psub(psub(padd(b1, p), l), q)
    require(word(alt[0]) == 0xBDD61300, "reassociated negative real word differs")
    require(word(y[1][1]) == 0xBED03FCC and word(y[14][1]) == 0x3ED03FCC, "forward paired signs")

    mixed = tuple(((19*j+3) % 13 - 6, (7*j+1) % 11 - 5) for j in range(15))
    ys, _ = joined(mixed, constants, g, m, other)
    for k, (real, imag) in enumerate(ys):
        direct = sum(complex(*p) * exp(-1j*tau*n*k/15) for n, p in enumerate(mixed))
        require(max(abs(real-direct.real), abs(imag-direct.imag)) < 5e-6,
                f"same-bin direct DFT on mixed vector at {k}")


def off(addr):
    p = addr - EXEC + FILE_START
    require(FILE_START <= p < FILE_END, "CP6 instruction alias")
    return p


def insns(cs, data, lo, hi):
    return list(cs.disasm(data[off(lo):off(hi)], lo))


def verify(data):
    from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        p = off(addr)
        insn = next(cs.disasm(data[p:p+4], addr, count=1), None)
        actual = f"{insn.mnemonic} {insn.op_str}".rstrip() if insn else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")

    third.verify(data)
    fifth.verify(data)
    instructions = insns(cs, data, 0x203458, 0x20394A)
    stores = [i for i in instructions if i.mnemonic == "vstr" and "[r0" in i.op_str]
    store_offsets = [int(i.op_str.rsplit("#", 1)[-1][:-1], 0) if "#" in i.op_str else 0
                     for i in stores]
    require(sorted(store_offsets) == list(range(0, 120, 4)), "all thirty natural destination words")
    require(instructions[-1].mnemonic == "bx" and instructions[-1].op_str == "lr", "exact return")

    words = {
        0x3964: 0xBF61B5A4, 0x3968: 0x3F8A9067, 0x396C: 0xBF56A99B,
        0x3970: 0xBF8A9067, 0x3974: 0x3F0B7F05, 0x3978: 0xC013BA93,
        0x3980: 0x3F61B5A4, 0x3984: 0xBF0B7F05, 0x3988: 0x4013BA93,
        0x3994: 0xBEF7DEF6, 0x3998: 0x3EF7DEF6, 0x399C: 0x3F02503F,
        0x39A0: 0x3EA11388, 0x39A4: 0x3FAA9521,
    }
    const = {}
    for suffix, value in words.items():
        p = off(0x00200000 + suffix)
        require(unpack_from("<I", data, p)[0] == value, f"exact signed binary32 word {p:#x}")
        const[suffix] = unpack_from("<f", data, p)[0]

    m, g = unpack_from("<ff", data, 0x02FF48)
    other = (*unpack_from("<6f", data, 0x02FF08), *unpack_from("<f", data, 0x02FF38))
    host_examples(const, g, m, other)
    print("CP6 radix-15: exact eight remaining pairs and all fifteen destinations checked against direct DFT")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
