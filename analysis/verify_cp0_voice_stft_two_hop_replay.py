#!/usr/bin/env python3
"""Check the nominal two-hop Vocplus STFT composition with synthetic bins unchanged."""

from argparse import ArgumentParser
from collections import Counter
from fractions import Fraction as Q
from pathlib import Path
from struct import unpack_from

import verify_cp0_fft_stock_coefficient_generation as coeff
import verify_cp0_real_fft_forward_inverse as fft
import verify_xip_f32_eq_trig_kernels as trig
import verify_xip_f32_medium_angle_reduction as reduction
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

H, L, N = 240, 480, 512
WORDS = (
    (0x0C108806, 0x0F0954, 0x0C1089A9),
    (0x0C10880E, 0x0F0958, 0x0C1089D1),
    (0x0C108910, 0x0F0960, 0x40C90FDB),
    (0x0C1B5E32, 0x19DE3C, 0x002081F5),
    (0x0C1B6632, 0x19E63C, 0x002081D9),
)
SIG = (
    (
        "e869d88025636c54c7ddf5d00a9a51b8a371288652f538ccad25f8290d6423b6",
        "8afe867fbe63bfb6b7476fdf978bb14faf3ddc20ca4076f86457a13ba6da516f",
        "3f6119aa47bbadc04a4696db4b3e6407c954acda0eccf156db227f33e444d8e3",
        "36f9c74df43104e9e2f63799727c68758771b304f4fc8148b453d46b4d26f87b",
        "844016b196f4fecf305ac9bd2d259463856db8351eb486b8f7ed464b417ff326",
    ),
    (
        "c1d25608233334ed348eef6a1b4448e960f9c6c3e302244eebca7441334b986b",
        "0457bf4413a3730eb5b63a37cdd30bf9e2e5eea18288cd1119e312df0faef205",
        "8595614776b2ca665350b4dbf813389fabea168e95f8fc247c0f7c626592bfc6",
        "bedcd9d6a0c0759273122314444e6ea88f95d73e93650a2a71da5c3a5f5f42da",
        "fc9d771ea5768cdae94d4fad7f5aac42987b266e8edf118826c74ceaec52456f",
    ),
)

OPS = """
0c107cb6 ldrh.w r2, [r8, #0x10]
0c107cba ldr r0, [r3]
0c107cbc ldr.w r7, [r4, #0x84]
0c107cc0 cmp r2, #0xf0
0c107cc2 beq.w #0xc107e8a
0c107cc6 cmp.w r2, #0x100
0c107cca beq.w #0xc107e8a
0c107cce cmp r2, #0x78
0c107cd0 beq.w #0xc107e9c
0c107cd4 cmp r2, #0x80
0c107cd6 beq.w #0xc107e9c
0c107cda lsls r1, r2, #1
0c107cdc uxth r1, r1
0c107cde strh.w r1, [r4, #0x4e]
0c107ce2 strh.w r2, [r4, #0x4c]
0c1084ec orrs r3, r0
0c1084ee add r0, sp, #0xc
0c1084f0 bl #0xc106c80
0c1084f4 mov r2, r6
0c1084f6 movw r1, #0x403
0c1084fa add r0, sp, #0xc
0c1084fc bl #0xc1083e0
0c108500 lsls r3, r5, #1
0c108502 uxth r1, r3
0c108504 str r0, [r4, #4]
0c108506 movw r2, #0x403
0c10850a add r0, sp, #0xc
0c10850c bl #0xc1087e8
0c108510 ldr r3, [r4, #4]
0c108534 ldrh.w ip, [r1, #4]
0c108538 push.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c10853c mov r4, r1
0c10853e movw r1, #0x403
0c108542 cmp ip, r1
0c108544 beq #0xc10854a
0c108546 pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c10854a ldrsh.w sb, [r4, #6]
0c10854e ldr r1, [r2]
0c108550 ldrsh.w sl, [r4, #8]
0c108554 mov r5, r3
0c108556 ldr r3, [r4]
0c108558 mov r7, r0
0c10855a add.w r8, r3, sb, lsl #2
0c10855e lsl.w fp, sb, #2
0c108562 mov r2, fp
0c108564 mov r6, r0
0c108566 mov r0, r8
0c108568 bl #0xc1b6510
0c10856c ldr r0, [r7], #0x10
0c108570 ldr r1, [r4]
0c108572 mov r2, r7
0c108574 bl #0xc108964
0c108578 sub.w sl, sl, sb, lsl #1
0c10857c ldr r0, [r4]
0c10857e mov r2, fp
0c108580 mov r1, r8
0c108582 bl #0xc1b56b0
0c108586 cmp.w sl, #0
0c10858a bgt #0xc10859a
0c10858c ldr r0, [r6, #4]
0c10858e mov r2, r5
0c108590 mov r1, r7
0c108592 pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c108596 b.w #0xc108434
0c10859a ldr r0, [r6, #0x10]
0c10859c lsl.w r2, sl, #2
0c1085a0 add.w r0, r0, sb, lsl #3
0c1085a4 movs r1, #0
0c1085a6 bl #0xc1b6530
0c1085aa b #0xc10858c
0c1085ac push.w {r4, r5, r6, r7, r8, lr}
0c1085b0 mov r4, r1
0c1085b2 ldrh r1, [r1, #4]
0c1085b4 movw ip, #0x804
0c1085b8 cmp r1, ip
0c1085ba sub sp, #8
0c1085bc bne #0xc1085d0
0c1085be mov r5, r0
0c1085c0 ldrh r0, [r2, #8]
0c1085c2 cmp r0, r1
0c1085c4 bne #0xc1085d0
0c1085c6 ldrh r0, [r3, #8]
0c1085c8 movw r1, #0x403
0c1085cc cmp r0, r1
0c1085ce beq #0xc1085d6
0c1085d0 add sp, #8
0c1085d2 pop.w {r4, r5, r6, r7, r8, pc}
0c1085d6 add.w r7, r5, #0x10
0c1085da ldrsh.w r8, [r4, #6]
0c1085de ldr r0, [r5, #4]
0c1085e0 str r3, [sp, #4]
0c1085e2 mov r1, r2
0c1085e4 mov r2, r7
0c1085e6 bl #0xc108448
0c1085ea ldr r4, [r4]
0c1085ec lsl.w r6, r8, #2
0c1085f0 add.w r1, r4, r8, lsl #2
0c1085f4 mov r2, r6
0c1085f6 mov r0, r4
0c1085f8 bl #0xc1b56b0
0c1085fc ldr r0, [r5]
0c1085fe mov r2, r4
0c108600 mov r1, r7
0c108602 bl #0xc108974
0c108606 ldr r3, [sp, #4]
0c108608 ldr r0, [r3]
0c10860a mov r2, r6
0c10860c mov r1, r4
0c10860e add sp, #8
0c108610 pop.w {r4, r5, r6, r7, r8, lr}
0c108614 b.w #0xc1b6510
0c108806 ldr r3, [pc, #0x14c]
0c108808 str r3, [r0, #0xc]
0c10880a cmp.w r5, #0x1e0
0c10880e ldr r3, [pc, #0x148]
0c108810 str r3, [r0, #0x10]
0c108812 mov r4, r0
0c108814 strh r6, [r0, #4]
0c108816 beq #0xc1088f8
0c108818 bhi #0xc1088c0
0c10881a cmp r5, #0xf0
0c10881c beq #0xc1088f2
0c10881e cmp.w r5, #0x100
0c108822 bne #0xc1088e6
0c108832 movs r2, #8
0c108834 mov r0, r8
0c108836 bl #0xc106bf8
0c10883a ldr.w sl, [r4, #8]
0c10883e str r0, [r4]
0c108840 mov r5, r0
0c108842 movs r3, #0
0c108844 str r3, [r5], #4
0c108848 add.w r3, sl, #-1
0c10884c ands r6, r3, #1
0c108850 mov sb, r0
0c108852 bne #0xc1088fe
0c1088a2 ldr r6, [r4]
0c1088a4 add.w r0, sb, sl, lsl #2
0c1088a8 mov r3, r5
0c1088aa add.w r2, r5, r8, lsl #2
0c1088ae ldr r1, [r3], #4
0c1088b2 str r1, [r0, #-0x4]!
0c1088b6 cmp r3, r2
0c1088b8 bne #0xc1088ae
0c1088ba ldr r3, [r7, #4]
0c1088bc str r6, [r7]
0c1088be b #0xc1088d8
0c1088c0 cmp.w r5, #0x200
0c1088c4 bne #0xc1088e6
0c1088c6 mov.w r1, #0x800
0c1088ca ldr r7, [pc, #0x90]
0c1088cc str r5, [r4, #8]
0c1088ce ldr r3, [r7, #4]
0c1088d0 cmp r3, #0
0c1088d2 beq #0xc108832
0c1088d4 ldr r2, [r7]
0c1088d6 str r2, [r4]
0c1088d8 vpop {d8, d9}
0c1088dc adds r3, #1
0c1088de mov r0, r4
0c1088e0 str r3, [r7, #4]
0c1088f2 mov.w r1, #0x3c0
0c1088f6 b #0xc1088ca
0c1088f8 mov.w r1, #0x780
0c1088fc b #0xc1088ca
0c1088fe add.w r2, sl, sl, lsr #31
0c108902 cmp.w sl, #1
0c108906 asr.w r8, r2, #1
0c10890a ble #0xc10894e
0c10890c vmov s15, sl
0c108910 vldr s18, [pc, #0x4c]
0c108914 vcvt.f32.s32 s19, s15
0c108918 vmov.f32 s17, #1.000000e+00
0c10891c vmov.f32 s16, #5.000000e-01
0c108920 mov fp, r5
0c108922 vmov s15, r6
0c108926 vcvt.f32.s32 s0, s15
0c10892a adds r6, #1
0c10892c vmul.f32 s0, s0, s18
0c108930 vdiv.f32 s0, s0, s19
0c108934 bl #0xc1b5e30
0c108938 vsub.f32 s0, s17, s0
0c10893c vmul.f32 s0, s0, s16
0c108940 bl #0xc1b6630
0c108944 cmp r8, r6
0c108946 vstmia fp!, {s0}
0c10894a bge #0xc108922
0c10894c b #0xc1088a2
0c10894e mov r6, sb
0c108964 push {r4}
0c108966 ldrd r3, r4, [r0, #8]
0c10896a ldr r0, [r0]
0c10896c mov ip, r4
0c10896e ldr r4, [sp], #4
0c108972 bx ip
0c108974 push {r4}
0c108976 ldr r4, [r0, #0x10]
0c108978 ldr r3, [r0, #8]
0c10897a ldr r0, [r0]
0c10897c mov ip, r4
0c10897e ldr r4, [sp], #4
0c108982 bx ip
0c1089a8 cmp r3, #0
0c1089aa push {r4}
0c1089ac ldr r4, [r2]
0c1089ae ble #0xc1089c8
0c1089b0 movs r2, #0
0c1089b2 vldmia r1!, {s15}
0c1089b6 vldmia r0!, {s14}
0c1089ba adds r2, #1
0c1089bc vmul.f32 s15, s15, s14
0c1089c0 cmp r3, r2
0c1089c2 vstmia r4!, {s15}
0c1089c6 bne #0xc1089b2
0c1089c8 ldr r4, [sp], #4
0c1089cc bx lr
0c1089ce nop
0c1089d0 asrs r3, r3, #1
0c1089d2 ldr r1, [r1]
0c1089d4 cmp r3, #0
0c1089d6 push {r4, lr}
0c1089d8 add.w ip, r0, r3, lsl #2
0c1089dc add.w r4, r1, r3, lsl #2
0c1089e0 add.w lr, r2, r3, lsl #2
0c1089e4 ble #0xc108a10
0c1089e6 mov r3, r4
0c1089e8 vldmia r1!, {s11}
0c1089ec vldr s14, [r2]
0c1089f0 vldmia r0!, {s12}
0c1089f4 vldmia r3!, {s15}
0c1089f8 vldmia ip!, {s13}
0c1089fc vfma.f32 s14, s11, s12
0c108a00 cmp r4, r1
0c108a02 vmul.f32 s15, s15, s13
0c108a06 vstmia r2!, {s14}
0c108a0a vstmia lr!, {s15}
0c108a0e bne #0xc1089e8
0c108a10 pop {r4, pc}
0c1b5e30 push {r0}
0c1b5e32 ldr r0, [pc, #8]
0c1b5e34 mov ip, r0
0c1b5e36 pop {r0}
0c1b5e38 bx ip
0c1b6630 push {r0}
0c1b6632 ldr r0, [pc, #8]
0c1b6634 mov ip, r0
0c1b6636 pop {r0}
0c1b6638 bx ip
002081d8 vcmp.f32 s0, #0
002081dc vmrs apsr_nzcv, fpscr
002081e0 vmov.f32 s15, s0
002081e4 bmi #0x2081ec
002081e6 vsqrt.f32 s0, s15
002081ea bx lr
002081f4 b.w #0x20e160
"""

def verify(image):
    pi4, ev = coeff.verify(image)
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(a):
        base = coeff.CP0 if a < coeff.XIP else coeff.XIP
        p = a - base
        return next(md.disasm(image[p:p+4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = insn(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else None
        fft.need(actual == expected, f"structural witness {anchor}: {expected}")
    for a,p,w in WORDS:
        i = insn(a)
        fft.need(i, f"literal load opcode {a:#x}")
        op = i.operands[-1]
        fft.need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
                 ((a+4) & ~3) + op.mem.disp - coeff.XIP == p and
                 unpack_from("<I", image, p)[0] == w, f"literal word {p:#x}")

    sine = unpack_from("<7f", image, 0x19C2E4)
    cosine = unpack_from("<6f", image, 0x19BBD4)
    lo, hi = unpack_from("<II", image, 0x19BBEC)
    lim0, lim1, p1, near, t1, lim2 = unpack_from("<6I", image, 0x19B270)
    p2, t2, inv, _, p3, t3 = unpack_from("<6I", image, 0x19B290)
    f = trig.f
    const = (lim0, lim1, f(p1), near, f(t1), lim2, f(p2), f(t2), f(inv), f(p3), f(t3))
    table = unpack_from("<32I", image, 0x0180BC)

    def nominal_cosine(a):
        x = float(a)
        if trig.bits(x) <= lim0:
            return Q(trig.cosine_kernel(x,0.0,cosine,lo,hi)), (0,0)
        q, high, low, count = reduction.reduce_finite(x,const,table)
        fft.need(q in (1,2), "window angles stay in the checked quadrants")
        result = (-trig.sine_kernel(high,low,True,sine) if q==1
                  else -trig.cosine_kernel(high,low,cosine,lo,hi))
        return Q(result),(q,count)

    w,c = coeff.rows(N,pi4,ev,0x3C490FDB,188)
    return fft.from_bits(WORDS[2][2]), nominal_cosine, w, c


def sqrt_unit(x):
    """Round sqrt(x) exactly using squared adjacent rounded midpoints on [0,1]."""
    fft.need(0 <= x <= 1, "nominal nonnegative square-root input")
    lo, hi = 0, 0x3F800000
    while lo < hi:
        mid = (lo+hi+1)//2
        if fft.from_bits(mid)**2 <= x:
            lo = mid
        else:
            hi = mid-1
    low = fft.from_bits(lo)
    if low**2 == x:
        return low
    high = fft.from_bits(lo+1)
    midpoint = (low+high)/2
    return low if x < midpoint**2 or (x == midpoint**2 and lo%2==0) else high


def window(tau, cos, factored_step=False):
    a = [Q(0)]
    counts = Counter()
    angles = []
    for k in range(1,H+1):
        angle = fft.f32(k*fft.f32(tau/L)) if factored_step else fft.f32(fft.f32(k*tau)/L)
        angles.append(angle)
        y, path = cos(angle)
        counts[path] += 1
        a.append(sqrt_unit(fft.f32(fft.f32(1-y)/2)))
    return a+a[-2:0:-1], counts, angles


def analysis(retained, new, window, w, c):
    staged = [fft.f32(x*y) for x,y in zip(retained+new,window,strict=True)]+[Q(0)]*(N-L)
    bins = fft.forward(staged,w,c)
    return staged,bins,fft.inverse(bins,w,c)


def synth(real, saved, window, fused=True):
    out = [(fft.fma(x,y,p) if fused else fft.f32(fft.f32(x*y)+p))
           for x,y,p in zip(real[:H],window[:H],saved,strict=True)]
    next_saved = [fft.f32(x*y) for x,y in zip(real[H:L],window[H:],strict=True)]
    return out, next_saved


def diff(a,b):
    return sum(fft.bits_of(x)!=fft.bits_of(y) for x,y in zip(a,b,strict=True))


def signature(values):
    return fft.signature(list(map(fft.bits_of,values)))


def examples(tau, cos, w, c):
    win,census,angles = window(tau,cos)
    alt,_,alt_angles = window(tau,cos,True)
    fft.need(signature(win) == "c1a36ba8a00afb95b869e65bb1b8693ca475b0f4306380cee26451a862670b2e",
             "all 480 window words")
    fft.need(census == {(0,0):59,(1,1):119,(1,2):1,(2,1):60,(2,2):1},
             "direct and reduced cosine call census")
    fft.need((diff(angles,alt_angles),diff(win,alt)) == (47,52), "pre-dividing step is different")
    fft.need(win[0] == 0 and win[H] == 1 and win[1:H] == win[-1:H:-1], "periodic mirror")

    a = [fft.f32(Q((37*k+11)%113-56,57)) for k in range(H)]
    b = [fft.f32(Q((53*k+19)%127-63,67)) for k in range(H)]
    zero = [Q(0)]*H
    x1,z1,i1 = analysis(zero,a,win,w,c)
    x2,z2,i2 = analysis(a,b,win,w,c)
    o1,t1 = synth(i1,zero,win)
    o2,t2 = synth(i2,t1,win)
    for x,z,i,o,t,expected in ((x1,z1,i1,o1,t1,SIG[0]),(x2,z2,i2,o2,t2,SIG[1])):
        fft.need(len(x)==len(i)==N and len(z)==N//2+1 and len(o)==len(t)==H and
                 x[L:]==[Q(0)]*(N-L), "ordinary buffer geometry")
        fft.need(tuple(signature(r) for r in (x,[v for pair in z for v in pair],i,o,t))==
                 expected, "complete frame hashes")
    fft.need(max(map(abs,o1)) == Q(5141457,2**45) and
             max(abs(y-x) for y,x in zip(o2,a,strict=True)) == Q(1,2**22),
             "host residuals, not acoustic or firmware measurements")
    fft.need(max(map(abs,i1[L:])) == Q(1,2**23) and
             max(map(abs,i2[L:])) == Q(5,2**25), "inverse trailing buffer is not another hop")
    _,_,lost_input = analysis(zero,b,win,w,c)
    miss_input,_ = synth(lost_input,t1,win)
    miss_output,ta = synth(i2,zero,win)
    separated,tb = synth(i2,t1,win,False)
    fft.need((diff(o2,miss_input),diff(o2,miss_output),diff(o2,separated)) ==
             (239,240,39) and ta == tb == t2, "independent carry and fusion controls")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(*verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Verified: nominal Vocplus cosine window, two STFT hops, independent histories and fused overlap")


if __name__ == "__main__":
    main()
