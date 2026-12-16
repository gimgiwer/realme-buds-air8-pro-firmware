#!/usr/bin/env python3
"""Check both ordinary strided radix-4 passes in the slot-0 real FFT."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp0_audio_transform import verify as verify_fft
from verify_cp0_fft_first_radix4_stage import (
    block_zero_upper,
    butterfly,
    derived,
    rotate,
    signature,
    stage,
)
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
SOURCE = (0x002036B0, 0x00203AF0)
OPS = """
2036b0 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
2036b4 vpush {d8, d9, d10}
2036b8 sub sp, #0x1c
2036ba cmp r1, #0
2036bc strd r2, r0, [sp, #0xc]
2036c0 str r1, [sp]
2036c2 mov r5, r3
2036c4 lsl.w r0, r1, #2
2036c8 ble.w #0x20386e
2036cc mov r7, r2
2036ce mov r3, r1
2036d0 subs r2, r1, #1
2036d2 lsrs r2, r2, #1
2036d4 add.w r6, r7, r0, lsl #1
2036d8 add.w r3, r7, r3, lsl #3
2036dc add.w lr, r7, #8
2036e0 adds r4, r0, #4
2036e2 mov r1, r7
2036e4 add r4, r7
2036e6 add.w lr, lr, r2, lsl #3
2036ea add.w ip, r7, r0
2036ee adds r3, #4
2036f0 adds r2, r6, r0
2036f2 adds r7, #4
2036f4 vldr s15, [r1, #4]
2036f8 vldr s14, [r7, #-4]
2036fc vldr s4, [r4, #-4]
203700 vldr s5, [ip, #4]
203704 vldr s13, [r3, #-4]
203708 vldr s12, [r6, #4]
20370c vldr s6, [r2]
203710 vldr s7, [r2, #4]
203714 vadd.f32 s8, s13, s6
203718 vadd.f32 s9, s12, s7
20371c vadd.f32 s10, s14, s4
203720 vadd.f32 s11, s15, s5
203724 vsub.f32 s13, s13, s6
203728 vsub.f32 s12, s12, s7
20372c vadd.f32 s6, s10, s8
203730 vadd.f32 s7, s11, s9
203734 vsub.f32 s14, s14, s4
203738 vsub.f32 s15, s15, s5
20373c vstr s6, [r7, #-4]
203740 vsub.f32 s10, s10, s8
203744 vstr s7, [r1, #4]
203748 vsub.f32 s11, s11, s9
20374c vsub.f32 s8, s14, s12
203750 vadd.f32 s9, s15, s13
203754 vadd.f32 s14, s14, s12
203758 vsub.f32 s15, s15, s13
20375c adds r1, #8
20375e cmp lr, r1
203760 vstr s10, [r3, #-4]
203764 add.w r7, r7, #8
203768 vstr s11, [r6, #4]
20376c add.w r3, r3, #8
203770 vstr s8, [r4, #-4]
203774 add.w r6, r6, #8
203778 vstr s9, [ip, #4]
20377c add.w r4, r4, #8
203780 vstr s14, [r2]
203784 vstr s15, [r2, #4]
203788 add.w ip, ip, #8
20378c add.w r2, r2, #8
203790 bne #0x2036f4
203792 ldr r3, [sp]
203794 ldr r4, [sp, #0xc]
203796 vldr s8, [r5, #8]
20379a adds r7, r3, r0
20379c adds r2, r3, r7
20379e adds r1, r3, r2
2037a0 add.w r6, r4, r0, lsl #2
2037a4 add.w r2, r4, r2, lsl #2
2037a8 add.w r1, r4, r1, lsl #2
2037ac add.w r3, r4, r0, lsl #2
2037b0 adds r6, #4
2037b2 add.w r4, r4, r7, lsl #2
2037b6 mov ip, r0
2037b8 vldr s5, [r1]
2037bc vldr s6, [r1, #4]
2037c0 vldr s14, [r6, #-4]
2037c4 vldr s10, [r3, #4]
2037c8 vldr s3, [r4]
2037cc vldr s4, [r4, #4]
2037d0 vldr s11, [r2]
2037d4 vldr s13, [r2, #4]
2037d8 vsub.f32 s9, s11, s5
2037dc vsub.f32 s1, s13, s6
2037e0 vsub.f32 s15, s14, s3
2037e4 vsub.f32 s2, s10, s4
2037e8 vsub.f32 s12, s15, s1
2037ec vadd.f32 s7, s2, s9
2037f0 vadd.f32 s15, s15, s1
2037f4 vsub.f32 s9, s9, s2
2037f8 vadd.f32 s10, s10, s4
2037fc vadd.f32 s11, s11, s5
203800 vadd.f32 s13, s13, s6
203804 vadd.f32 s14, s14, s3
203808 vsub.f32 s6, s12, s7
20380c vadd.f32 s12, s12, s7
203810 vsub.f32 s7, s9, s15
203814 vadd.f32 s15, s15, s9
203818 vadd.f32 s5, s14, s11
20381c vadd.f32 s9, s10, s13
203820 vsub.f32 s14, s14, s11
203824 vsub.f32 s13, s13, s10
203828 vmul.f32 s12, s12, s8
20382c vmul.f32 s10, s6, s8
203830 vmul.f32 s11, s7, s8
203834 vmul.f32 s15, s15, s8
203838 add.w ip, ip, #2
20383c adds r4, #8
20383e adds r1, #8
203840 adds r3, #8
203842 cmp ip, r7
203844 vstr s5, [r6, #-4]
203848 add.w r2, r2, #8
20384c vstr s9, [r3, #-4]
203850 add.w r6, r6, #8
203854 vstr s13, [r2, #-8]
203858 vstr s14, [r2, #-4]
20385c vstr s10, [r4, #-8]
203860 vstr s12, [r4, #-4]
203864 vstr s11, [r1, #-8]
203868 vstr s15, [r1, #-4]
20386c blt #0x2037b8
20386e ldr r3, [sp, #0x10]
203870 cmp.w r3, r0, lsl #1
203874 lsl.w r8, r0, #1
203878 ble.w #0x203ae6
20387c ldr r3, [sp, #0xc]
20387e ldr r2, [sp]
203880 lsls r1, r0, #3
203882 add.w r6, r0, r8
203886 add.w r6, r3, r6, lsl #2
20388a add.w ip, r2, r0
20388e str r1, [sp, #0x14]
203890 add.w r7, r3, r0, lsl #3
203894 adds r1, r3, r0
203896 add.w r3, r3, r2, lsl #3
20389a str r3, [sp, #4]
20389c add ip, r8
20389e str r1, [sp, #8]
2038a0 add.w lr, r2, r8
2038a4 mov r3, r5
2038a6 mov r4, r8
2038a8 vldr s9, [r5, #0xc]
2038ac vldr s3, [r3, #0x10]
2038b0 vldr s2, [r3, #0x14]
2038b4 ldr r2, [sp]
2038b6 vldr s8, [r5, #8]
2038ba vadd.f32 s15, s9, s9
2038be vmov.f32 s1, s3
2038c2 vmov.f32 s0, s2
2038c6 cmp r2, #0
2038c8 vfms.f32 s1, s15, s2
2038cc vfnms.f32 s0, s15, s3
2038d0 ble.w #0x203aca
2038d4 ldr r2, [sp, #8]
2038d6 add.w r0, r2, r4, lsl #2
2038da ldr r2, [sp, #4]
2038dc add.w sl, r7, #4
2038e0 add.w r1, r2, r4, lsl #2
2038e4 mov sb, r7
2038e6 add.w r2, r2, lr, lsl #2
2038ea mov fp, r4
2038ec vldr s14, [sl, #-4]
2038f0 vldr s15, [sb, #4]
2038f4 vldr s4, [r0]
2038f8 vldr s5, [r0, #4]
2038fc vldr s6, [r2]
203900 vldr s7, [r2, #4]
203904 vldr s13, [r1]
203908 vldr s12, [r1, #4]
20390c vadd.f32 s10, s14, s4
203910 vadd.f32 s11, s15, s5
203914 vadd.f32 s17, s13, s6
203918 vadd.f32 s16, s12, s7
20391c vsub.f32 s13, s13, s6
203920 vsub.f32 s12, s12, s7
203924 vsub.f32 s14, s14, s4
203928 vsub.f32 s15, s15, s5
20392c vsub.f32 s19, s14, s12
203930 vadd.f32 s18, s15, s13
203934 vadd.f32 s14, s14, s12
203938 vsub.f32 s15, s15, s13
20393c vsub.f32 s21, s10, s17
203940 vsub.f32 s20, s11, s16
203944 vnmul.f32 s12, s15, s0
203948 vmul.f32 s13, s0, s14
20394c vnmul.f32 s4, s20, s9
203950 vmul.f32 s5, s9, s21
203954 vnmul.f32 s6, s18, s2
203958 vmul.f32 s7, s2, s19
20395c vfma.f32 s12, s1, s14
203960 add.w fp, fp, #2
203964 cmp fp, lr
203966 vmov.f32 s14, s13
20396a vfma.f32 s4, s8, s21
20396e add.w sl, sl, #8
203972 add.w sb, sb, #8
203976 vfma.f32 s5, s8, s20
20397a add.w r1, r1, #8
20397e add.w r0, r0, #8
203982 vfma.f32 s6, s3, s19
203986 add.w r2, r2, #8
20398a vfma.f32 s7, s3, s18
20398e vfma.f32 s14, s1, s15
203992 vadd.f32 s10, s10, s17
203996 vadd.f32 s11, s11, s16
20399a vstr s10, [sl, #-0xc]
20399e vstr s11, [sb, #-4]
2039a2 vstr s4, [r1, #-8]
2039a6 vstr s5, [r1, #-4]
2039aa vstr s6, [r0, #-8]
2039ae vstr s7, [r0, #-4]
2039b2 vstr s12, [r2, #-8]
2039b6 vstr s14, [r2, #-4]
2039ba blt #0x2038ec
2039bc ldr r2, [sp]
2039be vldr s2, [r3, #0x18]
2039c2 vldr s3, [r3, #0x1c]
2039c6 sub.w fp, ip, r2
2039ca ldr r2, [sp, #0xc]
2039cc vadd.f32 s15, s8, s8
2039d0 vmov.f32 s0, s2
2039d4 vmov.f32 s1, s3
2039d8 add.w r0, r2, ip, lsl #2
2039dc ldr r2, [sp, #8]
2039de vfms.f32 s0, s15, s3
2039e2 add.w r1, r2, ip, lsl #2
2039e6 ldr r2, [sp, #4]
2039e8 vfnms.f32 s1, s15, s2
2039ec add.w r2, r2, ip, lsl #2
2039f0 add.w sl, r6, #4
2039f4 vneg.f32 s9, s9
2039f8 mov sb, r6
2039fa vldr s14, [sl, #-4]
2039fe vldr s15, [sb, #4]
203a02 vldr s4, [r0]
203a06 vldr s5, [r0, #4]
203a0a vldr s6, [r2]
203a0e vldr s7, [r2, #4]
203a12 vldr s13, [r1]
203a16 vldr s12, [r1, #4]
203a1a vadd.f32 s10, s14, s4
203a1e vadd.f32 s11, s15, s5
203a22 vadd.f32 s17, s13, s6
203a26 vadd.f32 s16, s12, s7
203a2a vsub.f32 s13, s13, s6
203a2e vsub.f32 s12, s12, s7
203a32 vsub.f32 s14, s14, s4
203a36 vsub.f32 s15, s15, s5
203a3a vsub.f32 s19, s14, s12
203a3e vadd.f32 s18, s15, s13
203a42 vadd.f32 s14, s14, s12
203a46 vsub.f32 s15, s15, s13
203a4a vsub.f32 s21, s10, s17
203a4e vsub.f32 s20, s11, s16
203a52 vnmul.f32 s12, s15, s1
203a56 vmul.f32 s13, s1, s14
203a5a vnmul.f32 s4, s20, s8
203a5e vmul.f32 s5, s8, s21
203a62 vnmul.f32 s6, s18, s3
203a66 vmul.f32 s7, s3, s19
203a6a vfma.f32 s12, s0, s14
203a6e add.w fp, fp, #2
203a72 cmp fp, ip
203a74 vmov.f32 s14, s13
203a78 vfma.f32 s4, s21, s9
203a7c add.w sl, sl, #8
203a80 add.w sb, sb, #8
203a84 vfma.f32 s5, s20, s9
203a88 add.w r1, r1, #8
203a8c add.w r0, r0, #8
203a90 vfma.f32 s6, s2, s19
203a94 add.w r2, r2, #8
203a98 vfma.f32 s7, s2, s18
203a9c vfma.f32 s14, s0, s15
203aa0 vadd.f32 s10, s10, s17
203aa4 vadd.f32 s11, s11, s16
203aa8 vstr s10, [sl, #-0xc]
203aac vstr s11, [sb, #-4]
203ab0 vstr s4, [r1, #-8]
203ab4 vstr s5, [r1, #-4]
203ab8 vstr s6, [r0, #-8]
203abc vstr s7, [r0, #-4]
203ac0 vstr s12, [r2, #-8]
203ac4 vstr s14, [r2, #-4]
203ac8 blt #0x2039fa
203aca ldr r2, [sp, #0x14]
203acc add r6, r2
203ace add r7, r2
203ad0 ldr r2, [sp, #0x10]
203ad2 add r4, r8
203ad4 cmp r2, r4
203ad6 add.w r5, r5, #8
203ada add.w r3, r3, #0x10
203ade add ip, r8
203ae0 add lr, r8
203ae2 bgt.w #0x2038a8
203ae6 add sp, #0x1c
203ae8 vpop {d8, d9, d10}
203aec pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
203ef4 mov.w sb, #0x20
203ef8 movs r1, #8
203efa mov r3, r8
203efc mov r2, r5
203efe mov r0, r4
203f00 bl #0x2036b0
203f04 mov r1, sb
203f06 lsl.w sb, sb, #2
203f0a cmp r4, sb
203f0c bgt #0x203efa
203f0e beq #0x203fe8
2040c6 movs r6, #0x20
2040c8 movs r1, #8
2040ca mov r3, r8
2040cc mov r2, r5
2040ce mov r0, r4
2040d0 bl #0x2036b0
2040d4 mov r1, r6
2040d6 lsls r6, r6, #2
2040d8 cmp r4, r6
2040da bgt #0x2040ca
2040dc beq #0x2040fa
"""
CASES = (
    (256, "a548b27c9b9fdec2024675e3ffb4d1dffc488cfa009bd3408beee308ea15e716",
     "b33b12c6297abb680841ab063cd91db1c48d86e261a7d45aa68d187541a88020", (33, 0, 42)),
    (512, "c859595a10dd5dd5774fc8d17ca471fdac505ddc1cb13381d400d6ed55eacaf9",
     "0678bc153eb05afd6c5071d3b274cfb5f573f76100cb572a1090ff5be689f18b", (81, 47, 140)),
)
SHAPES = {(256,8):(8,4,15), (256,32):(2,16,2), (512,8):(16,4,31), (512,32):(4,16,7)}


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    lo, hi = SOURCE
    walked = tuple(md.disasm(image[lo-CP0:hi-CP0], lo))
    need(sum(i.size for i in walked) == hi-lo == 1088, "complete strided-stage leaf")
    seen = {i.address: i for i in walked}
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        a = int(anchor, 16)
        p = a - CP0
        i = seen.get(a) if lo <= a < hi else next(md.disasm(image[p:p+4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == expected, f"0x{anchor}: {expected}")
    verify_fft(image)


def strided(n, stride, raw, separate=False):
    def plain(a,b,c):
        return f32(f32(a*b)+c)

    fn = plain if separate else fma
    p = [tuple(map(from_bits,raw[i:i+2])) for i in range(0,n,2)]
    w = [f32(Q((i*17)%47+9,64)) for i in range(n//4)]
    step, groups = stride//2, n//(4*stride)
    need((groups,step,2 if groups==2 else 4*(groups//2-1)+3) == SHAPES[n,stride], "exact bounds")
    covered = set()
    for g in range(groups):
        for j in range(step):
            indices = [g*4*step+j+k*step for k in range(4)]
            need(not (covered & set(indices)), "disjoint strided positions")
            covered.update(indices)
            x = [p[i] for i in indices]
            if g == 0:
                out = butterfly(x)
            elif g == 1:
                out = block_zero_upper(x,w[2])
            else:
                t = g//2
                a,b = w[2*t:2*t+2]
                c,s,d,e = w[4*t:4*t+4]
                y = butterfly(x)
                if g&1:
                    w1,w2,w3 = (d,e),(-b,a),derived(d,e,f32(a+a),fn)
                else:
                    w1,w2,w3 = (c,s),(a,b),derived(c,s,f32(b+b),fn)
                out = (y[0],*(rotate(z,ww,fn) for z,ww in zip(y[1:],(w1,w2,w3),strict=True)))
            for i,z in zip(indices,out,strict=True):
                p[i] = z
    need(covered == set(range(n//2)), "exactly one visit per pair")
    return [bits_of(v) for z in p for v in z]


def differences(a,b):
    return sum(x!=y for x,y in zip(a,b,strict=True))


def examples():
    for n, sig8, sig32, counts in CASES:
        first = stage(n)
        l8 = strided(n,8,first)
        l32 = strided(n,32,l8)
        alt8 = strided(n,8,first,separate=True)
        alt32 = strided(n,32,l8,separate=True)
        alt_both = strided(n,32,alt8,separate=True)
        need((signature(l8),signature(l32)) == (sig8,sig32), "first-stage plus both exact strides")
        need((differences(l8,alt8),differences(l32,alt32),differences(l32,alt_both)) == counts,
             "isolated and chained fused differences")
        if n == 256:
            need((l8[72],alt8[72]) == (0x3F20C469,0x3F20C46A), "one-ULP l=8 contrast")
        else:
            need((l32[294],alt32[294]) == (0xBFE93507,0xBFE93508), "one-ULP l=32 contrast")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        examples()
    except (OSError,ValueError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified: both full CP0 strided radix-4 passes and exact synthetic chain outputs.")


if __name__ == "__main__":
    main()
