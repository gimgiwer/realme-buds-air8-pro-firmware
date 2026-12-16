#!/usr/bin/env python3
"""Check the ordinary CP0 FFT final butterflies and finite host closure."""

from argparse import ArgumentParser
from cmath import exp
from decimal import Decimal as D
from decimal import localcontext
from fractions import Fraction as Q
from hashlib import sha256
from math import pi
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp0_audio_transform import verify as verify_fft
from verify_cp0_fft_first_radix4_stage import (
    add,
    block_zero_upper,
    butterfly,
    derived,
    rotate,
    signature,
    sub,
)
from verify_cp0_real_fft_mirror_fold import dc_split
from verify_cp0_real_fft_mirror_fold import pair as fold_pair
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
OPS = """
203c6a add.w r0, r5, r1, lsl #2
203c6e adds r0, #4
203c70 mov r2, r5
203c72 add.w r3, r5, r1, lsl #2
203c76 add.w ip, r5, #4
203c7a mov.w lr, #0
203c7e vldr s15, [ip, #-4]
203c82 vldr s12, [r0, #-4]
203c86 vldr s14, [r2, #4]
203c8a vldr s10, [r3, #4]
203c8e vadd.f32 s13, s15, s12
203c92 vsub.f32 s14, s14, s10
203c96 vstr s13, [ip, #-4]
203c9a vldr s13, [r2, #4]
203c9e vldr s11, [r3, #4]
203ca2 vsub.f32 s15, s15, s12
203ca6 vadd.f32 s13, s13, s11
203caa add.w lr, lr, #2
203cae cmp lr, r1
203cb0 vstr s13, [r2, #4]
203cb4 add.w ip, ip, #8
203cb8 vstr s15, [r0, #-4]
203cbc add.w r2, r2, #8
203cc0 vstr s14, [r3, #4]
203cc4 add.w r0, r0, #8
203cc8 add.w r3, r3, #8
203ccc blt #0x203c7e
203cce cmp r7, #2
203cd0 ldr r3, [sp, #4]
203cd2 sdiv r1, r3, r7
203cd6 ble #0x203d70
203e82 add.w r2, r5, r1, lsl #2
203e86 mov r3, r2
203e88 adds r0, r5, #4
203e8a adds r2, #4
203e8c movs r4, #0
203e8e vldr s14, [r0, #-4]
203e92 vldr s12, [r2, #-4]
203e96 vldr s13, [r3, #4]
203e9a vldr s10, [r5, #4]
203e9e vadd.f32 s15, s14, s12
203ea2 vsub.f32 s13, s13, s10
203ea6 vstr s15, [r0, #-4]
203eaa vldr s15, [r5, #4]
203eae vldr s11, [r3, #4]
203eb2 vneg.f32 s15, s15
203eb6 vsub.f32 s15, s15, s11
203eba vsub.f32 s14, s14, s12
203ebe adds r4, #2
203ec0 adds r3, #8
203ec2 cmp r4, r1
203ec4 vstr s15, [r5, #4]
203ec8 add.w r0, r0, #8
203ecc vstr s14, [r2, #-4]
203ed0 add.w r5, r5, #8
203ed4 vstr s13, [r3, #-4]
203ed8 add.w r2, r2, #8
203edc blt #0x203e8e
203ede add sp, #0xc
203ee0 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
203fec add.w ip, r5, r1, lsl #3
203ff0 add.w r0, r5, r1, lsl #2
203ff4 mov r2, ip
203ff6 adds r0, #4
203ff8 adds r2, #4
203ffa mov sl, r5
203ffc add.w sb, r5, r1, lsl #2
204000 add.w r3, ip, r1, lsl #2
204004 add.w lr, r5, #4
204008 mov.w fp, #0
20400c vldr s8, [r0, #-4]
204010 vldr s9, [sb, #4]
204014 vldr s14, [lr, #-4]
204018 vldr s15, [sl, #4]
20401c vldr s13, [r2, #-4]
204020 vldr s12, [ip, #4]
204024 vldr s6, [r3]
204028 vldr s7, [r3, #4]
20402c vadd.f32 s10, s14, s8
204030 vadd.f32 s11, s15, s9
204034 vsub.f32 s14, s14, s8
204038 vsub.f32 s15, s15, s9
20403c vadd.f32 s8, s13, s6
204040 vadd.f32 s9, s12, s7
204044 vsub.f32 s13, s13, s6
204048 vsub.f32 s12, s12, s7
20404c vadd.f32 s6, s10, s8
204050 vadd.f32 s7, s11, s9
204054 vsub.f32 s10, s10, s8
204058 vsub.f32 s11, s11, s9
20405c vsub.f32 s8, s14, s12
204060 vadd.f32 s9, s15, s13
204064 vadd.f32 s14, s14, s12
204068 vsub.f32 s15, s15, s13
20406c add.w fp, fp, #2
204070 cmp fp, r1
204072 vstr s6, [lr, #-4]
204076 add.w sl, sl, #8
20407a vstr s7, [sl, #-4]
20407e add.w lr, lr, #8
204082 vstr s10, [r2, #-4]
204086 add.w ip, ip, #8
20408a vstr s11, [ip, #-4]
20408e add.w r2, r2, #8
204092 vstr s8, [r0, #-4]
204096 add.w sb, sb, #8
20409a vstr s9, [sb, #-4]
20409e add.w r0, r0, #8
2040a2 vstr s14, [r3]
2040a6 vstr s15, [r3, #4]
2040aa add.w r3, r3, #8
2040ae blt #0x20400c
2040b0 ldr r3, [sp, #4]
2040b2 sdiv r1, r3, r7
2040b6 b #0x203cd8
203f20 add.w r4, r5, r1, lsl #3
203f24 add.w r6, r5, r1, lsl #2
203f28 mov r0, r6
203f2a mov r2, r4
203f2c adds r0, #4
203f2e adds r5, #4
203f30 adds r2, #4
203f32 add.w r3, r4, r1, lsl #2
203f36 mov.w ip, #0
203f3a vldr s9, [r7, #4]
203f3e vldr s8, [r0, #-4]
203f42 vldr s14, [r5, #-4]
203f46 vldr s15, [r6, #4]
203f4a vldr s12, [r2, #-4]
203f4e vldr s11, [r4, #4]
203f52 vldr s6, [r3]
203f56 vldr s7, [r3, #4]
203f5a vneg.f32 s13, s9
203f5e vadd.f32 s10, s14, s8
203f62 vsub.f32 s13, s13, s15
203f66 vsub.f32 s14, s14, s8
203f6a vsub.f32 s15, s15, s9
203f6e vadd.f32 s8, s12, s6
203f72 vadd.f32 s9, s11, s7
203f76 vsub.f32 s12, s12, s6
203f7a vsub.f32 s11, s11, s7
203f7e vadd.f32 s6, s10, s8
203f82 vsub.f32 s7, s13, s9
203f86 vsub.f32 s10, s10, s8
203f8a vadd.f32 s13, s13, s9
203f8e vsub.f32 s8, s14, s11
203f92 vsub.f32 s9, s15, s12
203f96 vadd.f32 s14, s14, s11
203f9a vadd.f32 s15, s15, s12
203f9e add.w ip, ip, #2
203fa2 cmp ip, r1
203fa4 vstr s6, [r5, #-4]
203fa8 add.w r7, r7, #8
203fac vstr s7, [r7, #-4]
203fb0 add.w r5, r5, #8
203fb4 vstr s10, [r2, #-4]
203fb8 add.w r4, r4, #8
203fbc vstr s13, [r4, #-4]
203fc0 add.w r2, r2, #8
203fc4 vstr s8, [r0, #-4]
203fc8 add.w r6, r6, #8
203fcc vstr s9, [r6, #-4]
203fd0 add.w r0, r0, #8
203fd4 vstr s14, [r3]
203fd8 vstr s15, [r3, #4]
203fdc add.w r3, r3, #8
203fe0 blt #0x203f3a
203fe2 add sp, #0xc
203fe4 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
203f0a cmp r4, sb
203f0c bgt #0x203efa
203f0e beq #0x203fe8
203f10 cmp r1, #0
203f12 bgt.w #0x203c6a
203fe8 cmp r1, #0
203fea ble #0x203f16
2040d8 cmp r4, r6
2040da bgt #0x2040ca
2040dc beq #0x2040fa
2040de cmp r1, #0
2040e0 bgt.w #0x203e82
2040e4 b #0x203d88
2040fa cmp r1, #0
2040fc bgt.w #0x203f20
204100 b #0x203d88
"""
CASES = (
    (256, "c32b63b11e2bdd4ec6effd04974d4438db40fa8f7a7460808d420cc81a7ac222",
     "f94b2855f0b01ccf85cb82525ce0344f4227985b43113459ef1029ca9ae993ac",
     "56ad968e4420b8bf065adb8958083114c7aac3b5d8392175bbe4eb93fdea3fc0",
     "f08bb522cfc58e23a105a14f574acdab27f0b1cee6d7f4b7b551db913dde296b", 6.61e-6),
    (512, "fa47d542422532af82f8a650e1e9d0fe15ddd09f4e91ad5f1d98cfca09412f0d",
     "9f9996b3e9a250bbd28ea7b29266436d8b40fc95223590c23277238331982fff",
     "fa85d75659e48fd28042462ef06eb4cd4b0fb9e4af4a776ab12f19a1e27ec8a6",
     "0044cd0ef5bfef4af12823701d01cc2baa689319ac3fa95c0d62a340f3c64144", 9.28e-6),
)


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
        i = next(md.disasm(image[p:p+4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == expected, f"0x{anchor}: {expected}")
    verify_fft(image)
    pi4 = unpack_from("<I", image, 0x020CC8)[0]
    need(pi4 == unpack_from("<I", image, 0x020D50)[0] == 0x3F490FDB, "both stored angle constants")
    return from_bits(pi4)


def bitrev(items):
    width = len(items).bit_length()-1
    return [items[int(f"{k:0{width}b}"[::-1],2)] for k in range(len(items))]


def host_sincos(a):
    # A host high-precision series, not the firmware's two trig kernels.
    with localcontext() as ctx:
        ctx.prec = 86
        x = D(a.numerator)/D(a.denominator)
        y = x*x
        si = sine_term = x
        co = cos_term = D(1)
        for j in range(1,55):
            sine_term *= -y / D((2*j)*(2*j+1))
            cos_term *= -y / D((2*j-1)*(2*j))
            si += sine_term
            co += cos_term
    return f32(Q(si)), f32(Q(co))


def weights(n, pi4):
    m = n//4
    h = m//2
    delta = f32(pi4/h)
    w, c = [None]*m, [None]*m
    w[0],w[1] = Q(1),Q(0)
    _,mid = host_sincos(f32(h*delta))
    w[h] = w[h+1] = mid
    c[0],c[h] = mid,f32(mid/2)
    for j in range(1,h):
        s,co = host_sincos(f32(j*delta))
        c[j],c[m-j] = f32(co/2), f32(s/2)
        if j%2==0:
            w[j],w[j+1] = co,s
            w[m-j],w[m-j+1] = s,co
    permuted = bitrev(list(zip(w[::2],w[1::2],strict=True)))
    return [x for t in permuted for x in t],c


def stages(p,n,w):
    out = bitrev(p)
    for l in (2,8,32):
        stride = l//2
        for g in range(n//(4*l)):
            for j in range(stride):
                indices = [g*4*stride+j+k*stride for k in range(4)]
                v = [out[i] for i in indices]
                if g==0:
                    z = butterfly(v)
                elif g==1:
                    z = block_zero_upper(v,w[2])
                else:
                    t = g//2
                    a,b = w[2*t:2*t+2]
                    c,s,d,e = w[4*t:4*t+4]
                    y0,y1,y2,y3 = butterfly(v)
                    if g&1:
                        p1,p2,p3 = (d,e),(-b,a),derived(d,e,f32(a+a),fma)
                    else:
                        p1,p2,p3 = (c,s),(a,b),derived(c,s,f32(b+b),fma)
                    z = (y0,rotate(y1,p1,fma),rotate(y2,p2,fma),rotate(y3,p3,fma))
                for i,y in zip(indices,z,strict=True):
                    out[i] = y
    return out


def tail(q,n,inverse):
    out = q[:]
    for i in range(64):
        indices = list(range(i,n//2,64))
        v = [q[k] for k in indices]
        if not inverse:
            bands = (add(*v),sub(*v)) if len(v)==2 else butterfly(v)
        elif len(v)==2:
            a,b = v
            bands = ((f32(a[0]+b[0]),f32(-a[1]-b[1])),(f32(a[0]-b[0]),f32(b[1]-a[1])))
        else:
            (ar,ai),(br,bi),(cr,ci),(dr,di) = v
            p,q0 = f32(ar+br),f32(-ai-bi)
            r,s = f32(cr+dr),f32(ci+di)
            u,v0 = f32(ar-br),f32(bi-ai)
            x,y = f32(cr-dr),f32(ci-di)
            bands = ((f32(p+r),f32(q0-s)),(f32(u-y),f32(v0-x)),
                     (f32(p-r),f32(q0+s)),(f32(u+y),f32(v0+x)))
        for k,z in zip(indices,bands,strict=True):
            out[k] = z
    return out


def fold(p,n,c,inverse):
    m,k = n//4,n//2
    out = p[:]
    if inverse:
        out[0] = dc_split(*p[0],True)
    for j in range(1,m):
        out[j],out[k-j] = fold_pair(p[j],p[k-j],c[j],c[m-j],inverse)
    if inverse:
        out[m] = (out[m][0],-out[m][1])
    else:
        out[0] = dc_split(*p[0],False)
    return out


def forward(real,w,c):
    n = len(real)
    z = list(zip(real[::2],real[1::2],strict=True))
    q = fold(tail(stages(z,n,w),n,False),n,c,False)
    return [(q[0][0],Q(0)), *((re,-im) for re,im in q[1:]), (q[0][1],Q(0))]


def inverse(bins,w,c):
    k = len(bins)-1
    n = 2*k
    z = [(bins[0][0],bins[k][0]), *((re,-im) for re,im in bins[1:-1])]
    q = tail(stages(fold(z,n,c,True),n,w),n,True)
    return [f32(Q(2,n)*v) for pair in q for v in pair]


def examples(pi4):
    for n, sig_w, sig_c, sig_f, sig_i, dft_limit in CASES:
        w,c = weights(n,pi4)
        need((signature(list(map(bits_of,w))),signature(list(map(bits_of,c)))) == (sig_w,sig_c),
             "host-rounded ideal coefficient rows")
        real = [f32(Q((37*k+3*n)%109-54,43)) for k in range(n)]
        bins = forward(real,w,c)
        rec = inverse(bins,w,c)
        need(len(bins) == n//2+1 and bins[0][1] == bins[-1][1] == 0, "positive zero endpoints")
        need(signature([bits_of(x) for z in bins for x in z]) == sig_f, "complete forward host signature")
        need(signature(list(map(bits_of,rec))) == sig_i, "complete inverse host signature")
        direct = [sum(float(x)*exp(-2j*pi*i*k/n) for i,x in enumerate(real)) for k in range(len(bins))]
        worst = max(abs(complex(*a)-b) for a,b in zip(bins,direct,strict=True))
        need(worst <= dft_limit, "separate negative-sign DFT agrees on the finite fixture")
        need(max(abs(y-x) for x,y in zip(real,rec,strict=True)) == Q(3,2**23), "exact host reconstruction error")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError,ValueError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified: exact CP0 final butterfly order and full synthetic forward/inverse with host-rounded trig.")


if __name__ == "__main__":
    main()
