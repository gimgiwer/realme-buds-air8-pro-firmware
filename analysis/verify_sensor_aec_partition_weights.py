#!/usr/bin/env python3
"""Verify local AEC partition-weight construction and its ordinary spectral consumer."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import exp
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import (
    add,
    bits,
    from_bits,
    mul,
    rne,
    sub,
)

LITERALS = (0xC05D9914, 0xC2FC0000, 0, 0x41DDD2FE, 0x42F28C51, 0x409AF5F8, 0xBFBEBC8D, 0x4B000000)
EXPECT = (
    (1, 0x3DB9CA40, 0x3F333333, (0x3F4CCCCD,)),
    (2, 0x3E9A3500, 0x3F692C26, (0x3F1D651A,0x3E3D9ECF)),
    (4, 0x3F0C7D00, 0x3FB4903D, (0x3ECB40E9,0x3E5F157D,0x3DF4D95C,0x3D865E6D)),
    (5, 0x3F1E67C0, 0x3FD5B5BF, (0x3EABBA95,0x3E548582,0x3E038087,0x3DA2BD3D,0x3D496581)),
    (7, 0x3F35B1C0, 0x400C57FF, (0x3E82C040,0x3E39996D,0x3E03BA58,0x3DBAFC6D,0x3D84B64E,0x3D3C6216,0x3D05B427)),
)
OPS = """
54a8f2 movs r0, #0
54a8f4 strd r0, r0, [sp, #0x10]
54a8f8 strd r0, r0, [sp, #8]
54a8fc add r3, sp, #8
54a8fe mov r0, r7
54a900 mov r1, r6
54a902 movs r2, #1
54a904 str r4, [sp]
54a906 bl #0x54ba68
54ba68 push.w {r4, r5, r6, r7, r8, sb, lr}
54ba6c sub sp, #4
54ba6e ldr r7, [sp, #0x20]
54ba70 mov sb, r1
54ba72 ldr r1, [r7]
54ba74 mov r8, r0
54ba76 movs r0, #0xa4
54ba78 mov r6, r3
54ba7a mov r5, r2
54ba7c blx r1
54ba7e str r7, [r0]
54ba80 mov r4, r0
54ba82 ldrb r0, [r6]
54ba84 strb r0, [r4, #4]
54ba86 ldrb r0, [r6, #1]
54ba88 strb r0, [r4, #5]
54ba8a ldr r0, [r6, #4]
54ba8c strd sb, r5, [r4, #0x10]
54ba90 str r0, [r4, #0x4c]
54ba92 mov r0, sb
54bb9e vmov s0, r5
54bba2 vldr s2, [pc, #0x128]
54bba6 vcvt.f32.s32 s0, s0
54bbaa vldr s4, [pc, #0x124]
54bbae vdiv.f32 s0, s2, s0
54bbb2 vldr s2, [pc, #0x120]
54bbb6 vmov.f32 s6, #1.000000e+00
54bbba cmp r5, #0
54bbbc vselgt.f32 s2, s6, s2
54bbc0 vldr s6, [pc, #0x114]
54bbc4 vldr s8, [pc, #0x114]
54bbc8 vmov s10, r8
54bbcc movw r2, #0xd70a
54bbd0 vcvt.f32.s32 s10, s10
54bbd4 movt r2, #0x3ba3
54bbd8 str r2, [r4, #0x68]
54bbda ldr r2, [r4, #0x1c]
54bbdc movs r1, #0
54bbde cmp r2, #0
54bbe0 vmaxnm.f32 s0, s0, s4
54bbe4 movw r2, #0x6666
54bbe8 vrintz.f32 s4, s0
54bbec str r1, [r4, #0x50]
54bbee vsub.f32 s4, s0, s4
54bbf2 vadd.f32 s0, s0, s8
54bbf6 vadd.f32 s2, s4, s2
54bbfa vldr s4, [pc, #0xe4]
54bbfe vmov.f32 s8, #5.000000e-01
54bc02 str r1, [r4, #0x54]
54bc04 vsub.f32 s4, s4, s2
54bc08 mov.w r1, #0x3f800000
54bc0c vdiv.f32 s4, s6, s4
54bc10 vldr s6, [pc, #0xd0]
54bc14 movt r2, #0x3f66
54bc18 vmul.f32 s2, s2, s6
54bc1c vmov s6, sb
54bc20 vadd.f32 s0, s0, s2
54bc24 vcvt.f32.s32 s6, s6
54bc28 str.w r0, [r4, #0x88]
54bc2c vmul.f32 s8, s6, s8
54bc30 vdiv.f32 s6, s6, s10
54bc34 vdiv.f32 s2, s8, s10
54bc38 str r1, [r4, #0x5c]
54bc3a str r1, [r4, #0x58]
54bc3c str r2, [r4, #0x74]
54bc3e vadd.f32 s0, s0, s4
54bc42 vldr s4, [pc, #0xa4]
54bc46 vmul.f32 s0, s0, s4
54bc4a vcvt.u32.f32 s0, s0
54bc4e vstr s0, [r4, #0x6c]
54bc52 vstr s6, [r4, #0x64]
54bc9a ldr.w r0, [r4, #0x88]
54bc9e movw r1, #0x3333
54bca2 movt r1, #0x3f33
54bca6 str r1, [r0]
54bca8 ldr.w r7, [r4, #0x88]
54bcac cmp r5, #2
54bcae ldr r0, [r7]
54bcb0 str r0, [r4, #0x70]
54bcb2 blt.w #0x54be30
54bcb6 subs r1, r5, #1
54bcb8 subs r0, r5, #2
54bcba cmp r0, #3
54bcbc and r0, r1, #3
54bcc0 bhs #0x54bcec
54bcc2 movs r1, #1
54bcc4 cmp r0, #0
54bcc6 bne #0x54bda0
54bcc8 b #0x54be30
54bcec bic r2, r1, #3
54bcf0 movs r1, #0
54bcf2 movs r3, #0x10
54bcf4 add r7, r3
54bcf6 vldr s0, [r7, #-0x10]
54bcfa vldr s2, [r4, #0x6c]
54bcfe adds r1, #4
54bd00 vmul.f32 s0, s2, s0
54bd04 cmp r2, r1
54bd06 vstr s0, [r7, #-0xc]
54bd0a ldr.w r7, [r4, #0x88]
54bd0e vldr s0, [r4, #0x70]
54bd12 add r7, r3
54bd14 vldr s2, [r7, #-0xc]
54bd18 vadd.f32 s0, s2, s0
54bd1c vldr s2, [r4, #0x6c]
54bd20 vstr s0, [r4, #0x70]
54bd24 vldr s0, [r7, #-0xc]
54bd28 vmul.f32 s0, s2, s0
54bd2c vstr s0, [r7, #-8]
54bd30 ldr.w r7, [r4, #0x88]
54bd34 vldr s0, [r4, #0x70]
54bd38 add r7, r3
54bd3a vldr s2, [r7, #-8]
54bd3e vadd.f32 s0, s2, s0
54bd42 vldr s2, [r4, #0x6c]
54bd46 vstr s0, [r4, #0x70]
54bd4a vldr s0, [r7, #-8]
54bd4e vmul.f32 s0, s2, s0
54bd52 vstr s0, [r7, #-4]
54bd56 ldr.w r7, [r4, #0x88]
54bd5a vldr s0, [r4, #0x70]
54bd5e add r7, r3
54bd60 vldr s2, [r7, #-4]
54bd64 vadd.f32 s0, s2, s0
54bd68 vldr s2, [r4, #0x6c]
54bd6c vstr s0, [r4, #0x70]
54bd70 vldr s0, [r7, #-4]
54bd74 vmul.f32 s0, s2, s0
54bd78 vstr s0, [r7]
54bd7c ldr.w r7, [r4, #0x88]
54bd80 vldr s0, [r4, #0x70]
54bd84 add.w r6, r7, r3
54bd88 vldr s2, [r6]
54bd8c add.w r3, r3, #0x10
54bd90 vadd.f32 s0, s2, s0
54bd94 vstr s0, [r4, #0x70]
54bd98 bne #0x54bcf4
54bd9a adds r1, #1
54bd9c cmp r0, #0
54bd9e beq #0x54be30
54bda0 add.w r2, r7, r1, lsl #2
54bda4 vldr s2, [r4, #0x6c]
54bda8 vldr s0, [r2, #-4]
54bdac cmp r0, #1
54bdae vmul.f32 s0, s2, s0
54bdb2 vstr s0, [r2]
54bdb6 ldr.w r2, [r4, #0x88]
54bdba vldr s0, [r4, #0x70]
54bdbe add.w r3, r2, r1, lsl #2
54bdc2 vldr s2, [r3]
54bdc6 vadd.f32 s0, s2, s0
54bdca vstr s0, [r4, #0x70]
54bdce beq #0x54be30
54bdd0 vldr s0, [r3]
54bdd4 vldr s2, [r4, #0x6c]
54bdd8 adds r3, r1, #1
54bdda vmul.f32 s0, s2, s0
54bdde add.w r2, r2, r3, lsl #2
54bde2 cmp r0, #2
54bde4 vstr s0, [r2]
54bde8 ldr.w r2, [r4, #0x88]
54bdec vldr s0, [r4, #0x70]
54bdf0 add.w r3, r2, r3, lsl #2
54bdf4 vldr s2, [r3]
54bdf8 vadd.f32 s0, s2, s0
54bdfc vstr s0, [r4, #0x70]
54be00 beq #0x54be30
54be02 vldr s0, [r3]
54be06 vldr s2, [r4, #0x6c]
54be0a adds r0, r1, #2
54be0c vmul.f32 s0, s2, s0
54be10 add.w r1, r2, r0, lsl #2
54be14 vstr s0, [r1]
54be18 ldr.w r1, [r4, #0x88]
54be1c vldr s0, [r4, #0x70]
54be20 add.w r0, r1, r0, lsl #2
54be24 vldr s2, [r0]
54be28 vadd.f32 s0, s2, s0
54be2c vstr s0, [r4, #0x70]
54be30 cmp r5, #1
54be32 blt #0x54bf26
54be34 ands r0, r5, #3
54be38 mov r1, r5
54be3a beq #0x54bea2
54be3c ldr.w r2, [r4, #0x88]
54be40 subs r1, r5, #1
54be42 add.w r2, r2, r1, lsl #2
54be46 vldr s0, [pc, #0x2ac]
54be4a vldr s2, [r2]
54be4e vldr s4, [r4, #0x70]
54be52 vmul.f32 s2, s2, s0
54be56 cmp r0, #1
54be58 vdiv.f32 s2, s2, s4
54be5c vstr s2, [r2]
54be60 beq #0x54bea2
54be62 ldr.w r2, [r4, #0x88]
54be66 subs r1, r5, #2
54be68 add.w r2, r2, r1, lsl #2
54be6c vldr s4, [r4, #0x70]
54be70 vldr s2, [r2]
54be74 cmp r0, #2
54be76 vmul.f32 s2, s2, s0
54be7a vdiv.f32 s2, s2, s4
54be7e vstr s2, [r2]
54be82 beq #0x54bea2
54be84 ldr.w r0, [r4, #0x88]
54be88 subs r1, r5, #3
54be8a add.w r0, r0, r1, lsl #2
54be8e vldr s2, [r0]
54be92 vmul.f32 s0, s2, s0
54be96 vldr s2, [r4, #0x70]
54be9a vdiv.f32 s0, s0, s2
54be9e vstr s0, [r0]
54bea2 cmp r5, #4
54bea4 blo #0x54bf26
54bea6 mvn r0, #0xf
54beaa add.w r0, r0, r1, lsl #2
54beae vldr s0, [pc, #0x244]
54beb2 adds r1, #1
54beb4 ldr.w r2, [r4, #0x88]
54beb8 vldr s4, [r4, #0x70]
54bebc add r2, r0
54bebe vldr s2, [r2, #0xc]
54bec2 subs r1, #4
54bec4 vmul.f32 s2, s2, s0
54bec8 cmp r1, #1
54beca vdiv.f32 s2, s2, s4
54bece vstr s2, [r2, #0xc]
54bed2 ldr.w r2, [r4, #0x88]
54bed6 vldr s4, [r4, #0x70]
54beda add r2, r0
54bedc vldr s2, [r2, #8]
54bee0 vmul.f32 s2, s2, s0
54bee4 vdiv.f32 s2, s2, s4
54bee8 vstr s2, [r2, #8]
54beec ldr.w r2, [r4, #0x88]
54bef0 vldr s4, [r4, #0x70]
54bef4 add r2, r0
54bef6 vldr s2, [r2, #4]
54befa vmul.f32 s2, s2, s0
54befe vdiv.f32 s2, s2, s4
54bf02 vstr s2, [r2, #4]
54bf06 ldr.w r2, [r4, #0x88]
54bf0a vldr s4, [r4, #0x70]
54bf0e add r2, r0
54bf10 vldr s2, [r2]
54bf14 sub.w r0, r0, #0x10
54bf18 vmul.f32 s2, s2, s0
54bf1c vdiv.f32 s2, s2, s4
54bf20 vstr s2, [r2]
54bf24 bhi #0x54beb4
54c632 ldrd ip, r6, [r0, #0x38]
54c636 ldr r2, [r0, #0x40]
54c638 ldr.w r0, [r0, #0x88]
54c63c subs r1, r5, #1
54c63e str r0, [sp, #0x10]
54c640 add.w r0, ip, r1, lsl #2
54c6b0 ldr r5, [sp, #0x2c]
54c6b2 add.w sb, sb, #1
54c6b6 ldr r1, [sp, #0x20]
54c6b8 vadd.f32 s0, s2, s0
54c6bc cmp sb, r5
54c6be ldr r5, [sp, #0x38]
54c6c0 vstr s0, [r0]
54c6c4 add lr, r1
54c6c6 add r4, r1
54c6c8 beq.w #0x54cb88
54c704 vldr s0, [fp, #4]
54c708 vldr s2, [fp, #8]
54c70c vldr s4, [r5, #4]
54c710 vldr s6, [r5, #8]
54c714 vmul.f32 s0, s4, s0
54c718 vmul.f32 s2, s6, s2
54c71c add.w r8, r3, r7
54c720 vadd.f32 s0, s2, s0
54c724 adds r6, #8
54c726 vstr s0, [r8, #4]
54c72a subs r0, #4
54c72c vldr s0, [fp, #4]
54c730 vldr s2, [fp, #8]
54c734 vldr s4, [r5, #8]
54c738 vldr s6, [r5, #4]
54c73c vmul.f32 s0, s4, s0
54c740 vmul.f32 s2, s6, s2
54c744 add.w r7, r7, #0x20
54c748 vsub.f32 s0, s0, s2
54c74c vstr s0, [r8, #8]
54c976 ldr r0, [sp, #0x10]
54c978 cmp r5, #4
54c97a add.w r0, r0, sb, lsl #2
54c97e bhs #0x54c98c
54c980 ldr r2, [sp, #0x1c]
54c982 ldr.w fp, [sp, #0xc]
54c986 movs r5, #0
54c988 b #0x54c9e4
54c98a nop
54c98c ldr r7, [sp, #4]
54c98e ldr r2, [sp, #0x1c]
54c990 ldr.w fp, [sp, #0xc]
54c994 movs r5, #0
54c996 nop
54c998 vldr s0, [r0]
54c99c vldr s2, [r7, #0x10]
54c9a0 add.w r1, r7, #0x10
54c9a4 vmul.f32 s0, s2, s0
54c9a8 vldr s2, [r7, #0x14]
54c9ac vstr s0, [r7, #0x10]
54c9b0 adds r5, #4
54c9b2 vldr s0, [r0]
54c9b6 cmp sl, r5
54c9b8 vmul.f32 s0, s2, s0
54c9bc vldr s2, [r7, #0x18]
54c9c0 vstr s0, [r7, #0x14]
54c9c4 vldr s0, [r0]
54c9c8 vmul.f32 s0, s2, s0
54c9cc vldr s2, [r7, #0x1c]
54c9d0 vstr s0, [r7, #0x18]
54c9d4 vldr s0, [r0]
54c9d8 vmul.f32 s0, s2, s0
54c9dc vstr s0, [r7, #0x1c]
54c9e0 mov r7, r1
54c9e2 bne #0x54c998
54ca2c ldr r0, [sp, #0x3c]
54ca2e vldr s0, [r3]
54ca32 add.w r0, r2, r0, lsl #2
54ca36 ldr r1, [sp, #0x38]
54ca38 vldr s2, [r0]
54ca3c cmp r1, #3
54ca3e vadd.f32 s0, s2, s0
54ca42 vstr s0, [r0]
54dbe8 mov r0, fp
54dbea mov r1, sl
54dbec mov r2, r8
54dbee mov r3, r4
54dbf0 bl #0x54c620
"""


def div(a,b):
    return rne(Fraction(a)/Fraction(b))


def partition_weights(p, literals, gain):
    numer,minimum,_, c,d,e,h,scale = map(from_bits,literals)
    z = max(div(numer,rne(Fraction(p))),minimum)
    t = add(sub(z,int(z)),1.0)
    value = mul(add(add(add(z,d),mul(t,h)),div(c,sub(e,t))),scale)
    a = from_bits(int(value))
    unroll,tail = divmod(p-1,4)
    q = [from_bits(0x3F333333)]
    total = q[0]
    for n in (4,)*unroll + (tail,):
        for _ in range(n):
            q.append(mul(q[-1],a))
            total = add(total,q[-1])
    assert len(q) == p
    v = q.copy()
    # Normalize the end tail first, then the grouped body visits earlier words.
    end = p
    blocks,tail = divmod(p,4)
    for n in (tail,) + (4,)*blocks:
        for i in range(end-1,end-n-1,-1):
            v[i] = div(mul(q[i],gain),total)
        end -= n
    assert end == 0
    return a,total,v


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
    literal = 0x1D4B6C
    assert unpack_from("<8I",image,literal) == LITERALS
    assert (0x54BBA4 + 0x128)-0x00540000+0x1C8EA0 == literal
    assert unpack_from("<I",image,0x1D4F94) == (0x3F4CCCCD,)
    g = unpack_from("<f",image,0x1D4F94)[0]
    for p,expected_a,expected_total,expected_w in EXPECT:
        a,total,w = partition_weights(p,LITERALS,g)
        assert (bits(a),bits(total),tuple(map(bits,w))) == (expected_a,expected_total,expected_w)
        assert abs(a-exp(-2.4/p)) < 3.1e-5
        assert abs(sum(w)-g) < 1e-7
        assert all(w[i] > w[i+1] for i in range(p-1))
    # Synthetic separately rounded complex product and partition-one multiplier.
    e_r,e_i,x_r,x_i = 3.,4.,2.,1.
    v_r = add(mul(e_r,x_r),mul(e_i,x_i))
    v_i = sub(mul(e_i,x_r),mul(e_r,x_i))
    assert tuple(map(bits,(mul(v_r,g),mul(v_i,g)))) == (0x41000000,0x40800000)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"sensor AEC partition-weight verification failed: {error}\n")
    print("ok: partition decay pool, ordered recurrence, reverse normalization and update scale")


if __name__ == "__main__":
    main()
