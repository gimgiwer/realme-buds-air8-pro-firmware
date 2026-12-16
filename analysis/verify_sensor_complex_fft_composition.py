#!/usr/bin/env python3
"""Verify the assembled CFFT phase grid, stores, swaps and finite M=64 replays."""
from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from math import pi
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import bits, twiddle, zero_group

CASES = (
    (64, 0x1E12DC, 0x1E124C, 0x1E1EEC),
    (128, 0x1E12BC, 0x1E0D3C, 0x1E12EC),
    (256, 0x1E12CC, 0x1E0EDC, 0x1E16EC),
)
OPS = """
540172 str r3, [sp, #0x38]
54017a mov sl, r1
54017c mov fp, r1
54017e strd r2, r0, [sp, #0x3c]
540186 mov.w lr, #0
54018c lsr.w r7, fp, #3
5401e0 lsl.w r3, fp, #3
540354 add lr, fp
540394 bhi.w #0x5401ec
54039c bls.w #0x540700
5403d4 mov.w sb, #1
5403d8 mov.w r8, #0
5403fc add r8, r2
540404 add.w r2, r2, r8, lsl #3
540408 vldr s29, [r2]
540410 vldr s28, [r2]
540418 vldr s27, [r2]
540420 vldr s26, [r2]
540428 vldr s25, [r2]
540430 vldr s24, [r2]
540438 vldr s22, [r2]
54043c vldr s21, [r2, #4]
540440 add.w r2, r2, r1, lsl #4
540444 vldr s20, [r2, #4]
54044c vldr s15, [r2, #4]
540454 vstr s15, [sp, #4]
540458 vldr s15, [r2, #4]
540460 vstr s15, [sp, #8]
540464 vldr s15, [r2, #4]
54046c vstr s15, [sp]
540470 vldr s15, [r2, #4]
540478 vstr s15, [sp, #0xc]
54047c vldr s15, [r2, #4]
540484 vstr s15, [sp, #0x10]
5404e4 vstr s11, [r7, #-4]
540628 vstr s5, [r7]
540676 vstr s1, [ip, #-4]
54067a vstr s17, [ip]
540680 vstr s0, [r4]
540684 vstr s3, [r4, #4]
54068a vstr s6, [r1]
54068e vstr s16, [r1, #4]
540670 vstr s7, [r2]
540630 vstr s2, [r2, #4]
540694 vstr s2, [r6]
54069a vstr s5, [r6, #4]
54069e vstr s10, [r0]
5406a2 vstr s15, [r0, #4]
5406a8 vstr s12, [r5]
5406ac vstr s13, [r5, #4]
5406b4 bhi.w #0x540490
5406ba add.w sb, sb, #1
5406ec ldr r2, [sp, #0x34]
5406ee cmp r2, sb
5406f0 bne.w #0x5403ec
5406f4 ldr r3, [sp, #0x38]
5406f6 mov fp, r2
5406f8 lsls r3, r3, #3
5406fc str r3, [sp, #0x38]
5406fe b #0x540186
540700 add sp, #0x4c
540ff2 ldrh r1, [r5, #0xc]
540ff4 ldr r0, [r5, #8]
540ffe ldrh.w ip, [r0, lr, lsl #1]
541002 ldrh.w r3, [r7, lr, lsl #1]
541006 lsr.w ip, ip, #2
54100a lsrs r3, r3, #2
541018 str.w r2, [r4, ip, lsl #2]
54101c str.w sb, [r4, r3, lsl #2]
541020 adds r2, r3, #1
54102a add.w lr, lr, #2
541030 str.w r6, [r4, r8, lsl #2]
541034 str.w r3, [r4, r2, lsl #2]
541038 bhi #0x540ffe
54103a mov r2, sl
541044 b.w #0x540e64
"""


def get_tables(image, m, descriptor, start_swaps, start_coefficients):
    length, coefficients, shuffle, count = unpack_from("<H2xIIH",image,descriptor)
    assert length == m and count == {64:56,128:208,256:440}[m]
    assert coefficients == 0x20300140 + start_coefficients - 0x1E0CA0
    assert shuffle == 0x20300140 + start_swaps - 0x1E0CA0
    table = [unpack_from("<ff", image, start_coefficients+8*j) for j in range(m)]
    raw = unpack_from(f"<{count}H", image, start_swaps)
    assert all(v % 8 == 0 and v < 8*m for v in raw)
    return table, [((a//8),(b//8)) for a,b in zip(raw[::2],raw[1::2],strict=True)]


def permute(v, swaps):
    v = v.copy()
    for a,b in swaps:
        v[a],v[b] = v[b],v[a]
    return v


def dft(x):
    m = len(x)
    w = [exp(-2j*pi*k/m) for k in range(m)]
    return [sum(x[n]*w[(k*n)%m] for n in range(m)) for k in range(m)]


def ideal_dif(x, raw_table, swaps):
    m = len(x)
    f = m//64
    table = [complex(c,-s) for c,s in raw_table]
    v = x.copy()
    if f > 1:
        for j in range(64):
            row = dft([v[j+64*g] for g in range(f)])
            for p,z in enumerate(row):
                v[j+64*p] = z*table[j*p]
    for base in range(0,m,64):
        for j in range(8):
            row = dft([v[base+j+8*p] for p in range(8)])
            for p,z in enumerate(row):
                v[base+j+8*p] = z*table[f*j*p]
        for j in range(0,64,8):
            sl = slice(base+j,base+j+8)
            v[sl] = dft(v[sl])
    return permute(v,swaps)


def exact64(x, table, swaps, t):
    v = x.copy()
    for j in range(8):
        row = zero_group(v[j::8],t)
        for p,(re,im) in enumerate(row):
            v[j+8*p] = twiddle(re,im,*table[j*p]) if p and j else (re,im)
    before_second = v.copy()
    for b in range(0,64,8):
        v[b:b+8] = zero_group(v[b:b+8],t)
    return before_second,v,permute(v,swaps)


def dense(m, salt):
    return [
        ((((13*n+3+salt)%23)-11)/16, (((7*n+1+2*salt)%19)-9)/32)
        for n in range(m)
    ]


def words(row):
    return tuple(map(bits,row))


def checks(image, m, descriptor, start_swaps, start_coefficients):
    table,swaps = get_tables(image,m,descriptor,start_swaps,start_coefficients)
    f = m//64
    assert permute(list(range(m)),swaps) == [
        64*(k%f) + 8*((k//f)%8) + k//(8*f) for k in range(m)
    ]
    for salt in (0,5):
        data = [complex(*z) for z in dense(m,salt)]
        predicted = ideal_dif(data,table,swaps)
        expected = dft(data)
        assert max(abs(p-e) for p,e in zip(predicted,expected,strict=True)) < 1e-6
    if m == 64:
        t = unpack_from("<f",image,0x1C932C)[0]
        assert bits(t) == 0x3F3504F3
        data = dense(64,0)
        first,pre,out = exact64(data,table,swaps,t)
        assert words(first[25]) == (0xBC99A39A,0x3E42FD8F)
        assert words(pre[8]) == words(out[1]) == (0x3EABEC84,0xBE0F338C)
        assert words(pre[1]) == words(out[8]) == (0xBFAA70D1,0xC0BFA9FB)
        assert words(out[0]) == (0x3EA00000,0xBE000000)
        assert words(out[3]) == (0xC0200272,0xBFD8516A)
        assert words(out[63]) == (0x3EC99FA5,0xBDEFC67A)
        reference = dft([complex(*z) for z in data])
        assert words((reference[1].real,reference[1].imag)) == (0x3EABEC84,0xBE0F338A)
        assert max(abs(complex(*p)-e) for p,e in zip(out,reference,strict=True)) < 5e-7


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        p,expected = line.split(maxsplit=1)
        va = int(p,16)
        ofs = va-0x00540000+0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (p, ins.mnemonic,ins.op_str)
    for case in CASES:
        checks(image,*case)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"sensor complex FFT composition verification failed: {error}\n")
    print("ok: all three ideal CFFT compositions, ordered swaps and finite exact M=64 fixture")


if __name__ == "__main__":
    main()
