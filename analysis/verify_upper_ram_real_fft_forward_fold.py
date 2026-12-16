#!/usr/bin/env python3
"""Verify the ordinary Main binary32 forward real-FFT fold and packed layout."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import cos, fsum, sin, tau
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits
from verify_upper_ram_audio import DIGEST, FLASH, TABLES, need, off

VENEERS = (
    (0x0C09237E, 0x0C1B5600, 0x19D60C, 0x0035D05D),
    (0x0C0E4864, 0x0C1B56F0, 0x19D6FC, 0x0035C105),
    (0x0C0E45CA, 0x0C1B5EB0, 0x19DEBC, 0x0035C089),
    (0x0C09299A, 0x0C1B5EC0, 0x19DECC, 0x0035D135),
)
INIT = (
    (0x35D14E, 0x35C1D4, 0x35C1F2, 0x35C1E0),
    (0x35D152, 0x35C164, 0x35C184, 0x35C172),
    (0x35D14A, 0x35C19C, 0x35C1BC, 0x35C1AA),
)
CODE = """
c092376 movs r3, #0
c092378 mov r2, sl
c092992 mov.w r1, #0x100
c0e45c4 movs r1, #1
35c0c2 bl #0x35d134
35c10e ldr r7, [r4, #0x24]
35c114 cbz r3, #0x35c160
35c116 ldr r6, [r4, #8]
35c11c bl #0x35d164
35c120 movs r3, #0
35c122 mov r2, r6
35c12a bl #0x35d05c
35c130 cbz r3, #0x35c15c
35c132 ldr r3, [r6]
35c134 subs r2, r7, #1
35c138 str r3, [r5]
35c13e add.w r0, r6, #8
35c142 adds r1, r5, #4
35c144 ldr r4, [r0], #4
35c148 adds r3, #1
35c14a cmp r3, r2
35c14c str r4, [r1], #4
35c152 ldr r3, [r6, #4]
35c154 add.w r5, r5, r7, lsl #2
35c158 str r3, [r5, #-0x4]
35c160 mov r6, r2
35d064 cbz r3, #0x35d07c
35d07e ldrh r1, [r0]
35d09e ldrh.w ip, [r0, lr, lsl #1]
35d0a2 ldrh.w r3, [r7, lr, lsl #1]
35d0d8 bhi #0x35d09e
35d0da mov r2, sl
35d0dc mov r1, r4
35d0de mov r0, r5
35d0e4 b.w #0x35cf04
35cf06 vldr s15, [r1, #4]
35cf0a vadd.f32 s15, s15, s15
35cf0e vldr s12, [r1]
35cf12 vmov.f32 s13, #2.000000e+00
35cf16 vmov.f32 s14, s15
35cf1a vmov.f32 s8, #5.000000e-01
35cf1e vfma.f32 s14, s12, s13
35cf22 vfnms.f32 s15, s12, s13
35cf26 vmul.f32 s14, s14, s8
35cf2a vmul.f32 s15, s15, s8
35cf2e ldr r3, [r0, #0x14]
35cf30 ldrh.w lr, [r0]
35cf34 vstr s14, [r2]
35cf38 vstr s15, [r2, #4]
35cf3c add.w lr, lr, #-1
35cf40 add.w r0, r3, #0x10
35cf44 add.w r3, r1, lr, lsl #3
35cf48 subs r3, #8
35cf4a adds r1, #0x10
35cf4c add.w ip, r2, #0x10
35cf50 vldr s14, [r1, #-8]
35cf54 vldr s13, [r3, #0xc]
35cf58 vldr s15, [r3, #8]
35cf5c vldr s9, [r1, #-4]
35cf60 vldr s12, [r0, #-8]
35cf64 vldr s11, [r0, #-4]
35cf68 vsub.f32 s10, s15, s14
35cf6c vadd.f32 s15, s15, s14
35cf70 vsub.f32 s14, s9, s13
35cf74 vfma.f32 s15, s12, s10
35cf78 vadd.f32 s13, s13, s9
35cf7c vfma.f32 s14, s11, s10
35cf80 vfma.f32 s15, s11, s13
35cf84 vfms.f32 s14, s12, s13
35cf88 vmul.f32 s15, s15, s8
35cf8c vmul.f32 s14, s14, s8
35cf90 add.w lr, lr, #-1
35cf94 cmp.w lr, #0
35cf98 add.w ip, ip, #8
35cf9c add.w r0, r0, #8
35cfa0 add.w r1, r1, #8
35cfa4 sub.w r3, r3, #8
35cfa8 vstr s15, [ip, #-0x10]
35cfac vstr s14, [ip, #-0xc]
35cfb0 bgt #0x35cf50
35cfb2 ldr pc, [sp], #4
"""
RAW_HASHES = (
    "7a6b4a391cc4a24f76d9717c344b9969a0277e758d36d3ae11ba02e0c1f5a6a6",
    "e32f4c2e9cc59a19bcd67ec2553fedc370ddce3db55b9a8a78110ec42dbd0cf8",
    "1401e47c4f7845a1d5e47db1228f25a30810b1b317008ec288858acb5901e215",
)


def witnesses(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, mnemonic=None, operands=None):
        p = off(a)
        z = next(md.disasm(data[p:p+4], a, count=1), None)
        need(z is not None and (mnemonic is None or z.mnemonic == mnemonic)
             and (operands is None or z.op_str == operands), f"instruction {a:#x}")
        return z

    def literal(a):
        z = ins(a, "ldr")
        m = z.operands[-1].mem
        need(m.base == ARM_REG_PC, f"PC literal {a:#x}")
        p = off(((a + 4) & ~3) + m.disp)
        return p, unpack_from("<I", data, p)[0]

    for line in CODE.strip().splitlines():
        addr, mnemonic, operands = line.split(" ", 2)
        ins(int(addr, 16), mnemonic, operands)
    for caller, veneer, file_word, target in VENEERS:
        ins(caller, "bl", f"#{veneer:#x}")
        need(literal(veneer+2) == (file_word, target), f"forward-path veneer {veneer:#x}")
        ins(veneer+4, "mov", "ip, r0")
        ins(veneer+8, "bx", "ip")
    for (n, descriptor, *_base, coeff, _radices), (select, root, load, size_store) in zip(TABLES, INIT, strict=True):
        m = n // 2
        need(literal(select)[1] == (root | 1), f"{n} size initializer")
        ins(select+2, "bx", "r3")
        ins(root+4, "mov.w", f"ip, #{m:#x}")
        ins(root+8, "movs" if n == 128 else "mov.w", f"r1, #{n:#x}")
        ins(size_store, "strh.w", "ip, [r3]")
        need(literal(load)[1] == FLASH+coeff, f"{n} real fold table")
        ins(load+4, "str", "r2, [r3, #0x14]")
        need(unpack_from("<H", data, descriptor)[0] == m, f"{n} half length")
        # Endpoint uses no row: the greatest index is m−1.
        t = unpack_from(f"<{n}f", data, coeff)
        need(all(abs(t[2*k]-sin(tau*k/n)) < 3e-8 and abs(t[2*k+1]-cos(tau*k/n)) < 3e-8
                 for k in range(1, m)), f"{n} sine/cosine row order")


def interior(pair, mirror, sine, cosine, fused=True):
    ar, ai = pair
    br, bi = mirror
    dr, di = f32(br-ar), f32(ai-bi)
    sr, si = f32(br+ar), f32(bi+ai)

    def op(u, v, w):
        return fma(u, v, w) if fused else f32(f32(u*v)+w)

    real = op(cosine, si, op(sine, dr, sr))
    imag = op(-sine, si, op(cosine, dr, di))
    return f32(real/2), f32(imag/2)


def packed(z, table):
    zr, zi = z[0]
    y = f32(zi+zi)
    out = [f32(fma(zr, 2, y)/2), f32(fma(zr, 2, -y)/2)]
    for k in range(1, len(z)):
        out.extend(interior(z[k], z[len(z)-k], *table[k]))
    return out


def fixture(data):
    def dft(values, k):
        th = -tau * k / len(values)
        f = [(cos(th*i), sin(th*i)) for i in range(len(values))]
        real = fsum(z.real*c-z.imag*s for z, (c, s) in zip(values, f, strict=True))
        imag = fsum(z.imag*c+z.real*s for z, (c, s) in zip(values, f, strict=True))
        return real, imag

    for (n, _desc, *_base, coeff, _radices), digest in zip(TABLES, RAW_HASHES, strict=True):
        m = n // 2
        raw = unpack_from(f"<{n}I", data, coeff)
        table = [(from_bits(raw[2*k]), from_bits(raw[2*k+1])) for k in range(m)]
        z = [(Fraction((11*k+2)%31-15, 16), Fraction((13*k+7)%29-14, 8)) for k in range(m)]
        out = packed(z, table)
        need(sha256(pack(f"<{n}f", *map(float, out))).hexdigest() == digest, f"{n} packed fingerprint")
        need(tuple(map(bits_of, out[:2])) == (0xBFD80000, 0x3D800000), f"{n} distinct endpoints")
        if n == 128:
            pairs = [interior(z[2], z[m-2], *table[2], fused=f) for f in (True, False)]
            need([tuple(map(bits_of, pair)) for pair in pairs] == [
                (0xBFCFBD50, 0xBEB62A17), (0xBFCFBD4F, 0xBEB62A16),
            ], "native FMA vs split at N128, k2")
        x = [((37*i+11)%47-23)/32 for i in range(n)]
        even_odd = [complex(*x[i:i+2]) for i in range(0, n, 2)]
        z = [tuple(map(f32, dft(even_odd, k))) for k in range(m)]
        out = packed(z, table)
        reordered = out[:1] + out[2:] + out[1:2]
        bins = [(reordered[0], 0), *zip(reordered[1:-1:2], reordered[2::2], strict=True), (reordered[-1], 0)]
        need(len(bins) == m+1, f"{n} N/2+1 real DFT bins")
        error = max(abs(float(got)-want) for k, pair in enumerate(bins)
                    for got, want in zip(pair, dft(x, k), strict=True))
        need(error < 2.1e-6, f"{n} independent real DFT, max {error:.8g}")
        print(f"N={n}: exact packed fingerprint and direct DFT control, max error {error:.8g}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        data = args.unpacked.read_bytes()
        witnesses(data)
        fixture(data)
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
