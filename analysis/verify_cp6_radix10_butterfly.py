#!/usr/bin/env python3
"""Verify the ordinary CP6 binary32 ten-point butterfly and finite host examples."""

from argparse import ArgumentParser
from cmath import exp
from fractions import Fraction
from hashlib import sha256
from math import tau
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x02D13C, 0x039884, 0x00200B80
OPS = """
00202c08 vpush {d8, d9, d10, d11, d12, d13, d14, d15}
00202c0c vldr s2, [r0, #8]
00202c10 vldr s15, [r0, #0x40]
00202c14 vldr s12, [r0, #0x28]
00202c18 vldr s13, [r0, #0x4c]
00202c1c vldr s10, [r0, #0x48]
00202c20 vldr s18, [r0, #0x10]
00202c24 vldr s21, [r0, #0x38]
00202c28 vldr s20, [r0, #0x30]
00202c2c vldr s23, [r0]
00202c30 vldr s16, [r0, #0xc]
00202c34 vldr s17, [r0, #0x14]
00202c38 vldr s14, [r0, #0x44]
00202c3c vldr s19, [r0, #0x3c]
00202c40 vldr s3, [r0, #0x34]
00202c44 vldr s8, [r0, #0x18]
00202c48 vldr s11, [r0, #0x20]
00202c4c vldr s9, [r0, #0x1c]
00202c50 vldr s5, [r0, #0x24]
00202c54 vadd.f32 s28, s23, s12
00202c58 vldr s24, [r0, #4]
00202c5c vldr s1, [r0, #0x2c]
00202c60 vsub.f32 s23, s23, s12
00202c64 vadd.f32 s22, s2, s10
00202c68 vadd.f32 s12, s11, s20
00202c6c vsub.f32 s10, s2, s10
00202c70 vsub.f32 s11, s11, s20
00202c74 vsub.f32 s2, s18, s15
00202c78 vsub.f32 s20, s17, s14
00202c7c vadd.f32 s18, s18, s15
00202c80 vadd.f32 s17, s17, s14
00202c84 vsub.f32 s15, s8, s21
00202c88 vsub.f32 s14, s9, s19
00202c8c vadd.f32 s8, s8, s21
00202c90 vadd.f32 s9, s9, s19
00202c94 vadd.f32 s21, s16, s13
00202c98 vadd.f32 s19, s5, s3
00202c9c vsub.f32 s16, s16, s13
00202ca0 vsub.f32 s5, s5, s3
00202ca4 vldr s7, [pc, #0x1b0]
00202ca8 vldr s4, [pc, #0x1b0]
00202cac vldr s6, [pc, #0x1b0]
00202cb0 vldr s0, [pc, #0x1b0]
00202cb4 vadd.f32 s3, s24, s1
00202cb8 vsub.f32 s13, s24, s1
00202cbc vadd.f32 s30, s10, s11
00202cc0 vadd.f32 s29, s16, s5
00202cc4 vadd.f32 s1, s2, s15
00202cc8 vsub.f32 s11, s10, s11
00202ccc vsub.f32 s5, s16, s5
00202cd0 vadd.f32 s10, s20, s14
00202cd4 vsub.f32 s15, s2, s15
00202cd8 vsub.f32 s14, s20, s14
00202cdc vadd.f32 s2, s22, s12
00202ce0 vmov.f32 s20, s23
00202ce4 vsub.f32 s22, s22, s12
00202ce8 vmov.f32 s16, s23
00202cec vadd.f32 s25, s18, s8
00202cf0 vfma.f32 s20, s22, s7
00202cf4 vsub.f32 s8, s18, s8
00202cf8 vsub.f32 s12, s23, s22
00202cfc vfms.f32 s16, s22, s0
00202d00 vmul.f32 s22, s14, s6
00202d04 vnmul.f32 s14, s4, s14
00202d08 vadd.f32 s27, s21, s19
00202d0c vadd.f32 s24, s17, s9
00202d10 vsub.f32 s21, s21, s19
00202d14 vsub.f32 s9, s17, s9
00202d18 vfma.f32 s22, s5, s4
00202d1c vfma.f32 s14, s5, s6
00202d20 vfma.f32 s20, s8, s0
00202d24 vmul.f32 s19, s1, s4
00202d28 vmul.f32 s17, s15, s6
00202d2c vmul.f32 s26, s10, s4
00202d30 vfms.f32 s16, s8, s7
00202d34 vadd.f32 s12, s12, s8
00202d38 vnmul.f32 s15, s4, s15
00202d3c vmov.f32 s23, s13
00202d40 vmov.f32 s8, s13
00202d44 vmov.f32 s5, s3
00202d48 vfma.f32 s19, s30, s6
00202d4c vfma.f32 s17, s11, s4
00202d50 vfma.f32 s15, s11, s6
00202d54 vfma.f32 s26, s29, s6
00202d58 vfms.f32 s5, s27, s7
00202d5c vfma.f32 s23, s21, s7
00202d60 vnmul.f32 s1, s6, s1
00202d64 vmov.f32 s18, s28
00202d68 vnmul.f32 s10, s6, s10
00202d6c vfms.f32 s8, s21, s0
00202d70 vmov.f32 s6, s3
00202d74 vsub.f32 s13, s13, s21
00202d78 vmov.f32 s11, s28
00202d7c vfma.f32 s23, s9, s0
00202d80 vfms.f32 s8, s9, s7
00202d84 vfms.f32 s11, s2, s7
00202d88 vadd.f32 s13, s13, s9
00202d8c vfma.f32 s18, s2, s0
00202d90 vstr s12, [r0, #0x28]
00202d94 vfma.f32 s6, s27, s0
00202d98 vadd.f32 s12, s3, s27
00202d9c vmov.f32 s9, s5
00202da0 vfma.f32 s1, s30, s4
00202da4 vfms.f32 s18, s25, s7
00202da8 vfma.f32 s10, s29, s4
00202dac vfms.f32 s6, s24, s7
00202db0 vadd.f32 s4, s20, s26
00202db4 vfma.f32 s11, s25, s0
00202db8 vfma.f32 s9, s24, s0
00202dbc vadd.f32 s12, s12, s24
00202dc0 vadd.f32 s2, s28, s2
00202dc4 vsub.f32 s3, s23, s19
00202dc8 vsub.f32 s26, s20, s26
00202dcc vstr s4, [r0, #8]
00202dd0 vadd.f32 s25, s2, s25
00202dd4 vadd.f32 s4, s18, s22
00202dd8 vstr s13, [r0, #0x2c]
00202ddc vstr s12, [r0, #4]
00202de0 vadd.f32 s13, s11, s14
00202de4 vadd.f32 s19, s19, s23
00202de8 vsub.f32 s18, s18, s22
00202dec vsub.f32 s5, s6, s17
00202df0 vadd.f32 s7, s16, s10
00202df4 vadd.f32 s17, s17, s6
00202df8 vsub.f32 s16, s16, s10
00202dfc vsub.f32 s12, s8, s1
00202e00 vsub.f32 s11, s11, s14
00202e04 vadd.f32 s1, s1, s8
00202e08 vsub.f32 s14, s9, s15
00202e0c vadd.f32 s15, s15, s9
00202e10 vstr s26, [r0, #0x48]
00202e14 vstr s25, [r0]
00202e18 vstr s19, [r0, #0x4c]
00202e1c vstr s18, [r0, #0x40]
00202e20 vstr s3, [r0, #0xc]
00202e24 vstr s4, [r0, #0x10]
00202e28 vstr s5, [r0, #0x14]
00202e2c vstr s17, [r0, #0x44]
00202e30 vstr s16, [r0, #0x38]
00202e34 vpop {d8, d9, d10, d11, d12, d13, d14, d15}
00202e38 vstr s7, [r0, #0x18]
00202e3c vstr s12, [r0, #0x1c]
00202e40 vstr s1, [r0, #0x3c]
00202e44 vstr s13, [r0, #0x20]
00202e48 vstr s11, [r0, #0x30]
00202e4c vstr s14, [r0, #0x24]
00202e50 vstr s15, [r0, #0x34]
00202e54 bx lr
0020482e bl #0x202c08
00204832 add.w r0, r5, #0x50
00204836 bl #0x202c08
0020483a add.w r0, r5, #0xa0
0020483e bl #0x202c08
00204842 add.w r0, r5, #0xf0
00204846 bl #0x202c08
0020484a add.w r0, r5, #0x140
0020484e bl #0x202c08
00204852 add.w r0, r5, #0x190
00204856 bl #0x202c08
0020485a add.w r0, r5, #0x1e0
0020485e bl #0x202c08
00204862 add.w r0, r5, #0x230
00204866 bl #0x202c08
0020486a add.w r0, r5, #0x280
0020486e bl #0x202c08
00204872 add.w r0, r5, #0x2d0
00204876 bl #0x202c08
0020487a add.w r0, r5, #0x320
0020487e bl #0x202c08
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


def butterfly(x, coeff):
    k0,k1,k2,k3=coeff
    pairs=((0,5),(1,9),(2,8),(3,7),(4,6))
    a=[padd(x[j],x[k]) for j,k in pairs]
    b=[psub(x[j],x[k]) for j,k in pairs]
    p,q=padd(a[1],a[4]),padd(a[2],a[3])
    dr,ds=psub(a[1],a[4]),psub(a[2],a[3])
    us,ud=padd(b[1],b[4]),psub(b[1],b[4])
    v,w=padd(b[2],b[3]),psub(b[2],b[3])
    def fpair(c,x,g):
        return tuple(fused(i,j,g) for i,j in zip(c,x,strict=True))
    def scal(x,g):
        return tuple(f32(t*g) for t in x)
    c1=fpair(fpair(b[0],dr,k0),ds,k3)
    c2=fpair(fpair(a[0],p,k3),q,-k0)
    c3=fpair(fpair(b[0],dr,-k3),ds,-k0)
    c4=fpair(fpair(a[0],p,-k0),q,k3)
    s1=fpair(scal(v,k1),us,k2)
    s2=fpair(scal(w,k2),ud,k1)
    s3=fpair(scal(v,-k2),us,k1)
    s4=fpair(scal(w,-k1),ud,k2)
    out=[None]*10
    out[0]=padd(padd(a[0],p),q)
    out[5]=padd(psub(b[0],dr),ds)
    for k,(c,s) in enumerate(zip((c1,c2,c3,c4),(s1,s2,s3,s4),strict=True),start=1):
        out[k]=(f32(c[0]+s[1]),f32(c[1]-s[0]))
        out[10-k]=(f32(c[0]-s[1]),f32(s[0]+c[1]))
    return out


def host_examples(coeff):
    k0, _, k2, _ = coeff
    x = [(0, 0)] * 10
    x[1] = (1, 0)
    y = butterfly(x, coeff)
    require(y[1] == (k0, -k2) and y[9] == (k0, k2) and y[5] == (-1, 0),
            "forward paired signs")

    next_one = unpack("<f", pack("<I", 0x3F800001))[0]
    x[0], x[1] = (-k0, 0), (next_one, 0)
    y = butterfly(x, coeff)
    require(word(y[1][0]) == 0x33CF1BBD, "fused center cancellation")
    require(word(f32(f32(next_one*k0)-k0)) == 0x34000000, "premature product rounding differs")

    mixed = tuple(((19*j+3) % 13 - 6, (7*j+1) % 11 - 5) for j in range(10))
    ys = butterfly(mixed, coeff)
    for k, (real, imag) in enumerate(ys):
        direct = sum(complex(*p) * exp(-1j*tau*n*k/10) for n, p in enumerate(mixed))
        require(max(abs(real-direct.real), abs(imag-direct.imag)) < 4e-6,
                f"same-bin direct DFT on mixed vector at {k}")


def off(addr):
    p = addr - EXEC + FILE_START
    require(FILE_START <= p < FILE_END, "CP6 instruction alias")
    return p


def insns(cs, data, lo, hi):
    return list(cs.disasm(data[off(lo):off(hi)], lo))


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        p = off(addr)
        insn = next(cs.disasm(data[p:p+4], addr, count=1), None)
        actual = f"{insn.mnemonic} {insn.op_str}".rstrip() if insn else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")

    calls = insns(cs, data, 0x20482E, 0x204882)
    require(len([i for i in calls if i.mnemonic == "bl" and i.op_str == "#0x202c08"]) == 11,
            "eleven second-stage calls")
    require([int(i.op_str.rsplit("#", 1)[-1], 0) for i in calls if i.mnemonic == "add.w"] ==
            [80*k for k in range(1, 11)], "consecutive 80-byte groups")
    k = insns(cs, data, 0x202C08, 0x202E56)
    accesses = [i for i in k if i.op_str.endswith("]") and "[r0" in i.op_str]
    require([i.mnemonic for i in accesses] == ["vldr"]*20 + ["vstr"]*20,
            "twenty source words before any in-place write")
    for group in (accesses[:20], accesses[20:]):
        offsets = [int(i.op_str.rsplit("#", 1)[-1][:-1], 0) if "#" in i.op_str else 0 for i in group]
        require(sorted(offsets) == list(range(0, 80, 4)), "all twenty slot words")
    require(k[-1].mnemonic == "bx" and k[-1].op_str == "lr", "exact return")
    require(unpack_from("<4I", data, 0x02F414) == (0x3F4F1BBD, 0x3F737871, 0x3F167918, 0x3E9E377A),
            "exact four coefficient words")
    host_examples(unpack_from("<4f", data, 0x02F414))
    print("CP6 radix-10: eleven calls, exact ten local output pairs and forward DFT fixture verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
