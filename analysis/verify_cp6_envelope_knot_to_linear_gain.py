#!/usr/bin/env python3
"""Check the staged CP6 knot→interpolation→fold→gain pipeline on finite inputs."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_cp6_envelope_exponent_interpolation import gain
from verify_cp6_envelope_knot_cosine_composition import cword, fword
from verify_cp6_envelope_trig_basis import DIGEST, VIEW, basis, f32, require, word

OPS = """
200f76 add.w r7, r4, #0x6b0
200f82 mov r1, r7
200f86 bl #0x206e84
200f8e ldr r1, [r5, #0x58]
200f90 mov r0, r7
200f92 add.w r7, r4, #0x6f0
200f98 mov r2, r7
200f9c bl #0x207ef0
206e90 mov r6, r1
207c18 vstr s12, [r6, #0x20]
207c3a pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
207ef4 mov r5, r1
207efc mov r7, r2
207efe mov r8, r0
207f18 vmov.f32 s13, #1.250000e-01
207f1c vmov.f32 s12, #3.000000e+00
207f20 vmov.f32 s10, #5.000000e+00
207f24 vmov.f32 s11, #7.000000e+00
207f28 mov ip, r8
207f2a mov lr, r7
207f2c ldr.w r2, [r8]
207f30 add.w r6, r7, #0xf0
207f34 str r2, [r7]
207f36 str r2, [r7, #4]
207f40 vsub.f32 s14, s14, s15
207f44 vfma.f32 s15, s14, s13
207f48 vstr s15, [lr, #8]
207f54 vsub.f32 s15, s15, s14
207f58 vmul.f32 s15, s15, s12
207f5c vfma.f32 s14, s15, s13
207f60 vstr s14, [lr, #0xc]
207f6c vsub.f32 s15, s15, s14
207f70 vmul.f32 s15, s15, s10
207f74 vfma.f32 s14, s15, s13
207f78 vstr s14, [lr, #0x10]
207f7c add.w ip, ip, #4
207f88 vsub.f32 s15, s15, s14
207f8c vmul.f32 s15, s15, s11
207f90 vfma.f32 s14, s15, s13
207f94 add.w lr, lr, #0x10
207f98 cmp r6, lr
207f9a vstr s14, [lr, #4]
207f9e bne #0x207f38
207fa0 vldr s15, [r8, #0x3c]
207fa4 vldr s14, [r8, #0x38]
207fa8 vsub.f32 s14, s15, s14
207fac vfma.f32 s15, s14, s13
207fb0 vstr s15, [r7, #0xf8]
207fb4 vldr s14, [r8, #0x3c]
207fb8 vldr s15, [r8, #0x38]
207fbc vsub.f32 s15, s14, s15
207fc0 vmul.f32 s12, s15, s12
207fc4 vfma.f32 s14, s12, s13
207fc8 cmp r5, #0x3f
207fca vstr s14, [r7, #0xfc]
207fce bgt #0x20807c
207fd0 rsb.w r1, r5, #0x40
207fd4 cmp r1, #0x1f
207fe2 lsl.w ip, r1, #1
207ff2 vadd.f32 s15, s15, s14
207ff6 vmul.f32 s15, s15, s13
207ffe vstmia r2!, {s15}
208022 sub.w r1, ip, r1
208026 add.w r1, r7, r1, lsl #2
20802a add.w r0, r7, ip, lsl #2
20802e ldr r6, [r0], #4
20803a str r6, [r1], #4
208048 bl #0x2b0298
2080a0 vldmia r4!, {s15}
2080fa vstr s15, [r4, #-4]
208162 vstr s15, [r4, #-4]
"""
CASES = (
    (33, 30, 3,
     "9e5030991cabc81d36f205a6bd6d58152ce218cda57ab127ea007b965ba7f708",
     "67fbca35ffd6233cc3ef695afbd2bc064d95a7f3374324d51838e5d0e6ca1ae1"),
    (49, 14, 11,
     "a499221b3434396a5e74ba8fdb54c3a8bd73ec4a2afabb65aed26fc408fd6dfa",
     "846d452b7c0f14b71c39a8d08d78b9da65b4b6892722b4c7744ad319ec8163b6"),
    (62, 1, 16,
     "978b5f86b4620af3d931ead3aaa1bc808045266cca93c6b4d4b9135c265522f4",
     "28804d104b6a446cf684c7b427a02d85763baf1995ab3190a11db2c00df30ea9"),
    (63, 0, 17,
     "0f084860f99552b825c618a0187af7259cddef6a5523c231d3b6c84f57d2f71f",
     "1c4b01a76886ceaedf4c9e57e4ba29638758bbbb6fe918fd44ae38d0ede1344a"),
    (64, 0, 17,
     "54f6a84a97ed1434082a5670124ce832c8a9c90d14b4967829dd2eb2b4714921",
     "8b6099343a52e9c1130b15c05d3170cbca19f6c06537968478a1d5a14a549015"),
)


def verify_static(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p, expected = line.split(" ", 1)
        pc = int(p, 16)
        off = pc - VIEW
        z = next(md.disasm(data[off:off+4], pc, count=1), None)
        require(z and f"{z.mnemonic} {z.op_str}" == expected, f"instruction {p}")


def fuse(a, b, c):
    return f32(Fraction(a)*Fraction(b)+Fraction(c))


def signature(v):
    return sha256(pack(f"<{len(v)}f", *v)).hexdigest()


def knots():
    # The earlier synthetic knot fixture, not a reconstruction of actual inputs.
    u = [f32(Fraction(f32(Fraction(13, 10)))/Fraction(3, 2))]
    u.extend(f32(Fraction((37*k+5) % 31-15, 17)) for k in range(1,16))
    z = []
    seed = fuse(u[0], basis(8), 0)
    for n in range(16):
        d = seed
        for k in range(1, 16):
            d = fuse(u[k], fword(cword(n,k)), d)
        old = f32(Fraction(2*((19*n+3) % 23)-23, 7))
        z.append(fuse(Fraction(-11, 8), f32(Fraction(d)*Fraction(basis(16))), old))
    require(signature(z) == "f36c769a372df5b622f30835b43e6b88687f4f321c010e7db8da00d31fa19226", "earlier W57 fixture")
    return z


def interpolate(x, *, collapse=False, copy_tail=False):
    a = [x[0], x[0]]

    def step(v, delta, k):
        if collapse:
            return fuse(delta, Fraction(k,8), v)
        return fuse(f32(Fraction(delta)*k), Fraction(1,8), v)

    for i in range(15):
        d = f32(Fraction(x[i+1])-Fraction(x[i]))
        a.extend(step(x[i], d, k) for k in (1, 3, 5, 7))
    d = f32(Fraction(x[15])-Fraction(x[14]))
    a.extend((x[-1],x[-1]) if copy_tail else (step(x[-1],d,1),step(x[-1],d,3)))
    return a


def fold(v, p):
    pairs = 64-p
    return [f32(Fraction(f32(Fraction(v[2*i])+Fraction(v[2*i+1])))/2)
            for i in range(pairs)] + v[2*pairs:]


def differences(a,b):
    return sum(word(x)!=word(y) for x,y in zip(a,b,strict=True))


def verify_host(data):
    f = tuple(map(Fraction, unpack_from("<101f", data, 0x05237C)))
    i = tuple(map(Fraction, unpack_from("<26f", data, 0x052510)))

    def linear(x):
        require(all(abs(y)<26 for y in x), "finite exponent table domain")
        return [fword(gain(Fraction(y), f, i)[-1]) for y in x]

    x = knots()
    a = interpolate(x)
    si = interpolate(x,collapse=True)
    rep = interpolate(x,copy_tail=True)
    require(a[:2] == x[:1]*2 and differences(a,si) == 22 and differences(a,rep) == 2,
            "first duplication, staged interpolation and extrapolated tail")
    wrong = linear(a)
    for p, late, short, before, after in CASES:
        v = fold(a,p)
        out = linear(v)
        require(len(v) == p and (signature(v),signature(out)) == (before,after), f"complete P={p} arrays")
        require((differences(out,fold(wrong,p)),differences(out,linear(fold(si,p))),
                 differences(out,linear(fold(rep,p)))) == (late,short,2), f"counterexamples P={p}")
        require(tuple(map(word,out[-2:])) == (0x3F2A0D7D,0x3F0E592C), "last two gains survive prefix fold")
    print("Verified 16→64 CP6 staged interpolation and five fold-before-exponent fixtures.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        data = parser.parse_args().unpacked.read_bytes()
        verify_static(data)
        verify_host(data)
    except (OSError,ValueError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
