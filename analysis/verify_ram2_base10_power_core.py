#!/usr/bin/env python3
"""Check the ordinary finite base-10 path of the shared RAM2 power core."""

from argparse import ArgumentParser
from decimal import Decimal, localcontext
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
RAM2 = 0x002B9B20 - 0x00B5A8
CP0 = 0x00200000 - 0x01D128
CP6 = 0x00200B80 - 0x02D13C
OPS = """
2068e4 vmov.f32 s0, #1.000000e+01
2068e8 vdiv.f32 s1, s1, s16
2068ec bl #0x2081d4
2081d4 b.w #0x2ba0ec
206c0a vmov.f32 s1, #2.800000e+01
206c16 vmov.f32 s0, #1.000000e+01
206c1a vdiv.f32 s1, s15, s1
206c20 bl #0x2ba0ec
2ba0ec push {r3, lr}
2ba0ee vpush {d8, d9}
2ba0f2 vmov.f32 s17, s0
2ba0f6 vmov.f32 s16, s1
2ba0fa bl #0x2ba22c
2ba33e bic r6, r6, #0xff0
2ba342 vmov s14, r4
2ba346 add.w r3, sb, #-1
2ba34a vmov.f32 s0, #1.000000e+00
2ba34e bic r6, r6, #0xf
2ba352 vmul.f32 s15, s15, s14
2ba356 vmov.f32 s11, #-1.000000e+00
2ba35a orrs r3, r2
2ba35c vmov s13, r6
2ba360 vsub.f32 s13, s14, s13
2ba364 vmov s14, r6
2ba368 vseleq.f32 s16, s11, s0
2ba36c vmul.f32 s14, s12, s14
2ba370 vfma.f32 s15, s13, s12
2ba374 vadd.f32 s13, s15, s14
2ba378 vmov r3, s13
2ba392 cmp.w r2, #0x3f000000
2ba396 bgt.w #0x2ba702
2ba39a movs r2, #0
2ba39c mov r0, r2
2ba39e bic r3, r3, #0xff0
2ba3a2 vldr s13, [pc, #0x1a8]
2ba3a6 vldr s11, [pc, #0x1a8]
2ba3aa vmov.f32 s5, #2.000000e+00
2ba3ae bic r3, r3, #0xf
2ba3b2 vldr s6, [pc, #0x1a0]
2ba3b6 vldr s4, [pc, #0x1a0]
2ba3ba vmov.f32 s0, #1.000000e+00
2ba3be vmov s12, r3
2ba3c2 vldr s7, [pc, #0x198]
2ba3c6 vldr s8, [pc, #0x198]
2ba3ca vsub.f32 s14, s12, s14
2ba3ce vldr s9, [pc, #0x194]
2ba3d2 vmul.f32 s13, s12, s13
2ba3d6 vldr s10, [pc, #0x190]
2ba3da vsub.f32 s15, s15, s14
2ba3de vmov.f32 s14, s13
2ba3e2 vfma.f32 s14, s15, s11
2ba3e6 vmov.f32 s13, s14
2ba3ea vfma.f32 s13, s12, s6
2ba3ee vmul.f32 s11, s13, s13
2ba3f2 vmov.f32 s15, s13
2ba3f6 vfma.f32 s7, s11, s4
2ba3fa vfms.f32 s15, s12, s6
2ba3fe vmov.f32 s12, s8
2ba402 vfma.f32 s12, s7, s11
2ba406 vsub.f32 s15, s14, s15
2ba40a vmov.f32 s14, s9
2ba40e vfma.f32 s15, s13, s15
2ba412 vfma.f32 s14, s12, s11
2ba416 vmov.f32 s12, s10
2ba41a vfma.f32 s12, s14, s11
2ba41e vmov.f32 s14, s13
2ba422 vfms.f32 s14, s12, s11
2ba426 vmul.f32 s11, s13, s14
2ba42a vsub.f32 s12, s14, s5
2ba42e vdiv.f32 s14, s11, s12
2ba432 vsub.f32 s15, s14, s15
2ba436 vsub.f32 s13, s15, s13
2ba43a vsub.f32 s0, s0, s13
2ba43e vmov r3, s0
2ba442 add r3, r2
2ba444 cmp.w r3, #0x800000
2ba448 blt.w #0x2ba7c6
2ba44c vmov s0, r3
2ba450 vmul.f32 s0, s0, s16
2ba454 b #0x2ba460
2ba58e asr.w r1, sl, #0x17
2ba592 ldr r0, [pc, #0x238]
2ba594 ubfx sl, sl, #0, #0x17
2ba598 subs r1, #0x7f
2ba59a cmp sl, r0
2ba59c add r3, r1
2ba59e orr r1, sl, #0x3f800000
2ba5a2 ble.w #0x2ba75c
2ba5a6 ldr r0, [pc, #0x228]
2ba5a8 cmp sl, r0
2ba5aa ble.w #0x2ba7a0
2ba5c2 vmov s15, r1
2ba5c6 vmov s14, r3
2ba5ca vmov.f32 s12, #1.000000e+00
2ba5ce asrs r3, r1, #1
2ba5d0 vcvt.f32.s32 s13, s14
2ba5d4 vldr s19, [pc, #0x200]
2ba5d8 vadd.f32 s14, s15, s2
2ba5dc orr r3, r3, #0x20000000
2ba5e0 vsub.f32 s10, s15, s2
2ba5e4 vldr s17, [pc, #0x1f4]
2ba5e8 add.w r3, r3, #0x40000
2ba5ec vldr s16, [pc, #0x1f0]
2ba5f0 vdiv.f32 s18, s12, s14
2ba5f4 vldr s8, [pc, #0x1ec]
2ba5f8 add r3, r0
2ba5fa vldr s9, [pc, #0x1ec]
2ba5fe vldr s14, [pc, #0x1ec]
2ba602 vmov s12, r3
2ba606 ldr r3, [pc, #0x1e8]
2ba608 vldr s0, [pc, #0x1e8]
2ba60c vsub.f32 s2, s12, s2
2ba610 vldr s1, [pc, #0x1e4]
2ba614 vmov.f32 s7, #3.000000e+00
2ba618 vldr s6, [pc, #0x1e0]
2ba61c vsub.f32 s2, s15, s2
2ba620 vmov.f32 s15, s16
2ba624 vmul.f32 s4, s10, s18
2ba628 vmul.f32 s11, s4, s4
2ba62c vmov r1, s4
2ba630 ands r1, r3
2ba632 vfma.f32 s17, s11, s19
2ba636 vfma.f32 s15, s17, s11
2ba63a vfma.f32 s8, s15, s11
2ba63e vmov.f32 s15, s9
2ba642 vmul.f32 s9, s11, s11
2ba646 vfma.f32 s15, s8, s11
2ba64a vmov.f32 s8, s7
2ba64e vfma.f32 s14, s15, s11
2ba652 vmov s11, r1
2ba656 vfms.f32 s10, s11, s12
2ba65a vadd.f32 s15, s4, s11
2ba65e vfma.f32 s8, s11, s11
2ba662 vfms.f32 s10, s11, s2
2ba666 vmul.f32 s12, s10, s18
2ba66a vmul.f32 s15, s15, s12
2ba66e vfma.f32 s15, s9, s14
2ba672 vadd.f32 s10, s8, s15
2ba676 vmov r1, s10
2ba67a ands r1, r3
2ba67c vmov s10, r1
2ba680 vsub.f32 s9, s10, s7
2ba684 vfms.f32 s9, s11, s11
2ba688 vsub.f32 s15, s15, s9
2ba68c vmul.f32 s15, s15, s4
2ba690 vfma.f32 s15, s12, s10
2ba694 vmov.f32 s9, s15
2ba698 vfma.f32 s9, s11, s10
2ba69c vmov r1, s9
2ba6a0 ands r1, r3
2ba6a2 vmov s14, r1
2ba6a6 vmov s9, r1
2ba6aa vfms.f32 s14, s11, s10
2ba6ae vsub.f32 s14, s15, s14
2ba6b2 vmul.f32 s14, s14, s0
2ba6b6 vfma.f32 s14, s9, s1
2ba6ba vadd.f32 s14, s14, s3
2ba6be vmov.f32 s12, s14
2ba6c2 vfma.f32 s12, s9, s6
2ba6c6 vadd.f32 s12, s12, s5
2ba6ca vadd.f32 s12, s12, s13
2ba6ce vmov r1, s12
2ba6d2 ands r1, r3
2ba6d4 vmov s12, r1
2ba6d8 vsub.f32 s15, s12, s13
2ba6dc vsub.f32 s15, s15, s5
2ba6e0 vfms.f32 s15, s9, s6
2ba6e4 vsub.f32 s15, s14, s15
2ba6e8 b #0x2ba33e
2ba6ea ldr r1, [pc, #0x114]
2ba6ec cmp r2, r1
2ba6ee bgt #0x2ba7b2
2ba6f0 bne.w #0x2ba392
2ba702 asrs r2, r2, #0x17
2ba704 mov.w r1, #0x800000
2ba708 ldr r4, [pc, #0xf8]
2ba70a cmp r3, #0
2ba70c sub.w r2, r2, #0x7e
2ba710 asr.w r2, r1, r2
2ba714 add r2, r3
2ba716 ubfx r1, r2, #0x17, #8
2ba71a ubfx r0, r2, #0, #0x17
2ba71e sub.w r1, r1, #0x7f
2ba722 orr r0, r0, #0x800000
2ba726 asr.w r4, r4, r1
2ba72a rsb.w r1, r1, #0x17
2ba72e bic.w r2, r2, r4
2ba732 asr.w r0, r0, r1
2ba736 vmov s13, r2
2ba73a it lt
2ba73c rsblt r0, r0, #0
2ba73e vsub.f32 s14, s14, s13
2ba742 lsls r2, r0, #0x17
2ba744 vadd.f32 s13, s15, s14
2ba748 vmov r3, s13
2ba74c b #0x2ba39e
2ba7a0 vmov.f32 s2, #1.500000e+00
2ba7a4 vldr s5, [pc, #0x68]
2ba7a8 vldr s3, [pc, #0x68]
2ba7ac mov.w r0, #0x200000
2ba7b0 b #0x2ba5c2
"""
WORDS = (
    (0x002BA3A2, 0x00BFD4, 0x35BFBE8C), (0x002BA3A6, 0x00BFD8, 0x3F317218),
    (0x002BA3B2, 0x00BFDC, 0x3F317200), (0x002BA3B6, 0x00BFE0, 0x3331BB4C),
    (0x002BA3C2, 0x00BFE4, 0xB5DDEA0E), (0x002BA3C6, 0x00BFE8, 0x388AB355),
    (0x002BA3CE, 0x00BFEC, 0xBB360B61), (0x002BA3D6, 0x00BFF0, 0x3E2AAAAB),
    (0x002BA592, 0x00C254, 0x001CC471), (0x002BA5A6, 0x00C258, 0x005DB3D6),
    (0x002BA5D4, 0x00C260, 0x3E53F142), (0x002BA5E4, 0x00C264, 0x3E6C3255),
    (0x002BA5EC, 0x00C268, 0x3E8BA305), (0x002BA5F4, 0x00C26C, 0x3EAAAAAB),
    (0x002BA5FA, 0x00C270, 0x3EDB6DB7), (0x002BA5FE, 0x00C274, 0x3F19999A),
    (0x002BA606, 0x00C278, 0xFFFFF000), (0x002BA608, 0x00C27C, 0x3F76384F),
    (0x002BA610, 0x00C280, 0x369DC3A0), (0x002BA618, 0x00C284, 0x3F763800),
    (0x002BA6EA, 0x00C288, 0x43160000), (0x002BA708, 0x00C28C, 0x007FFFFF),
    (0x002BA7A4, 0x00C298, 0x3F15C000), (0x002BA7A8, 0x00C29C, 0x35D1CFDC),
)
RANGES = ((0x00BFD4, 0x00BFF4), (0x00C254, 0x00C25C), (0x00C260, 0x00C290), (0x00C298, 0x00C2A0))

# Input fraction, input word, integer exponent adjustment, residual, staged and ideal result.
CASES = (
    (Q(1, 8), 0x3E000000, 0, 0x3ED49A78, 0x3FAAB0D4, 0x3FAAB0D5),
    (Q(-1, 8), 0xBE000000, 0, 0xBED49A78, 0x3F3FF911, 0x3F3FF911),
    (Q(1, 4), 0x3E800000, 1, 0xBE2D961F, 0x3FE39EA9, 0x3FE39EA9),
    (Q(-1, 4), 0xBE800000, -1, 0x3E2D961F, 0x3F0FF59A, 0x3F0FF59A),
    (Q(19, 28), 0x3F2DB6DB, 2, 0x3E8221F8, 0x4098A89C, 0x4098A89C),
    (Q(-19, 28), 0xBF2DB6DB, -2, 0xBE8221F8, 0x3E56A61A, 0x3E56A61B),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, origin):
        p = a - origin
        if a == 0x002BA73C:
            return tuple(md.disasm(image[p - 2:p + 2], a - 2))[1]
        return next(md.disasm(image[p:p + 4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        a = int(anchor, 16)
        origin = RAM2 if a >= 0x002B9B20 else (CP6 if a in (0x206C0A, 0x206C16, 0x206C1A, 0x206C20) else CP0)
        i = ins(a, origin)
        actual = f"{i.mnemonic} {i.op_str}" if i else "undecodable"
        need(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    words = {}
    for a, p, raw in WORDS:
        m = ins(a, RAM2).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        need(((a + 4) & ~3) + m.mem.disp - RAM2 == p, f"{a:#x}: reaches {p:#x}")
        word = unpack_from("<I", image, p)[0]
        need(word == raw, f"{p:#x}: exact stock literal")
        words[p] = word
    need(sorted(words) == [p for a, b in RANGES for p in range(a, b, 4)], "exact 24 referenced words")
    return words


def horner(x, coefficients):
    acc = coefficients[0]
    for v in coefficients[1:]:
        acc = fma(x, acc, v)
    return acc


def split_log(words):
    def f(off):
        return from_bits(words[off])

    def chop(x):
        return from_bits(bits_of(x) & words[0x00C278])

    u, c, k = Q(5, 4), Q(3, 2), 3
    mantissa = bits_of(u) & words[0x00C28C]
    need(words[0x00C254] < mantissa <= words[0x00C258], "base 10 selects center 1.5")
    dh = from_bits(((bits_of(u) >> 1) | 0x20000000) + 0x40000 + 0x200000)
    dl = f32(u - f32(dh - c))
    need((bits_of(dh), bits_of(dl)) == (0x3FF40000, 0x3F580000), "split denominator")
    d = f32(u - c)
    recip = f32(1 / f32(u + c))
    s = f32(d * recip)
    sh = chop(s)
    sl = f32(fma(-sh, dl, fma(-sh, dh, d)) * recip)
    sv = f32(s * s)
    polynomial = horner(sv, [f(p) for p in range(0x00C260, 0x00C278, 4)])
    r = fma(f32(sv * sv), polynomial, f32(f32(s + sh) * sl))
    th = chop(f32(fma(sh, sh, 3) + r))
    tl = f32(r - fma(-sh, sh, f32(th - 3)))
    pl = fma(sl, th, f32(tl * s))
    ph = chop(fma(sh, th, pl))
    pl = f32(pl - fma(-sh, th, ph))
    cp, cpl, cph, dph, dpl = (f(p) for p in (0x00C27C, 0x00C280, 0x00C284, 0x00C298, 0x00C29C))
    zl = f32(fma(ph, cpl, f32(pl * cp)) + dpl)
    high = chop(f32(f32(fma(ph, cph, zl) + dph) + k))
    low = f32(zl - fma(-ph, cph, f32(f32(high - k) - dph)))
    need((bits_of(high), bits_of(low)) == (0x40549000, 0x3A2784BD), "split log2(10)")
    return high, low


def reduce_integer(t, mantissa_mask):
    joined = bits_of(t)
    absolute = joined & 0x7FFFFFFF
    if absolute <= 0x3F000000:
        return 0
    exponent = absolute >> 23
    u = joined + (0x00800000 >> (exponent - 126))
    j = ((u >> 23) & 255) - 127
    magnitude = ((u & mantissa_mask) | 0x00800000) >> (23 - j)
    n = -magnitude if t < 0 else magnitude
    need(from_bits(u & ~(mantissa_mask >> j)) == n, "integer extraction agrees with masked word")
    return n


def power(e, split, words):
    def f(off):
        return from_bits(words[off])

    def chop(x):
        return from_bits(bits_of(x) & words[0x00C278])

    lh, ll = split
    eh = chop(e)
    ph = f32(lh * eh)
    pl = fma(f32(e - eh), lh, f32(ll * e))
    n = reduce_integer(f32(ph + pl), words[0x00C28C])
    ph = f32(ph - n)
    residual = f32(ph + pl)
    rh = chop(residual)
    rl = f32(pl - f32(rh - ph))
    delta, ln2, hi = (f(p) for p in (0x00BFD4, 0x00BFD8, 0x00BFDC))
    u = fma(rl, ln2, f32(rh * delta))
    z = fma(rh, hi, u)
    c = f32(u - fma(-rh, hi, z))
    zz = f32(z * z)
    poly = horner(zz, [f(p) for p in range(0x00BFE0, 0x00BFF4, 4)])
    j = fma(-poly, zz, z)
    correction = fma(z, c, c)
    div = f32(f32(z * j) / f32(j - 2))
    base = f32(1 - f32(f32(div - correction) - z))
    gain_word = bits_of(base) + (n << 23)
    return n, bits_of(residual), gain_word


def examples(words):
    split = split_log(words)
    for x, input_word, steps, residue, output, ideal in CASES:
        e = f32(x)
        need(bits_of(e) == input_word, f"rounded exponent {x}")
        need(power(e, split, words) == (steps, residue, output), f"staged result {x}")
        for digits in (64, 96):
            with localcontext() as ctx:
                ctx.prec = digits
                value = ctx.power(Decimal(10), Decimal(e.numerator) / Decimal(e.denominator))
            need(bits_of(f32(Q(value))) == ideal, f"high-precision ideal at {digits} digits: {x}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: shared RAM2 base-10 core, 24 literal words and six normal finite exponent cases.")


if __name__ == "__main__":
    main()
