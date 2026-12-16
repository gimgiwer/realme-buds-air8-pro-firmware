#!/usr/bin/env python3
"""Verify the finite Sensor Tonly complex quotient and log-before-mean reduction."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_base10_approximations import LOG, log_like, rational
from verify_sensor_biquad_peak_and_shelves import r_sqrt
from verify_sensor_complex_fft_radix8_butterfly import add, bits, mul, rne, sub

OPS = """
4c1648 str.w sb, [r0, #4]
4c1652 cmp.w sb, #0x7d00
4c1656 it eq
4c1658 cmp r4, #0xf0
4c165a beq #0x4c1680
4c1680 movw r0, #0x101
4c1684 mov.w r1, #0x200
4c168c strd r1, r0, [r5, #8]
4c1728 ldr r0, [r5, #0xc]
4c172c movs r1, #4
4c1730 ldm.w r5, {r1, r2, r3}
4c1734 movs r7, #0xc8
4c1736 mov.w r6, #0x190
4c173a mul r7, r3, r7
4c173e mul r3, r3, r6
4c1742 sdiv r7, r7, r2
4c1746 sdiv r2, r3, r2
4c174a strd r0, r7, [r5, #0x34]
4c174e str r2, [r5, #0x3c]
54eb00 ldr r0, [r0, #0x40]
54eb02 bx lr
4c1aac ldr r0, [r0, #0x2c]
4c1aae bl #0x54eb00
4c1ab2 ldr r1, [r4, #0x30]
4c1ab4 mov r8, r0
4c1ab6 mov r0, r1
4c1ab8 bl #0x54eb00
4c1abc ldr r1, [r4, #8]
4c1abe ldr.w lr, [r4, #0x34]
4c1ac6 asrs r2, r1, #1
4c1ace subs r1, r2, #1
4c1ad4 and ip, r1, #3
4c1ae8 bic sb, r1, #3
4c1aec sub.w r3, lr, #0x10
4c1af0 movs r1, #1
4c1af2 movs r6, #0
4c1af4 movs r7, #0
4c1af8 adds r2, r0, r6
4c1afa vldr s2, [r2, #4]
4c1afe vldr s4, [r2, #8]
4c1b02 add.w r5, r8, r6
4c1b06 vldr s0, [r5, #4]
4c1b0a vmul.f32 s6, s2, s2
4c1b0e vmul.f32 s8, s4, s4
4c1b12 vldr s10, [r5, #8]
4c1b16 vadd.f32 s6, s8, s6
4c1b1a vmul.f32 s8, s2, s0
4c1b1e vmul.f32 s12, s4, s10
4c1b22 vmul.f32 s2, s2, s10
4c1b26 vmul.f32 s0, s4, s0
4c1b2a vadd.f32 s4, s12, s8
4c1b2e vsub.f32 s0, s2, s0
4c1b32 vdiv.f32 s2, s4, s6
4c1b36 vdiv.f32 s0, s0, s6
4c1b3a adds r7, #4
4c1b3c adds r1, #8
4c1b3e adds r6, #0x20
4c1b40 cmp sb, r7
4c1b42 vmul.f32 s2, s2, s2
4c1b46 vmul.f32 s0, s0, s0
4c1b4a vadd.f32 s0, s2, s0
4c1b4e vsqrt.f32 s0, s0
4c1b52 vstr s0, [r3, #0x14]
4c1ba2 vstr s0, [r3, #0x18]
4c1bf2 vstr s0, [r3, #0x1c]
4c1c42 vstr s0, [r3, #0x20]
4c1c46 add.w r3, r3, #0x10
4c1c4a bne.w #0x4c1af8
4c1c4e adds r2, r7, #1
4c1c50 cmp.w ip, #0
4c1c54 beq.w #0x4c1d92
4c1c58 add.w r3, r8, r1, lsl #2
4c1c62 add.w r3, r0, r1, lsl #2
4c1c66 add.w r2, lr, r2, lsl #2
4c1caa cmp.w ip, #1
4c1cbe vstr s0, [r2]
4c1cc2 beq #0x4c1d92
4c1d14 cmp.w ip, #2
4c1d28 vstr s0, [r2, #4]
4c1d2c beq #0x4c1d92
4c1d8e vstr s0, [r2, #8]
4c1d92 ldr.w lr, [r4, #0x34]
4c1d96 ldrd r5, r0, [r4, #0x38]
4c1d9a cmp r5, r0
4c1d9c bhs #0x4c1dcc
4c1d9e add.w r0, lr, r5, lsl #2
4c1da2 vmov.f32 s18, #2.000000e+01
4c1da6 vldr s16, [pc, #0x40]
4c1daa subs r1, r0, #4
4c1dac vldr s0, [r1, #4]
4c1db0 adds r6, r1, #4
4c1db2 bl #0x54f12c
4c1db6 vmul.f32 s0, s0, s18
4c1dba ldr r0, [r4, #0x3c]
4c1dbc vadd.f32 s16, s0, s16
4c1dc0 adds r5, #1
4c1dc2 cmp r5, r0
4c1dc4 mov r1, r6
4c1dc6 blo #0x4c1dac
4c1dc8 ldr r5, [r4, #0x38]
4c1dcc vldr s16, [pc, #0x18]
4c1dd0 subs r0, r0, r5
4c1dd2 vmov s0, r0
4c1dd6 vcvt.f32.u32 s0, s0
4c1dda vdiv.f32 s0, s16, s0
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def div(x, y):
    return rne(Fraction(x) / Fraction(y))


def ratio(a, b, c, d):
    den = add(mul(d, d), mul(c, c))
    real = div(add(mul(d, b), mul(c, a)), den)
    imag = div(sub(mul(c, b), mul(d, a)), den)
    return real, imag, r_sqrt(add(mul(real, real), mul(imag, imag)))


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        if address < 0x00540000:
            return address - 0x004C0000 + 0x1E780C
        return address - 0x00540000 + 0x1C8EA0

    def insn(address):
        i = offset(address)
        item = next(cs.disasm(image[i:i+4], address, 1), None)
        require(item is not None, f"decode {address:#x}")
        return item

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = insn(int(p, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    for site in (0x4C1DA6, 0x4C1DCC):
        op = insn(site).operands[-1]
        p = offset(((site+4) & ~3) + op.mem.disp)
        require(op.mem.base == ARM_REG_PC and p == 0x1E95F4
                and unpack_from("<I", image, p)[0] == 0, f"zero seed {site:#x}")

    n, fs = 512, 32000
    count = n//2-1
    grouped = count & ~3
    tail = count & 3
    indices = [1+k+i for k in range(0, grouped, 4) for i in range(4)]
    indices += list(range(grouped+1, grouped+1+tail))
    require((grouped, tail) == (252, 3) and indices == list(range(1, 256)),
            "full nominal interior count")
    require([(2*k-1, 2*k) for k in [indices[0], indices[-1]]] == [(1, 2), (509, 510)],
            "packed endpoint exclusion")
    low, high = 200*n//fs, 400*n//fs
    require(list(range(low, high)) == [3, 4, 5], "nominal low band")

    a, b, c, d = map(Fraction, (0.25, 0.5, 0.25, 1.5))
    real, imag, magnitude = ratio(a, b, c, d)
    require(tuple(map(bits, (real, imag, magnitude,
                            r_sqrt((a*a+b*b)/(c*c+d*d)))))
            == (0x3EB3E453, 0xBDDD67C9, 0x3EBC3706, 0x3EBC3707),
            "finite quotient versus one-round magnitude ratio")

    log_words = unpack_from("<6I", image, offset(0x54F178))
    require(log_words == LOG, "existing base-10 proxy constants")
    log_parameters = tuple(map(rational, log_words))
    table = [ratio(a, b, 3, 4) for a,b in ((-2, 1.5), (4, -3), (-6, -8))]
    require([tuple(map(bits, row)) for row in table] == [
        (0, 0x3F000000, 0x3F000000), (0, 0xBF800000, 0x3F800000),
        (0xC0000000, 0, 0x40000000),
    ], "three finite phased quotient samples")
    magnitudes = [row[2] for row in table]
    terms = [mul(20, log_like(Fraction(v), log_parameters)) for v in magnitudes]
    require(tuple(map(bits, terms)) == (0xC0C0A8E0, 0xB770D2F2, 0x40C0A8A4),
            "scaled logs in ascending bin order")
    total = 0.
    for term in terms:
        total = add(total, term)
    require((bits(total), bits(div(total, high-low))) == (0xB8340000, 0xB7700000),
            "average of the scaled log values")
    alt = mul(20, log_like(Fraction(div(sum(magnitudes), high-low)), log_parameters))
    require(bits(alt) == 0x3FAB49A1, "log of average gives a different result")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor Tonly ratio aggregation verification failed: {error}\n")
    print("ok: 255 interior quotients, nominal indices 3/4/5 and log before mean")


if __name__ == "__main__":
    main()
