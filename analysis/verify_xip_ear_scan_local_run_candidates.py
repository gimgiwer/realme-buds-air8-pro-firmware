#!/usr/bin/env python3
"""Check ordinary local ear-scan finite run admission, extrema and width scale."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
POINTERS = (
    (0x0C094156, 0x07C23C, 0x200D78E8), (0x0C094160, 0x07C240, 0x3E19999A),
    (0x0C094164, 0x07C244, 0x3F34FDF4), (0x0C094196, 0x07C248, 0),
    (0x0C094332, 0x07C658, 0xBE19999A), (0x0C094336, 0x07C65C, 0x3F34FDF4),
    (0x0C09433E, 0x07C660, 0x200D78E8), (0x0C094370, 0x07C664, 0),
)
CODE = """
c09415a adds r1, r7, r3
c09415c vmov.f32 s11, #1.000000e+00
c094168 vmov.f32 s9, #6.000000e+00
c09416e sub.w lr, r3, #4
c094174 ldrsh.w r5, [lr]
c094178 ldrsh.w r0, [lr, #2]
c09417e subs r7, r0, r5
c094180 adds r3, r7, #1
c094182 vmov s15, r3
c094186 vcvt.f32.s32 s15, s15
c09418c vdiv.f32 s13, s11, s15
c094194 mov r3, r5
c09419a add.w r1, r2, r3, lsl #2
c09419e vldr s14, [r1]
c0941a2 adds r3, #1
c0941a6 cmp r0, r3
c0941a8 vfma.f32 s15, s14, s13
c0941ac bge #0xc09419a
c0941ae vcmpe.f32 s15, s10
c0941b2 vmrs apsr_nzcv, fpscr
c0941b6 ble.w #0xc094650
c0941ba cmp r7, #0
c0941c0 bgt.w #0xc0946b8
c0941c4 ldr r0, [r3]
c0941ce str r0, [r1]
c0941d0 strh.w r5, [r3, r4, lsl #1]
c0941da vstr s9, [r3]
c0941e4 add.w lr, lr, #4
c0941ea bne #0xc094174
c09432e vmov.f32 s12, #1.000000e+00
c09433a vmov.f32 s10, #6.000000e+00
c09434e ldrsh.w r5, [ip]
c094352 ldrsh.w r1, [ip, #2]
c094358 subs r6, r1, r5
c09435a adds r3, r6, #1
c09435c vmov s15, r3
c094360 vcvt.f32.s32 s15, s15
c094366 vdiv.f32 s13, s12, s15
c09436e mov r3, r5
c094374 add.w r8, r2, r3, lsl #2
c094378 vldr s14, [r8]
c09437c adds r3, #1
c094380 cmp r1, r3
c094382 vfma.f32 s15, s14, s13
c094386 bge #0xc094374
c094388 vcmpe.f32 s15, s11
c09438c vmrs apsr_nzcv, fpscr
c094390 bpl.w #0xc09473e
c094394 cmp r6, #0
c09439a bgt.w #0xc094742
c09439e ldr r6, [r3]
c0943a4 vstr s10, [r3]
c0943ac strh.w r5, [sb, r7, lsl #1]
c0943b0 str r6, [r1]
c0943b8 add.w ip, ip, #4
c0943be bne #0xc09434e
c0946b8 vldr s14, [r3]
c0946cc strh.w r5, [r3, r4, lsl #1]
c0946d4 vstr s14, [r3]
c0946e8 add.w sb, r2, r3, lsl #2
c0946ec vldr s15, [sb]
c0946f0 vcmpe.f32 s15, s14
c0946f4 vmrs apsr_nzcv, fpscr
c0946fc ble #0xc094708
c0946fe vstr s15, [r1]
c094704 strh.w r3, [r5, r4, lsl #1]
c09470e bge #0xc0946e4
c094714 ldrsh.w sb, [r3, r4, lsl #1]
c094718 vmov s15, r7
c09471c add.w sb, sb, #1
c094720 vcvt.f32.s32 s15, s15
c094724 vmov s14, sb
c094728 vmul.f32 s15, s15, s8
c09472c vcvt.f32.s32 s14, s14
c094730 vdiv.f32 s13, s14, s15
c094738 vstr s13, [r5]
c094742 vldr s14, [r3]
c094750 strh.w r5, [sb, r7, lsl #1]
c094754 vstr s14, [r8]
c094764 add.w lr, r2, r3, lsl #2
c094768 vldr s15, [lr]
c09476c vcmpe.f32 s15, s14
c094770 vmrs apsr_nzcv, fpscr
c094778 it mi
c09477a strh.w r3, [sb, r7, lsl #1]
c094782 it mi
c094784 vstr s15, [r8]
c09478a bge #0xc094760
c09478c ldrsh.w lr, [sb, r7, lsl #1]
c094790 vmov s15, r6
c094794 add.w lr, lr, #1
c094798 vcvt.f32.s32 s15, s15
c09479c vmov s14, lr
c0947a0 vmul.f32 s15, s15, s9
c0947a4 vcvt.f32.s32 s14, s14
c0947a8 vdiv.f32 s13, s14, s15
c0947ae vstr s13, [r5]
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify_static(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        p = a-XIP
        return next(md.disasm(data[p:p+4], a, count=1))

    for line in CODE.strip().splitlines():
        a, mnemonic, operands = line.split(" ", 2)
        z = ins(int(a, 16))
        need((z.mnemonic, z.op_str) == (mnemonic, operands), f"{a}: {z.mnemonic} {z.op_str}")
    for pc, offset, expected in POINTERS:
        m = ins(pc).operands[-1].mem
        p = ((pc+4)&~3)+m.disp-XIP
        need(m.base == ARM_REG_PC and p == offset and unpack_from("<I", data, p)[0] == expected, f"literal {pc:#x}")


def run_candidate(start, seq, threshold, taper):
    inv = f32(Fraction(1, len(seq)))
    avg = Fraction(0)
    for x in seq:
        avg = fma(x, inv, avg)
    positive = threshold > 0
    if (positive and avg <= threshold) or (not positive and avg >= threshold):
        return avg, None
    peak = seq[0]
    bin_idx = start
    for offset, x in enumerate(seq[1:], 1):
        if (positive and x > peak) or (not positive and x < peak):
            peak, bin_idx = x, start+offset
    width = len(seq)-1
    q = f32(Fraction(bin_idx+1, 1)/f32(width*taper)) if width else Fraction(6)
    return avg, (bin_idx, bits_of(peak), bits_of(q))


def fixture(data):
    plus, coeff = map(from_bits, unpack_from("<2I", data, 0x07C240))
    minus, duplicate = map(from_bits, unpack_from("<2I", data, 0x07C658))
    need(plus == -minus and coeff == duplicate, "separate thresholds, shared width factor bits")
    p = tuple(Fraction(v, 8) for v in (1, 4, 4, 1))
    for sign, start, threshold, qword in ((1, 7, plus, 0x4087C8F6), (-1, 20, minus, 0x4125F59E)):
        avg, out = run_candidate(start, [sign*x for x in p], threshold, coeff)
        need(avg == sign*Fraction(5, 16) and out == (start+1, bits_of(Fraction(sign, 2)), qword),
             "four-bin extreme with earlier tie and exact Q word")
        near = from_bits(bits_of(threshold)+1)
        need(run_candidate(start, [threshold], threshold, coeff)[1] is None, "strict threshold equality")
        need(run_candidate(start, [near], threshold, coeff)[1] == (start, bits_of(near), 0x40C00000),
             "one-ULP accepted singleton has Q six")
        close = [sign*from_bits(0x3E19999A+i) for i in (-2, 1, 1)]
        avg, out = run_candidate(start, close, threshold, coeff)
        total = Fraction(0)
        for x in close:
            total = f32(total+x)
        collapsed = f32(total/3)
        need(out is None and avg == threshold and abs(collapsed) > plus, "sum-then-divide would wrongly admit")
    print("Verified strict run admission, ascending fused mean, first-extreme ties and unclamped local width scale.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        data = args.unpacked.read_bytes()
        verify_static(data)
        fixture(data)
    except (OSError, ValueError, StopIteration, KeyError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
