#!/usr/bin/env python3
"""Verify local Tonly nearest-reference comparisons and finite binary32 edges."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST
from verify_sensor_base10_approximations import LOG, log_like, rational, rn, word

LOCAL = (0x20306A18,0x3B000000,0x42C80000,0xC154CCCD,0x203050C0,0x20304E30,0x203051D4)
BOUNDARIES = (
    (0xC14B3334,0xC14B3333),
    (0xC1373334,0xC1373333),
    (0xC125999A,0xC1259999),
)
OPS = """
549e84 push {r4, r5, r6, r7, lr}
549e86 vpush {d8, d9}
549e8a ldr r5, [pc, #0x108]
549e8c sub sp, #0xc
549e8e ldr r0, [r5]
549e90 bl #0x4c6624
549e94 vldr s14, [r5, #0x2c]
549e98 vldr s15, [pc, #0xfc]
549e9c vmov.f32 s17, s0
549ea0 vmul.f32 s0, s14, s15
549ea4 bl #0x54f12c
549ea8 vmov.f32 s18, #2.000000e+01
549eac movs r4, #1
549eae vldr s15, [pc, #0xec]
549eb2 vmul.f32 s18, s0, s18
549eb6 mov r5, r4
549eb8 vldr s16, [pc, #0xe4]
549ebc vmov.f32 s19, s15
549ec0 vsub.f32 s17, s17, s18
549ec4 ldr r7, [pc, #0xdc]
549ec6 ldr r6, [pc, #0xe0]
549ec8 vsub.f32 s16, s17, s16
549ecc vcmpe.f32 s16, #0
549ed0 vmrs apsr_nzcv, fpscr
549ed4 it mi
549ed6 vneg.f32 s16, s16
549eda vcmpe.f32 s16, s15
549ede vmrs apsr_nzcv, fpscr
549ee2 add.w r3, r4, #-1
549ee6 bmi #0x549efc
549ee8 mov r0, r4
549eea ldr r3, [pc, #0xc0]
549eec adds r4, #1
549eee cmp r4, #5
549ef0 add.w r3, r3, r0, lsl #2
549ef4 beq #0x549f28
549ef6 vldr s16, [r3]
549efa b #0x549ec8
549efc vmul.f32 s15, s16, s19
549f00 vcvt.s32.f32 s15, s15
549f04 str r5, [sp, #4]
549f06 vstr s15, [sp]
549f0a mov r2, r7
549f0c mov r1, r6
549f0e movs r0, #0x45
549f10 bl #0x543574
549f14 mov r0, r4
549f16 mov r5, r4
549f18 ldr r3, [pc, #0x90]
549f1a adds r4, #1
549f1c cmp r4, #5
549f1e vmov.f32 s15, s16
549f22 add.w r3, r3, r0, lsl #2
549f26 bne #0x549ef6
4c6624 ldr.w r0, [r0, #0x18c]
4c6628 b.w #0x4c1aa0
"""


def choose(score, references):
    candidate = 1
    best = Fraction(100)
    for i,reference in enumerate(references,1):
        difference = abs(rn(score-reference))
        if difference < best:
            candidate,best = i,difference
    return candidate,best


def adjusted(feature, calibration, log_consts):
    z = rn(calibration*rational(0x3B000000))
    term = rn(20*log_like(z,log_consts))
    return rn(feature-term),term


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for line in OPS.strip().splitlines():
        p,expected = line.split(maxsplit=1)
        va = int(p,16)
        ofs = va-0x00540000+0x1C8EA0 if va >= 0x00540000 else va-0x004C0000+0x1E780C
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert (ins.mnemonic + " " + ins.op_str).strip() == expected, (p, ins.mnemonic,ins.op_str)
    literal_start = 0x1D2E34
    assert unpack_from("<7I",image,literal_start) == LOCAL
    assert 0x00540000+literal_start-0x1C8EA0 == 0x00549F94
    stored0,stored1,stored2,stored3 = unpack_from("<4I",image,0x1E5D34)
    assert (stored0,stored1,stored2,stored3) == (0xC154CCCD,0xC141999A,0xC12CCCCD,0xC11E6666)
    assert stored0 == LOCAL[3]  # It is not the first reference's source in this loop.
    refs = tuple(map(rational,(LOCAL[3],stored1,stored2,stored3)))
    for i,(lo,hi) in enumerate(BOUNDARIES):
        lo_val,hi_val = rational(lo),rational(hi)
        midpoint = (refs[i]+refs[i+1])/2
        assert lo == hi+1 and lo_val < midpoint < hi_val
        assert midpoint == (lo_val+hi_val)/2
        assert rn(midpoint) in (lo_val,hi_val) and rn(midpoint) != midpoint
        assert (choose(lo_val,refs)[0],choose(hi_val,refs)[0]) == (i+1,i+2)
        assert rn(lo_val-refs[i]) == lo_val-refs[i]
        assert rn(hi_val-refs[i+1]) == hi_val-refs[i+1]
    fixture = ((0x42B43332,4,0x42C7FFFF),(0x42B43333,1,0x42C80000))
    for score,candidate,distance in fixture:
        x = rational(score)
        assert word(rn(x-refs[3])) == distance
        assert choose(x,refs)[0] == candidate
    coefficients = tuple(map(rational,LOG))
    feature = rational(0xC14B3334)
    score,term = adjusted(feature,Fraction(512),coefficients)
    assert (word(term),word(score)) == (0xB770D2F2,0xC14B3325)
    assert choose(feature,refs)[0] == 1 and choose(score,refs)[0] == 2


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError,ValueError,AssertionError,StopIteration) as error:
        parser.exit(1,f"sensor nearest-reference verification failed: {error}\n")
    print("ok: local score fold, no representable adjacent midpoint, and finite distance-limit edge")


if __name__ == "__main__":
    main()
