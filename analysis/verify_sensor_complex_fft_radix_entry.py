#!/usr/bin/env python3
"""Check sensor complex FFT stage entries, indexed twiddles and radix geometry."""
from argparse import ArgumentParser
from hashlib import sha256
from math import cos, pi, sin
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

CASES = (
    (64, 0x1E12DC, 0x1E1EEC),
    (128, 0x1E12BC, 0x1E12EC),
    (256, 0x1E12CC, 0x1E16EC),
)
OPS = """
540fdc mov r4, r1
540fde ldrh r1, [r0]
540fe0 cmp.w r1, #0x100
540fe4 beq #0x54106a
540fe8 cmp r1, #0x40
540fea beq #0x541056
540fee cmp r1, #0x80
540ff0 beq #0x541088
541056 movs r3, #1
541058 mov r0, r4
54105a ldr r2, [r5, #4]
54105c bl #0x540168
54106a mov r1, r4
54106c mov r0, r5
54106e bl #0x540894
541072 ldrh r1, [r5, #0xc]
541088 mov r1, r4
54108a mov r0, r5
54108c bl #0x54070c
540716 ldrh r7, [r4]
540718 ldr r2, [r4, #4]
54071a lsrs r1, r7, #1
54071c add.w r5, r0, r7, lsl #2
540720 lsrs r7, r7, #3
540728 lsl.w ip, r1, #2
54072c add.w ip, ip, #0x10
540730 add.w r3, r0, #0x10
540734 add.w r6, r2, #0x10
540738 add.w r7, r3, r7, lsl #4
54073c add.w r2, r0, ip
540740 add.w lr, r5, #0x10
540744 add ip, r5
540746 vldr s11, [ip, #-8]
54074e vldr s6, [ip, #-0x10]
540756 vldr s9, [lr, #-8]
54075e vldr s1, [lr, #-0x10]
540766 vldr s0, [r3, #-0x10]
54076e vldr s4, [r3, #-8]
540776 vldr s7, [r2, #-0x10]
54077e vldr s15, [r2, #-8]
54079e vadd.f32 s23, s0, s1
5407a8 vstr s23, [r3, #-0x10]
5407b8 vstr s19, [r2, #-0x20]
5407c8 adds r6, #0x10
5407ca vsub.f32 s13, s13, s8
5407ce vsub.f32 s6, s6, s7
5407d6 vldr s11, [r6, #-0x20]
5407de vsub.f32 s4, s4, s9
5407e2 vldr s12, [r6, #-0x1c]
5407e6 vsub.f32 s5, s5, s10
5407ea vnmul.f32 s9, s11, s13
5407ee vsub.f32 s1, s0, s1
5407f2 vsub.f32 s3, s2, s3
5407f6 vmul.f32 s10, s6, s11
5407fa vmul.f32 s7, s3, s12
5407fe vfma.f32 s10, s13, s12
540802 vnmul.f32 s8, s12, s1
54080a vfma.f32 s8, s3, s11
54080e vfma.f32 s13, s6, s12
540812 vfma.f32 s7, s1, s11
54081a vstr s8, [lr, #-0xc]
54081e vstr s7, [lr, #-0x10]
540822 vstr s10, [ip, #-0x1c]
540826 vstr s13, [ip, #-0x20]
54082a vldr s12, [r6, #-0x18]
54082e vldr s13, [r6, #-0x14]
540856 adds r3, #0x10
540858 cmp r3, r7
54086e bne.w #0x540746
540874 uxth r1, r1
540876 movs r3, #2
540878 str r1, [sp, #4]
54087a bl #0x540168
54087e movs r3, #2
540880 mov r0, r5
540882 ldr r1, [sp, #4]
540884 ldr r2, [r4, #4]
540890 b.w #0x540168
5408a0 ldrh r1, [r3]
5408a6 lsrs r1, r1, #1
5408a8 add.w r6, r0, r1, lsl #3
5408b0 add.w r7, r6, r1, lsl #2
5408c4 add.w r5, r0, r1, lsl #2
5408ee ldr r2, [r2, #4]
5408f4 vstr s6, [r0]
540908 mov r4, r5
54090a str r6, [sp]
54090c str r6, [sp, #8]
54090e mov r6, r0
54092c add.w ip, r2, #8
540938 add.w ip, r2, #0x10
540946 add.w ip, r2, #0x18
540962 lsls r3, r1, #2
540964 lsrs r1, r1, #1
540966 str r1, [sp, #0x28]
540968 subs r1, #2
54096e lsrs r1, r1, #1
540970 vstr s12, [r0, #4]
540974 str r5, [sp, #0x24]
540976 vstr s7, [r5]
54097a vstr s10, [r5, #4]
540980 vstr s13, [ip]
540984 vstr s9, [ip, #4]
540988 vstr s14, [r7]
54098c vstr s15, [r7, #4]
540998 ldr r4, [sp, #8]
54099a subs r3, #0xc
54099c ldr.w fp, [sp, #4]
5409a0 sub.w r6, r5, #0xc
5409a4 add.w lr, r5, #0x10
5409a8 sub.w ip, r4, #0xc
5409ac add.w sl, r2, #0x20
5409b0 add.w sb, r2, #0x30
5409b4 add.w r5, r4, #0x10
5409b8 add r3, r7
5409ba add.w r8, r0, #0x10
5409be sub.w r4, r7, #0xc
5409c2 add.w r2, r7, #0x10
5409c6 vldr s13, [r2, #-8]
5409ca vldr s10, [lr, #-8]
5409ce vldr s8, [r5, #-8]
5409d2 vldr s14, [r8, #-8]
540a40 vldr s18, [r4, #8]
540a44 vldr s17, [r3, #8]
540a48 vldr s15, [r6, #8]
540a54 vldr s11, [ip, #8]
540a58 vldr s0, [r4, #4]
540a5c vldr s7, [r3, #4]
540a60 vldr s4, [r6, #4]
540a74 vldr s16, [ip, #4]
540ac4 vldr s12, [fp, #-8]
540ac8 vldr s15, [fp, #-4]
540ad4 vmul.f32 s18, s6, s15
540ae0 vmul.f32 s0, s13, s12
540ae8 vfma.f32 s0, s4, s15
540aec vnmul.f32 s17, s15, s5
540af0 vnmul.f32 s16, s12, s4
540af8 vfma.f32 s4, s5, s12
540b00 vfma.f32 s5, s6, s12
540b08 vfma.f32 s12, s13, s15
540b0c vstr s5, [lr, #-0xc]
540b10 vstr s4, [lr, #-0x10]
540b14 vstr s12, [ip, #8]
540b18 vstr s0, [ip, #4]
540b1c vldr s15, [sl, #-0xc]
540b24 vldr s12, [sl, #-0x10]
540b38 vfms.f32 s13, s7, s12
540b3c vfma.f32 s15, s8, s12
540b58 vldr s13, [sb, #-0x18]
540b5c vldr s15, [sb, #-0x14]
540b88 subs r1, #1
540b8a sub.w ip, ip, #8
540b8e sub.w r3, r3, #8
540b92 sub.w r6, r6, #8
540b96 sub.w r4, r4, #8
540ba2 add.w fp, fp, #8
540ba6 add.w sl, sl, #0x10
540baa add.w r5, r5, #8
540bae add.w sb, sb, #0x18
540bba bne.w #0x5409c6
540bc2 ldr r3, [sp, #0x2c]
540bc4 add.w r2, r1, r3, lsl #3
540bcc add.w r2, r2, r3, lsl #3
540bd4 add.w r2, r2, r3, lsl #3
540bdc add.w r2, r2, r3, lsl #4
540be4 add.w r2, r2, r3, lsl #3
540bec add.w r2, r2, r3, lsl #3
540bf4 add.w r3, r3, r3, lsl #1
540bf8 add.w r3, r2, r3, lsl #3
540bfe ldr r2, [sp, #0x1c]
540c06 vldr s7, [r5]
540c1e vadd.f32 s13, s14, s11
540c70 vldr s13, [r4, #4]
540c80 vldr s7, [r4]
540ca2 vldr s13, [r4, #4]
540ca6 vldr s9, [r4]
540cce vldr s13, [r2, #4]
540cd2 vldr s11, [r2]
540ce6 ldrh.w r1, [sp, #0x28]
540cea movs r3, #4
540cf8 ldr r2, [r4, #4]
540cfa bl #0x540168
540cfe ldr r1, [sp, #0x14]
540d00 ldr r0, [sp, #0x24]
540d02 ldr r2, [r4, #4]
540d04 movs r3, #4
540d08 bl #0x540168
540d0c ldr r0, [sp, #8]
540d0e ldr r1, [sp]
540d10 ldr r2, [r4, #4]
540d12 movs r3, #4
540d14 bl #0x540168
540d18 movs r3, #4
540d1a mov r0, r7
540d1c ldr r1, [sp]
540d1e ldr r2, [r4, #4]
540d2a b.w #0x540168
540172 str r3, [sp, #0x38]
540176 vldr s23, [pc, #0x314]
54017a mov sl, r1
54017c mov fp, r1
54017e strd r2, r0, [sp, #0x3c]
540186 mov.w lr, #0
54018c lsr.w r7, fp, #3
540190 add.w r1, r5, r7, lsl #5
540194 add.w r4, r1, r7, lsl #4
5401e0 lsl.w r3, fp, #3
54020c vadd.f32 s1, s9, s8
540238 vadd.f32 s5, s10, s7
540248 vstr s5, [ip, #-4]
540250 vstr s10, [r1]
540260 vfms.f32 s3, s11, s23
540264 vfma.f32 s14, s11, s23
540268 vfma.f32 s12, s15, s23
5402e0 vfms.f32 s7, s2, s23
540324 vstr s22, [ip]
54032c vstr s11, [r1, #4]
540354 add lr, fp
540356 cmp sl, lr
540394 bhi.w #0x5401ec
540398 ldr r2, [sp, #0x34]
54039a cmp r2, #7
54039c bls.w #0x540700
5403d4 mov.w sb, #1
5403d8 mov.w r8, #0
5403ec ldr r2, [sp, #0x38]
5403ee mov lr, sb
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
540488 b #0x540490
54066c add lr, fp
54066e cmp sl, lr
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
"""


def read_twiddles(image, m, descriptor, start):
    length, pointer = unpack_from("<H2xI", image, descriptor)
    assert length == m
    assert pointer == 0x20300140 + start - 0x1E0CA0
    table = [unpack_from("<ff", image, start+8*j) for j in range(m)]
    for j, (c, s) in enumerate(table):
        angle = 2*pi*j/m
        assert abs(c-cos(angle)) < 3e-8 and abs(s-sin(angle)) < 3e-8
    return table


def twiddle(table, j):
    c, s = table[j]
    return complex(c, -s)


def radix2_checks(table):
    indices = [2*g + extra + lane for g in range(16) for extra in (0, 32) for lane in (0, 1)]
    assert sorted(indices) == list(range(64)) and len(set(indices)) == 64
    for j in range(32):
        c, s = table[j]
        assert table[j+32] == (-s, c)
    a, b = 2+3j, -1+4j
    assert (a+b, a-b) == (1+7j, 3-1j)
    assert (a-b)*twiddle(table, 32) == -1-3j


def radix4(values):
    a, b, c, d = values
    return (
        (a+c)+(b+d),
        (a-c)-1j*(b-d),
        (a+c)-(b+d),
        (a-c)+1j*(b-d),
    )


def radix4_checks(table):
    indices = [0, *(k for j in range(1, 32) for k in (j, 64-j)), 32]
    assert sorted(indices) == list(range(64)) and len(set(indices)) == 64
    default = (2+3j, -1+4j, 5-2j, 3+1j)
    row = radix4(default)
    assert row == (9+6j, 9j, 5-4j, -6+1j)
    for j in range(1, 32):
        for p in (1, 2, 3):
            c, s = table[p*j]
            assert table[p*(64-j)] == ((s, c), (-c, s), (-s, -c))[p-1]
    expected = (
        0.22087106+8.99728937j,
        6.36396103+6.36396103j,
        8.99728937+0.22087106j,
    )
    for k, reference in zip((1, 32, 63), expected, strict=True):
        assert abs(row[1]*twiddle(table, k)-reference) < 3e-7


def radix8_checks(tables, sqrt_half):
    row = (
        1, complex(sqrt_half, -sqrt_half), -1j, complex(-sqrt_half, -sqrt_half),
        -1, complex(-sqrt_half, sqrt_half), 1j, complex(sqrt_half, sqrt_half),
    )
    assert all(abs(ref-twiddle(tables[64], 8*p)) < 3e-8 for p, ref in enumerate(row))
    # Lane stride 8 before the recurrence, then 8 contiguous groups of eight.
    assert sorted(j+8*p for j in range(8) for p in range(8)) == list(range(64))
    assert sorted(8*g+p for g in range(8) for p in range(8)) == list(range(64))
    for m in tables:
        f = m//64
        assert f in (1, 2, 4)
        assert f*7*7 < m
        # The first radix's phase grid is identical across the three widened tables.
        assert all(tables[m][f*j*p] == tables[64][j*p] for j in range(8) for p in range(8))


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ofs = va-0x00540000+0x1C8EA0
        ins = next(md.disasm(image[ofs:ofs+4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (p, ins.mnemonic, ins.op_str)
    literal = 0x1C932C
    assert unpack_from("<I", image, literal) == (0x3F3504F3,)
    assert 0x00540178 + 0x314 == 0x0054048C == 0x00540000+literal-0x1C8EA0
    tables = {m: read_twiddles(image, m, descriptor, start) for m, descriptor, start in CASES}
    radix2_checks(tables[128])
    radix4_checks(tables[256])
    radix8_checks(tables, unpack_from("<f", image, literal)[0])


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor complex FFT radix entry verification failed: {error}\n")
    print("ok: 64/128/256 complex stage entries, companion phases and radix-8 stride")


if __name__ == "__main__":
    main()
