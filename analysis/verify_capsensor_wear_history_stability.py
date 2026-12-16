#!/usr/bin/env python3
"""Check the nominal two-history, six-position wear classifier arithmetic."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
CONFIG = 0x2C21F4F0
A = 0x20102B2C
B = 0x20102BCC
WEIGHT_CODE = 0x3F99999A
LITERALS = (
    (0x0C10BBB6, 0x0C10BEA4, 0),
    (0x0C10BCEA, 0x0C10BEA4, 0),
    (0x0C10BD36, 0x0C10BEA4, 0),
    (0x0C10BE70, 0x0C10BEA4, 0),
    (0x0C10BC0A, 0x0C10BEA8, 0x447A0000),
    (0x0C10BC0E, 0x0C10BEAC, 0xC47A0000),
    (0x0C10BCF0, 0x0C10BEB0, WEIGHT_CODE),
    (0x0C10BD3C, 0x0C10BEB0, WEIGHT_CODE),
    (0x0C10BDBC, 0x0C10BEB0, WEIGHT_CODE),
    (0x0C10BE36, 0x0C10BEB0, WEIGHT_CODE),
    (0x0C10C0E8, 0x0C10C1D8, A),
    (0x0C10C0EA, 0x0C10C1DC, B+39*4),
    (0x0C10C106, 0x0C10C1E0, B),
    (0x0C10CA10, 0x0C10CABC, 0x201029C8),
    (0x0C10CA0E, 0x0C10CAC0, 0x20102AD0),
    (0x0C10CA00, 0x0C10CAC4, 0x20102AD8),
    (0x0C10CD52, 0x0C10CDD0, CONFIG),
    (0x0C10CD54, 0x0C10CDE0, B),
    (0x0C10CD5A, 0x0C10CE04, A),
    (0x0C10CD82, 0x0C10CE08, 0x20102F58),
    (0x0C10CF24, 0x0C10CF3C, 0x201029C0),
    (0x0C10CE7E, 0x0C10CF40, CONFIG),
    (0x0C10CE86, 0x0C10CF48, B),
    (0x0C10CE8C, 0x0C10CF4C, A),
    (0x0C10CEA0, 0x0C10CF50, 0x20102AD0),
    (0x0C10CF14, 0x0C10CF50, 0x20102AD0),
    (0x0C10CEA8, 0x0C10CF54, 0x20102AD8),
    (0x0C10CF1A, 0x0C10CF6C, 0x201029C4),
    (0x0C1B54F2, 0x0C1B54FC, 0x002BB9F9),
    (0x0C1B57D2, 0x0C1B57DC, 0x002BC091),
)
OPS = """
0c10bb90 cmp r2, #1
0c10bb98 ldr r6, [r0]
0c10bb9a ldr r7, [r1]
0c10bba6 vcvt.f32.s32 s12, s15
0c10bbb0 vcvt.f32.s32 s11, s15
0c10bbb4 movs r3, #1
0c10bbba vldr s14, [r5, #4]
0c10bbbe vldr s13, [r1, #4]
0c10bbc2 vcvt.f32.s32 s14, s14
0c10bbc6 vcvt.f32.s32 s13, s13
0c10bbca vsub.f32 s14, s14, s12
0c10bbce vsub.f32 s13, s13, s11
0c10bbd2 vabs.f32 s14, s14
0c10bbd6 vabs.f32 s13, s13
0c10bbda vadd.f32 s15, s14, s15
0c10bbde adds r3, #1
0c10bbe0 cmp r3, r2
0c10bbe2 add.w r5, r5, #4
0c10bbe6 add.w r1, r1, #4
0c10bbea vadd.f32 s15, s13, s15
0c10bbee bne #0xc10bbba
0c10bbf0 subs r3, r2, #1
0c10bbf6 vcvt.f32.s32 s19, s19
0c10bbfa vmov.f32 s14, #5.000000e-01
0c10bbfe vdiv.f32 s18, s15, s19
0c10bc02 vmul.f32 s18, s18, s14
0c10bc06 mov.w r5, #-1
0c10bc20 movs r3, #0
0c10bc22 vmov.f32 s10, s12
0c10bc26 vmov.f32 s11, s13
0c10bc2a mov r1, r5
0c10bc2c mov r8, r5
0c10bc2e mov sl, r5
0c10bc32 vldr s15, [ip, #4]
0c10bc36 vldr s14, [lr, #4]
0c10bc42 vcvt.f32.s32 s15, s15
0c10bc46 vcvt.f32.s32 s14, s14
0c10bc4a vcmpe.f32 s15, s11
0c10bc4e vmrs apsr_nzcv, fpscr
0c10bc52 vcmpe.f32 s14, s13
0c10bc56 itt gt
0c10bc58 mov sl, r3
0c10bc5a vmov.f32 s11, s15
0c10bc5e vmrs apsr_nzcv, fpscr
0c10bc62 vcmpe.f32 s15, s10
0c10bc66 itt gt
0c10bc68 mov r8, r3
0c10bc6a vmov.f32 s13, s14
0c10bc6e vmrs apsr_nzcv, fpscr
0c10bc72 vcmpe.f32 s14, s12
0c10bc76 itt mi
0c10bc78 mov r1, r3
0c10bc7a vmov.f32 s10, s15
0c10bc7e vmrs apsr_nzcv, fpscr
0c10bc82 it mi
0c10bc84 mov r5, r3
0c10bc8a it mi
0c10bc8c vmov.f32 s12, s14
0c10bc90 cmp r3, r2
0c10bc92 blt #0xc10bc32
0c10bc94 cmp r2, #6
0c10bc96 beq #0xc10bcca
0c10bc9c vcmpe.f32 s16, s20
0c10bca0 vmrs apsr_nzcv, fpscr
0c10bca4 bls #0xc10bcbe
0c10bca6 vcmpe.f32 s18, s16
0c10bcaa vmrs apsr_nzcv, fpscr
0c10bcae ite mi
0c10bcb0 movs r0, #2
0c10bcb2 movs r0, #1
0c10bcbe movs r0, #0
0c10bcca sub.w r3, sl, #2
0c10bcce cmp r3, #1
0c10bcd0 bls #0xc10bd28
0c10bcd2 subs r3, r1, #2
0c10bcd4 sub.w r2, r8, #2
0c10bcd8 cmp r3, #1
0c10bcdc bhi.w #0xc10be6a
0c10bce4 ldr.w fp, [r0, r1, lsl #2]
0c10bcf4 mov r0, r6
0c10bcfa ldr r0, [sb, #4]!
0c10bcfe sub.w r0, r0, fp
0c10bd02 bl #0xc1b54f0
0c10bd06 bic r7, r1, #0x80000000
0c10bd0c bl #0xc1b57d0
0c10bd10 vmov s15, r0
0c10bd16 cmp r4, #6
0c10bd18 vfma.f32 s17, s15, s20
0c10bd1c bne #0xc10bcfa
0c10bd20 vmov.f32 s20, s18
0c10bd2c ldr.w sl, [r0, sl, lsl #2]
0c10bd30 add.w fp, r0, #0x18
0c10bd40 mov r0, r6
0c10bd46 ldr r0, [r4], #4
0c10bd4a sub.w r0, r0, sl
0c10bd4e bl #0xc1b54f0
0c10bd52 bic r7, r1, #0x80000000
0c10bd58 bl #0xc1b57d0
0c10bd60 cmp fp, r4
0c10bd62 vfma.f32 s17, s15, s20
0c10bd66 bne #0xc10bd46
0c10bd6a vmov.f32 s20, s18
0c10bd6e sub.w r3, r8, #2
0c10bd76 ldr r3, [sp, #4]
0c10bd78 cmp r3, #1
0c10bd7a bls #0xc10bdb8
0c10bd7c subs r3, r5, #2
0c10bd7e cmp r3, #1
0c10bd80 bls #0xc10be30
0c10bd82 movs r5, #1
0c10bd86 ldr r0, [r4, #4]!
0c10bd8c sub.w r0, r0, r8
0c10bd90 bl #0xc1b54f0
0c10bd94 bic r7, r1, #0x80000000
0c10bd9a bl #0xc1b57d0
0c10bda2 cmp r5, #6
0c10bda4 vadd.f32 s17, s17, s15
0c10bda8 blt #0xc10bd86
0c10bdaa vdiv.f32 s18, s17, s19
0c10bdae vmov.f32 s15, #5.000000e-01
0c10bdb2 vmul.f32 s18, s18, s15
0c10bdc2 ldr.w r4, [r4, r8, lsl #2]
0c10bdcc subs r0, r0, r4
0c10bdce bl #0xc1b54f0
0c10bdd2 bic sb, r1, #0x80000000
0c10bdd8 bl #0xc1b57d0
0c10bde2 cmp r5, #6
0c10bde4 vfma.f32 s17, s15, s18
0c10bde8 blt #0xc10bdc8
0c10bdea vdiv.f32 s18, s17, s19
0c10bdee vmov.f32 s15, #5.000000e-01
0c10bdf2 vmul.f32 s18, s18, s15
0c10be3c ldr.w r4, [r4, r5, lsl #2]
0c10be46 subs r0, r0, r4
0c10be48 bl #0xc1b54f0
0c10be4c bic fp, r1, #0x80000000
0c10be52 bl #0xc1b57d0
0c10be5e cmp.w r8, #6
0c10be62 vfma.f32 s17, s15, s18
0c10be66 blt #0xc10be42
0c10be7a ldr r0, [r4, #4]!
0c10be82 subs r0, r0, r6
0c10be84 bl #0xc1b54f0
0c10be88 bic fp, r1, #0x80000000
0c10be8e bl #0xc1b57d0
0c10be96 cmp.w sb, #6
0c10be9a vadd.f32 s17, s17, s15
0c10be9e blt #0xc10be7a
0c10c0f0 add.w r3, r5, #0x9c
0c10c0f4 ldr r1, [r3, #-0x4]!
0c10c0f8 str r1, [r3, #4]
0c10c0fa ldr r1, [r2, #-0x4]!
0c10c0fe cmp r3, r5
0c10c100 str r1, [r2, #4]
0c10c102 bne #0xc10c0f4
0c10c104 ldr r3, [r7, #0x2c]
0c10c108 str r3, [r5]
0c10c10c str.w fp, [r2]
0c10ca04 ldr.w r3, [sb]
0c10ca08 cmp r3, #1
0c10ca14 ldr r6, [r4]
0c10ca16 ldrb.w r3, [sl]
0c10ca1a adds r6, #1
0c10ca1c str r6, [r4]
0c10ca1e cmp r3, #0
0c10ca20 bne.w #0xc10cd52
0c10cd56 ldrsh.w r2, [r3, #0x2a]
0c10cd60 movs r2, #6
0c10cd62 vcvt.f32.s32 s0, s0
0c10cd66 bl #0xc10bb88
0c10cd6a cmp r0, #2
0c10cd6c beq #0xc10cd7a
0c10cd70 ldrb.w r3, [r3, #0x28]
0c10cd74 cmp r6, r3
0c10cd76 blt.w #0xc10c4e4
0c10cd7a movs r2, #0
0c10cd7c movs r3, #0x17
0c10cd80 str r2, [r4]
0c10cd84 str.w r2, [sb]
0c10cd88 strb r3, [r4, #4]
0c10cd8c strb.w r2, [sl]
0c10cd90 str r1, [r3]
0c10ce80 movs r2, #6
0c10ce82 ldrsh.w r3, [r3, #0x2a]
0c10ce8e vcvt.f32.s32 s0, s0
0c10ce92 bl #0xc10bb88
0c10ce96 cmp r0, #2
0c10ce98 mov.w r2, #0
0c10ce9c beq #0xc10cf0e
0c10ce9e movs r3, #1
0c10cea2 strb.w r2, [sb]
0c10cea6 str r2, [r1]
0c10ceaa strb.w r3, [sl]
0c10ceae str r3, [r2]
0c10cf0e movs r3, #0x17
0c10cf12 strb r3, [r4, #4]
0c10cf18 str r2, [r3]
0c10cf1c strb.w r2, [sb]
0c10cf20 str r1, [r3]
0c10cf28 strb r2, [r3]
"""


def must(value, message):
    if not value:
        raise ValueError(message)


def word_to_rational(bits):
    return Fraction(unpack("<f", pack("<I", bits))[0])


def rn(value):
    """Nearest-even binary32 for the small finite arithmetic fixtures."""
    if value < 0:
        return -rn(-value)
    approx = unpack("<I", pack("<f", float(value)))[0]
    k = min(range(max(0, approx-1), approx+2),
            key=lambda i: (abs(word_to_rational(i)-value), i & 1))
    return word_to_rational(k)


def center(lane):
    minimum, maximum = Fraction(1000), Fraction(-1000)
    lo = hi = -1
    for i, word in enumerate(lane):
        v = rn(word)
        if v < minimum:
            minimum, lo = v, i
        if v > maximum:
            maximum, hi = v, i
    return hi if hi in (2, 3) else lo if lo in (2, 3) else 0


def score6(a, b, threshold):
    raw = Fraction(0)
    for i in range(1, 6):
        raw = rn(raw+abs(rn(rn(a[i])-rn(a[0]))))
        raw = rn(raw+abs(rn(rn(b[i])-rn(b[0]))))
    early = rn(rn(raw/5)*Fraction(1, 2))
    t = Fraction(0)
    for lane in (a, b):
        j = center(lane)
        w = word_to_rational(WEIGHT_CODE) if j else Fraction(1)
        for i in range(0 if j else 1, 6):
            mag = rn(abs(lane[i]-lane[j]))
            t = rn(t+mag*w)
    late = rn(rn(t/5)*Fraction(1, 2))
    return early, late, 0 if early >= threshold else 2 if late < threshold else 1


def first_caller_accepts(history_class, count, fallback):
    return history_class == 2 or count >= fallback


def fixture(limit, count_gate):
    z = [0]*6
    assert (limit, count_gate) == (200, 50)
    assert score6([0, 400, 400, 400, 400, 400], z, limit) == (200, 200, 0)
    assert score6([0, 0, 250, 0, 0, 0], [0, 100, 100, 100, 100, 100], limit) == (25+50, 200, 1)
    assert score6([0, 0, 500, 0, 0, 0], z, limit) == (50, 300, 1)
    assert score6([0, 0, 30, 0, 0, 0], z, limit) == (3, 18, 2)
    assert center([0, -50, 50, 50, -50, 0]) == 2  # Center max beats ties/fallback.
    assert center([0, 60, -50, -50, 60, 0]) == 2  # Max outside, first center min.
    assert center([1500, 1500, 1400, 1400, 1500, 1500]) == 0  # min sentinel untouched.
    assert not first_caller_accepts(1, 49, count_gate)
    assert first_caller_accepts(1, 50, count_gate)
    assert first_caller_accepts(2, 1, count_gate)


def verify(image):
    must(sha256(image).hexdigest() == DIGEST, "unexpected unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        va = int(p, 16)
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        must(f"{ins.mnemonic} {ins.op_str}" == expected, line)
    for va, literal, expected in LITERALS:
        ins = next(md.disasm(image[va-XIP:va-XIP+4], va, count=1))
        op = ins.operands[1]
        must(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative instruction {va:#x}")
        must(((va+4) & ~3)+op.mem.disp == literal, f"literal displacement at {va:#x}")
        must(unpack_from("<I", image, literal-XIP)[0] == expected, f"word at {literal:#x}")
    must(A+40*4 == B, "exact span between the independent starts")
    fixture(unpack_from("<h", image, 0x20751A)[0], image[0x207518])


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"capsensor wear history verification failed: {error}\n")
    print("ok: six-position wear history anchors, scores and independent fallback count")


if __name__ == "__main__":
    main()
