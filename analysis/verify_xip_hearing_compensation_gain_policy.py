#!/usr/bin/env python3
"""Check normal local six-to-five hearing-compensation gain policy."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from verify_init_data_map import FILE_BASE, RAM_BASE
from verify_ram2_pcm_log_exp import f32, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
# Letter order A/B/C/D is the order in initialized data, not in the XIP pool.
DATA = (
    (0x0C093970, 0x07BB34, 0x200C8CDC), (0x0C0938C4, 0x07BB2C, 0x200C8D0C),
    (0x0C0938DA, 0x07BB4C, 0x200C8D3C), (0x0C09399A, 0x07BB38, 0x200C8D6C),
    (0x0C0938A8, 0x07BB20, 0), (0x0C093A8C, 0x07BB3C, 0x200D6C70),
)
VALUES = (-55, -49, -41, -35, -25, -19, -11, -5, 3, 7, 13, 17)
MATCH = (
    (0x0C09388E, 0x0C093896), (0x0C093886, 0x0C093B06), (0x0C09387E, 0x0C093B0A),
    (0x0C093876, 0x0C093B02), (0x0C09386E, 0x0C093AFE), (0x0C093866, 0x0C093ABC),
    (0x0C09385E, 0x0C093AAE), (0x0C093858, 0x0C093AAA), (0x0C093852, 0x0C093AA6),
    (0x0C09384E, 0x0C09394E), (0x0C09384A, 0x0C09394A), (0x0C093846, 0x0C09393A),
)
CODE = """
c08acec ldrsb.w r1, [r2, #9]
c08acf0 adds r2, #3
c08acfc movs r2, #6
c08ad02 bl #0xc0937f0
c08ad06 movs r2, #6
c08ad0c bl #0xc0937f0
c093822 movs r4, #1
c093826 mov r7, r4
c093828 ldr.w r3, [r8]
c09382c ldr r1, [r2, #4]!
c093832 cmp r3, r1
c093834 it ne
c093836 movs r7, #0
c09383a bne #0xc09382c
c09389c str r3, [r5], #4
c0938a2 ldrd r3, r1, [r8, #0xc]
c0938ac add r3, r1
c0938ae ldr.w r2, [r8, #0x14]
c0938b2 add.w r3, r3, r3, lsr #31
c0938b6 asrs r3, r3, #1
c0938b8 str.w r3, [r8, #0xc]
c0938bc str.w r2, [r8, #0x10]
c0938c6 add.w r4, sb, #4
c0938ca cmp r1, #0xb
c0938ce vmov.f32 s17, s16
c0938d4 mov.w r5, #1
c0938e4 vldr s14, [r0]
c0938e8 vstr s14, [r6]
c0938f4 vcmp.f32 s16, s15
c0938f8 vmrs apsr_nzcv, fpscr
c093900 it mi
c093902 vmov.f32 s16, s15
c093906 cmp r5, #4
c093908 vadd.f32 s17, s17, s14
c093910 beq #0xc093952
c093912 cmp r5, #3
c093914 ite ne
c093916 mov r0, r3
c093918 mov r0, fp
c09391e cmp r1, #0xb
c093952 vmov.f32 s15, #5.000000e+00
c093956 vcmpe.f32 s16, s15
c09395a vmrs apsr_nzcv, fpscr
c09395e ldr.w r1, [r8]
c093962 itt gt
c093964 add.w r1, r1, r1, lsr #31
c093968 asrs r1, r1, #1
c09396a cmp r1, #0xb
c093978 str.w r3, [sb]
c093980 vcmpe.f32 s16, s15
c093984 vmrs apsr_nzcv, fpscr
c093988 ldr.w r1, [r8, #0x10]
c09398c itt gt
c09398e add.w r1, r1, r1, lsr #31
c093992 asrs r1, r1, #1
c093994 cmp r1, #0xb
c0939a4 vstr s14, [sb, #0x10]
c0939a8 vldr s15, [sb]
c0939ac vadd.f32 s17, s15, s17
c0939b4 vadd.f32 s17, s14, s17
c0939bc vcmp.f32 s13, s14
c0939c8 vmov.f32 s12, #5.000000e+00
c0939cc add.w r2, r2, #0x14
c0939d0 vselgt.f32 s14, s13, s14
c0939d6 vdiv.f32 s11, s17, s12
c0939dc vldmia r3!, {s13}
c0939e8 vselgt.f32 s14, s13, s14
c0939ee bne #0xc0939dc
c0939f0 vmov.f32 s12, #6.000000e+00
c0939f4 vcmpe.f32 s11, s12
c0939f8 vmrs apsr_nzcv, fpscr
c0939fc vmov.f32 s10, #2.000000e+00
c093a00 vmov.f32 s9, #9.000000e+00
c093a04 vmov.f32 s13, #1.200000e+01
c093a08 bgt #0xc093a14
c093a0a vcmpe.f32 s14, s9
c093a0e vmrs apsr_nzcv, fpscr
c093a12 blt #0xc093a1c
c093a14 vsub.f32 s15, s15, s10
c093a18 vstr s15, [r4, #-4]
c093a1c vcmpe.f32 s15, s13
c093a20 vmrs apsr_nzcv, fpscr
c093a24 it gt
c093a26 vstr s13, [r4, #-4]
c093a2a cmp r3, r4
c093a30 beq #0xc093a42
c093a32 vcmpe.f32 s11, s12
c093a3a vldmia r4!, {s15}
c093a3e bgt #0xc093a14
c093a40 b #0xc093a0a
c093a42 cmp r7, #0
c093a44 bne #0xc093ac8
c093a46 vldr s13, [sb, #8]
c093a4a vldr s15, [sb, #4]
c093a4e vldr s14, [sb, #0xc]
c093a52 vadd.f32 s15, s15, s13
c093a56 vmov.f32 s12, #3.000000e+00
c093a5a vadd.f32 s15, s15, s14
c093a5e vldr s13, [sb]
c093a62 vdiv.f32 s14, s15, s12
c093a66 vcmpe.f32 s13, s14
c093a6a vmrs apsr_nzcv, fpscr
c093a6e vldr s15, [sb, #0x10]
c093a72 it pl
c093a74 vmov.f32 s14, s13
c093a78 vcmpe.f32 s14, s15
c093a7c it mi
c093a7e movs r7, #1
c093a80 vmrs apsr_nzcv, fpscr
c093a84 itte mi
c093a86 movs r7, #2
c093a92 strh r2, [r3]
c093ace movs r7, #2
c093ad0 movs r3, #0
c093ad2 mov.w r2, #0x40000000
c093ad6 mov.w r1, #0x3fc00000
c093ada str.w r2, [sb, #0x10]
c093ade str.w r1, [sb]
c093ae4 str.w r3, [sb, #4]
c093ae8 str.w r3, [sb, #8]
c093aec str.w r3, [sb, #0xc]
c093af0 b #0xc093a8c
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def witnesses(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        p = a-XIP
        return next(md.disasm(data[p:p+4], a, count=1))

    for line in CODE.strip().splitlines():
        addr, mnemonic, operands = line.split(" ", 2)
        z = ins(int(addr, 16))
        need((z.mnemonic, z.op_str) == (mnemonic, operands), f"{addr}: {z.mnemonic} {z.op_str}")
    for i, (a, t) in enumerate(MATCH):
        z = ins(a)
        need(z.operands[-1].imm == abs(VALUES[i]) and z.mnemonic in ("cmp", "cmn.w", "adds"), f"input {i}")
        z = ins(a+z.size)
        matches = z.mnemonic.startswith("beq") and z.operands[-1].imm == t
        if i == 0:
            matches = z.mnemonic == "bne.w" and z.address+z.size == t
        need(matches, f"input selector {i}")
        z = ins(t)
        need(z.op_str == f"r3, #{i if i < 10 else hex(i)}", f"valid mapped index {i}: {z.op_str}")
    for pc, offset, word in DATA:
        m = ins(pc).operands[-1].mem
        calc = ((pc+4)&~3) + m.disp - XIP
        need(m.base == ARM_REG_PC and offset == calc and unpack_from("<I", data, calc)[0] == word,
             f"literal and reader {pc:#x}")


def adjustment(y):
    total = Fraction(0)
    for k in (1, 2, 3, 0, 4):
        total = f32(total+y[k])
    mean = f32(total/5)
    high = max(0, *y)
    subtract = mean > 6 or high >= 9
    out = [min(f32(x-2) if subtract else x, 12) for x in y]
    return out, mean, high


def group(y):
    mid = f32(f32(f32(y[1]+y[2])+y[3])/3)
    if y[0] >= mid:
        first = y[0], 0
    else:
        first = mid, 1
    return 2 if y[4] > first[0] else first[1]


def gains(x, tables):
    p, q, r, s, t, u = (VALUES.index(k) for k in x)
    middle = (s+t)//2
    if max(q, r, middle) > 5:
        p, u = p//2, u//2
    a, b, c, d = tables
    y, mean, high = adjustment([a[p], b[q], b[r], c[middle], d[u]])
    if all(k == x[0] for k in x):
        return [Fraction(3, 2), 0, 0, 0, 2], 2
    need(mean <= 3 and high <= 3, "untouched stock table gains cannot enter subtraction or cap")
    return y, group(y)


def fixture(data):
    tables = [tuple(map(from_bits, unpack_from("<12I", data, FILE_BASE+ram-RAM_BASE))) for _, _, ram in DATA[:4]]
    need(all(Fraction(1, 2) <= v <= 3 and 2*v == int(2*v) for row in tables for v in row), "stock 48-value bounds")
    cases = (
        ((-55, -55, -55, -55, -49, -55), [0.5]*5, 0),
        ((17, -19, -19, -25, -11, 17), [2, 2, 2, 2, 2.5], 2),
        ((17, -11, -19, -19, -11, 17), [2, 2.5, 2, 2, 2], 1),
        ((17, 17, 17, 17, 17, 17), [1.5, 0, 0, 0, 2], 2),
        ((17, 17, 3, 3, 7, 17), [2, 3, 3, 2.5, 2], 1),
    )
    for x, y, c in cases:
        need(gains(x, tables) == (y, c), f"nominal stock gains and class {x}")
    # These are supplied finite gain words, NOT alternative table contents from stock.
    for x, y in (([6]*5, [6]*5), ([7]*5, [5]*5), ([9, 3, 3, 3, 3], [7, 1, 1, 1, 1]),
                 ([15, 2, 1, 1, 2], [12, 0, -1, -1, 0])):
        need(adjustment(x)[0] == y, f"compiled gain-adjustment control {x}")
    need(group([1, 2, 2, 2, 2]) == 1 and group([2, 2, 2, 2, 2]) == 0, "strict earlier class ties")
    print("Verified nominal local gain lookup, generic subtraction/cap and exact shared class decisions.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        data = args.unpacked.read_bytes()
        witnesses(data)
        fixture(data)
    except (OSError, ValueError, StopIteration, KeyError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
