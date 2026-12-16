#!/usr/bin/env python3
"""Check static playback mute, greedy dB reduction and host examples."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def reduce_db(db, coefficients, step01, half_step):
    """Finite ordinary ranges only; model the individual binary32 operations."""
    y, remainder = 1.0, abs(f32(db))
    counts = []
    for threshold, step, factor in zip((9, 3, 1, 0.5, half_step), (9, 3, 1, 0.5, step01),
                                       reversed(coefficients), strict=True):
        n = 0
        while remainder >= threshold:
            remainder = f32(remainder - step)
            y = f32(y * factor if db < 0 else y / factor)
            n += 1
        counts.append(n)
    return tuple(counts), bits(y)


def admitted_base(db, coefficients, step01, half_step):
    if db < -98:
        return (0, 0, 0, 0, 0), 0
    return reduce_db(db, coefficients, step01, half_step)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ins(pc, expected):
        off = pc - XIP
        got = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(got and f"{got.mnemonic} {got.op_str}" == expected, f"{pc:#x} {expected}")
        return got

    def block(pc, expected):
        off = pc - XIP
        got = tuple(f"{op.mnemonic} {op.op_str}" for op in cs.disasm(data[off:off + 4 * len(expected)],
                                                                      pc, count=len(expected)))
        need(got == expected, f"conditional operands {pc:#x}")

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    literal(0x0C09C728, "ldr r3, [pc, #0x60]", 0x08478C, 0x200D8CFC)
    literal(0x0C09C72A, "ldr r2, [pc, #0x64]", 0x084790, 0x200D8D30)
    literal(0x0C09C732, "ldr r3, [pc, #0x60]", 0x084794, 0x200D8D2C)
    literal(0x0C09C734, "vldr s0, [pc, #0x60]", 0x084798, 0)
    literal(0x0C09C75E, "ldr r2, [pc, #0x40]", 0x0847A0, 0x200D8D04)
    literal(0x0C09C760, "ldr r3, [pc, #0x40]", 0x0847A4, 0x200D8CD8)
    literal(0x0C09C76E, "ldr r3, [pc, #0x24]", 0x084794, 0x200D8D2C)
    literal(0x0C09C786, "vldr s0, [pc, #0x10]", 0x084798, 0)
    literal(0x0C0B393C, "vldr s7, [pc, #0x13c]", 0x09BA7C, 0x3D4CCCCD)
    literal(0x0C0B39DA, "vldr s7, [pc, #0xbc]", 0x09BA98, 0xBD4CCCCD)
    literal(0x0C0B3940, "vldr s5, [pc, #0x13c]", 0x09BA80, 0x3DCCCCCD)
    literal(0x0C0B39DE, "vldr s5, [pc, #0xa0]", 0x09BA80, 0x3DCCCCCD)
    stored_bits = (0x3F7D11D1, 0x3F71ADF9, 0x3F642905, 0x3F353BEF, 0x3EB5AA1A)
    for i, value in enumerate(stored_bits):
        reg = (6, 8, 9, 10, 11)[i]
        literal(0x0C0B3944 + 4 * i, f"vldr s{reg}, [pc, #0x13c]", 0x09BA84 + 4 * i, value)
        reg = (6, 8, 9, 10, 12)[i]
        literal(0x0C0B39E2 + 4 * i, f"vldr s{reg}, [pc, #0xa0]", 0x09BA84 + 4 * i, value)

    checked = """
c09c72c ldrb r3, [r3]
c09c72e strb r0, [r2]
c09c730 cbz r3, #0xc09c740
c09c738 ldr r3, [r3]
c09c73a cbz r3, #0xc09c73e
c09c73c bx r3
c09c742 cbz r0, #0xc09c77e
c09c744 cmn.w r0, #0x62
c09c748 blt #0xc09c786
c09c75a bl #0xc0b3924
c09c762 vldr s14, [r2]
c09c766 vldr s15, [r3]
c09c76a vmul.f32 s0, s0, s14
c09c770 vmul.f32 s0, s0, s15
c09c774 ldr r3, [r3]
c09c776 cbz r3, #0xc09c784
c09c77c bx r3
c09c77e vmov.f32 s0, #1.000000e+00
c09c782 b #0xc09c75e
c09c78a b #0xc09c75e
c0b3924 vcmpe.f32 s0, #0
c0b3928 vmrs apsr_nzcv, fpscr
c0b392c vmov.f32 s15, #1.000000e+00
c0b3930 bmi #0xc0b39d2
c0b3932 ble #0xc0b3988
c0b3934 vmov.f32 s14, #9.000000e+00
c0b3938 vmov.f32 s13, #3.000000e+00
c0b3958 vcmpe.f32 s0, s14
c0b3960 blt #0xc0b3974
c0b3962 vsub.f32 s0, s0, s14
c0b3966 vcmpe.f32 s0, s14
c0b396e vdiv.f32 s15, s15, s11
c0b3972 bge #0xc0b3962
c0b3974 vcmpe.f32 s0, s13
c0b397c blt #0xc0b398e
c0b397e vsub.f32 s0, s0, s13
c0b3982 vdiv.f32 s15, s15, s10
c0b3986 b #0xc0b3958
c0b3988 vmov.f32 s0, s15
c0b398c bx lr
c0b398e vmov.f32 s12, #1.000000e+00
c0b3992 vcmpe.f32 s0, s12
c0b399a blt #0xc0b39a6
c0b399c vsub.f32 s0, s0, s12
c0b39a0 vdiv.f32 s15, s15, s9
c0b39a4 b #0xc0b3958
c0b39a6 vmov.f32 s12, #5.000000e-01
c0b39aa vcmpe.f32 s0, s12
c0b39b2 blt #0xc0b39be
c0b39b4 vsub.f32 s0, s0, s12
c0b39b8 vdiv.f32 s15, s15, s8
c0b39bc b #0xc0b3958
c0b39be vcmpe.f32 s0, s7
c0b39c6 blt #0xc0b3988
c0b39c8 vsub.f32 s0, s0, s5
c0b39cc vdiv.f32 s15, s15, s6
c0b39d0 b #0xc0b3958
c0b39d2 vmov.f32 s14, #-9.000000e+00
c0b39d6 vmov.f32 s11, #-3.000000e+00
c0b39f6 vcmpe.f32 s0, s14
c0b39fe bhi #0xc0b3a16
c0b3a00 vmov.f32 s13, #9.000000e+00
c0b3a04 vadd.f32 s0, s0, s13
c0b3a08 vcmpe.f32 s0, s14
c0b3a10 vmul.f32 s15, s15, s12
c0b3a14 bls #0xc0b3a00
c0b3a16 vcmpe.f32 s0, s11
c0b3a1e bhi #0xc0b3a2e
c0b3a20 vmov.f32 s13, #3.000000e+00
c0b3a24 vmul.f32 s15, s15, s10
c0b3a28 vadd.f32 s0, s0, s13
c0b3a2c b #0xc0b39f6
c0b3a2e vmov.f32 s13, #-1.000000e+00
c0b3a32 vcmpe.f32 s0, s13
c0b3a3a bls #0xc0b3a58
c0b3a3c vmov.f32 s13, #-5.000000e-01
c0b3a40 vcmpe.f32 s0, s13
c0b3a48 bhi #0xc0b3a66
c0b3a4a vmov.f32 s13, #5.000000e-01
c0b3a4e vmul.f32 s15, s15, s8
c0b3a52 vadd.f32 s0, s0, s13
c0b3a56 b #0xc0b39f6
c0b3a58 vmov.f32 s13, #1.000000e+00
c0b3a5c vmul.f32 s15, s15, s9
c0b3a60 vadd.f32 s0, s0, s13
c0b3a64 b #0xc0b39f6
c0b3a66 vcmpe.f32 s0, s7
c0b3a6e bhi #0xc0b3988
c0b3a70 vadd.f32 s0, s0, s5
c0b3a74 vmul.f32 s15, s15, s6
c0b3a78 b #0xc0b39f6
"""
    for line in checked.strip().splitlines():
        pc, op = line.split(" ", 1)
        ins(int(pc, 16), op)
    block(0x0C09C74C, ("itet le", "vmovle s15, r0", "vldrgt s0, [pc, #0x48]", "vcvtle.f32.s32 s0, s15"))
    half_step, step01, *coefficients = unpack_from("<7f", data, 0x09BA7C)
    need(all(bits(factor) == bits(10 ** (-chunk / 20))
             for chunk, factor in zip((0.1, 0.5, 1, 3, 9), coefficients, strict=True)), "nominal dB factors")
    for db, counts, expected in (
        (-99, (0, 0, 0, 0, 0), 0),
        (-21, (2, 1, 0, 0, 0), 0x3DB68738),
        (-20, (2, 0, 2, 0, 0), 0x3DCCCCCD),
        (-18, (2, 0, 0, 0, 0), 0x3E00E9FA),
        (0, (0, 0, 0, 0, 0), 0x3F800000),
    ):
        need(admitted_base(db, coefficients, step01, half_step) == (counts, expected), f"stock dB {db}")
    need(reduce_db(-half_step, coefficients, step01, half_step) == ((0, 0, 0, 0, 1), 0x3F7D11D1),
         "negative inclusive final threshold")
    need(reduce_db(half_step, coefficients, step01, half_step) == ((0, 0, 0, 0, 1), 0x3F817B6F),
         "positive inclusive final threshold")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("Playback dB conversion: wrapper sentinels, signed reduction and five stock examples passed")


if __name__ == "__main__":
    main()
