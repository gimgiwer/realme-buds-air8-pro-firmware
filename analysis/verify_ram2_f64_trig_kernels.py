#!/usr/bin/env python3
"""Verify the ordinary finite Main RAM2 binary64 sine and cosine kernels."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
RAM, XIP = 0x002B9B20 - 0x00B5A8, 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def bits(x):
    return unpack("<Q", pack("<d", x))[0]


def f(x):
    return unpack("<d", pack("<Q", x))[0]


def high(x):
    return (bits(x) >> 32) & 0x7FFFFFFF


def load_kernel_constants(data):
    """Return the file-backed sine and cosine polynomial constants, by degree."""
    s1, half_high, s6, s5, s4, s3, s2 = unpack_from("<dIddddd", data, 0x124D8)
    c6, c5, c4, c3, c2, c1, hi, one, *high_words = unpack_from("<8d5I", data, 0x12328)
    s = (s1, s2, s3, s4, s5, s6, f(half_high << 32))
    c = (c1, c2, c3, c4, c5, c6, hi, one, *high_words)
    return s, c


def kernel_sine(x, y, tail, const):
    """Replay ordinary finite reduced input using separate host binary64 ops."""
    if high(x) < 0x3E400000:
        return x
    s1, s2, s3, s4, s5, s6, half = const
    z = x * x
    v = x * z
    r = z * s6 - s5
    r = z * r + s4
    r = z * r - s3
    r = z * r + s2
    if not tail:
        return x + v * (z * r - s1)
    return x - ((z * (half * y - v * r) - y) + v * s1)


def kernel_cosine(x, y, const):
    """Replay ordinary finite reduced input using separate host binary64 ops."""
    hx = high(x)
    c1, c2, c3, c4, c5, c6, hi, one, half_h, one_h, lo_h, hi_h, q_h = const
    if hx < 0x3E400000:
        return one
    z = x * x
    p = z * c6 + c5
    p = z * p - c4
    p = z * p + c3
    p = z * p - c2
    p = z * p + c1
    r = z * p
    if hx <= lo_h:
        q = 0.0
        a = f(one_h << 32)
    elif hx <= hi_h:
        q = f((hx - 0x200000) << 32)
        a = f(one_h << 32) - q
    else:
        q = f(q_h << 32)
        a = hi
    h = z * f(half_h << 32)
    if hx > lo_h:
        h -= q
    return a - (h - (z * r - x * y))


def trig_direct(x, sine_constants, cosine_constants):
    """Return (sin, cos) for the ordinary wrappers' direct finite branch."""
    return kernel_sine(x, 0.0, False, sine_constants), kernel_cosine(x, 0.0, cosine_constants)


def trig_reduced(n, x, y, sine_constants, cosine_constants):
    """Return (sin, cos) for the ordinary reduced branch, with both reducer words."""
    s = kernel_sine(x, y, True, sine_constants)
    c = kernel_cosine(x, y, cosine_constants)
    return ((s, c), (c, -s), (-s, -c), (-c, s))[n & 3]


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    dis.detail = True

    def one(pc):
        base = XIP if pc >= XIP else RAM
        return next(dis.disasm(data[pc-base:pc-base+4], pc, count=1), None)

    def ops(pc, *expected):
        for exp in expected:
            ins = one(pc)
            need(ins is not None, f"instruction at {pc:#x}")
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{pc:#x}: {exp}")
            pc += ins.size

    def const_load(pc, off):
        ins = one(pc)
        operand = ins.operands[-1]
        if ins.mnemonic == "adr":
            need(operand.type == ARM_OP_IMM, f"ADR at {pc:#x}")
            delta = operand.imm
            ops(pc + 2, "ldrd r2, r3, [r3]")
        else:
            need(operand.type == ARM_OP_MEM and operand.mem.base == ARM_REG_PC,
                 f"PC-relative load at {pc:#x}")
            delta = operand.mem.disp
        base = XIP if pc >= XIP else RAM
        need(((pc + 4) & ~3) + delta - base == off, f"literal load at {pc:#x}")

    def floats(pc_list, off_list):
        for pc, off in zip(pc_list, off_list, strict=True):
            const_load(pc, off)

    def calls(pc_list, target):
        for pc in pc_list:
            ops(pc, f"bl #{target:#x}")

    for pc, label in ((0x120F0, "cosine"), (0x19AF18, "sine")):
        need(unpack_from("<QI", data, pc) == (0, 0x3FE921FB), f"{label} direct literals")
    for pc, off, target in (
        (0x0C1B5DA0, 0x19DDAC, 0x002C0A89),
        (0x0C1B63D0, 0x19E3DC, 0x002C0679),
        (0x0C1B6420, 0x19E42C, 0x002C08F9),
    ):
        ops(pc, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
        const_load(pc + 2, off)
        need(unpack_from("<I", data, off)[0] == target, f"{pc:#x} Thumb veneer target")
    floats((0x002C05D4, 0x002C0620, 0x0C1B2E84, 0x0C1B2EDE),
           (0x120F8, 0x120F0, 0x19AF20, 0x19AF18))
    ops(0x002C05D6, "bic r3, r1, #0x80000000", "cmp r3, r2", "ble #0x2c0620")
    ops(0x002C05FE, "bl #0x2c0a88", "and r0, r0, #3", "cmp r0, #1", "beq #0x2c0628",
        "cmp r0, #2", "beq #0x2c0654", "cbz r0, #0x2c0646", "movs r0, #1")
    ops(0x002C0624, "b.w #0x2c0678")
    calls((0x002C061A, 0x002C0630), 0x002C08F8)
    ops(0x002C0634, "vmov r2, r3, d0", "add.w r3, r3, #-0x80000000", "vmov s1, r3")
    calls((0x002C064E, 0x002C065C), 0x002C0678)
    ops(0x002C0660, "b #0x2c0634")
    ops(0x0C1B2E86, "bic r3, r1, #0x80000000", "cmp r3, r2", "ble #0xc1b2ede")
    ops(0x0C1B2EAE, "bl #0xc1b5da0", "and r0, r0, #3", "cmp r0, #1", "beq #0xc1b2ee8",
        "cmp r0, #2", "beq #0xc1b2f06", "cbz r0, #0xc1b2ef6")
    calls((0x0C1B2EC8, 0x0C1B2EF0), 0x0C1B63D0)
    ops(0x0C1B2ECC, "vmov r2, r3, d0", "add.w r3, r3, #-0x80000000", "vmov s1, r3")
    ops(0x0C1B2EE2, "movs r0, #0", "b.w #0xc1b6420")
    ops(0x0C1B2EFE, "movs r0, #1", "bl #0xc1b6420", "b #0xc1b2ea6")
    ops(0x0C1B2F0E, "movs r0, #1", "bl #0xc1b6420", "b #0xc1b2ecc")

    need(unpack_from("<6Q", data, 0x12328) == (
        0xBDA8FAE9BE8838D4, 0x3E21EE9EBDB4B1C4, 0x3E927E4F809C52AD,
        0x3EFA01A019CB1590, 0x3F56C16C16C15177, 0x3FA555555555554C,
    ), "cosine polynomial bits")
    need(unpack_from("<2Q5I", data, 0x12358) == (
        0x3FE7000000000000, 0x3FF0000000000000, 0x3FE00000, 0x3FF00000,
        0x3FD33332, 0x3FE90000, 0x3FD20000,
    ), "cosine cancellation bits")
    need(unpack_from("<QI5Q", data, 0x124D8) == (
        0x3FC5555555555549, 0x3FE00000, 0x3DE5D93A5ACFD57C, 0x3E5AE5E68A2B9CEB,
        0x3EC71DE357B1FE7D, 0x3F2A01A019C161D5, 0x3F8111111110F8A6,
    ), "sine polynomial bits")
    ops(0x002C090A, "cmp.w r3, #0x3e400000", "sub sp, #0xc", "vstr d1, [sp]", "bge #0x2c0926")
    ops(0x002C091C, "bl #0x2bc000", "cmp r0, #0", "beq.w #0x2c0a42")
    ops(0x002C0A42, "vmov d0, sl, fp")
    floats((0x002C094A, 0x002C0954, 0x002C0966, 0x002C0978, 0x002C098A, 0x002C09DE,
            0x002C0A1A, 0x002C09A0),
           (0x124E4, 0x124EC, 0x124F4, 0x124FC, 0x12504, 0x124D8, 0x124D8, 0x124E0))
    calls((0x002C092E, 0x002C093E, 0x002C0950, 0x002C0962, 0x002C0974, 0x002C0986,
           0x002C09A6, 0x002C09B6, 0x002C09CA, 0x002C09E4, 0x002C0A16, 0x002C0A28), 0x002BBACC)
    calls((0x002C095A, 0x002C097E, 0x002C09C2, 0x002C09D2, 0x002C09FC, 0x002C0A20), 0x002BB75C)
    calls((0x002C096C, 0x002C0990, 0x002C09F0, 0x002C0A30), 0x002BB760)
    ops(0x002C0998, "cmp.w r8, #0", "beq #0x2c0a0e")

    ops(0x002C0684, "cmp.w sb, #0x3e400000", "vmov sl, fp, d1", "vpush {d8, d9}", "bge #0x2c0776")
    ops(0x002C0698, "bl #0x2bc000", "cmp r0, #0", "beq.w #0x2c088e")
    floats((0x002C078A, 0x002C0794, 0x002C07A6, 0x002C07B8, 0x002C07CA, 0x002C07DC,
            0x002C06B2, 0x002C06BC, 0x002C06CE, 0x002C06E0, 0x002C06F2, 0x002C0704,
            0x002C071C, 0x002C0764, 0x002C07EE, 0x002C07F8, 0x002C0806, 0x002C0816,
            0x002C0878, 0x002C0880, 0x002C0892),
           (0x12328, 0x12330, 0x12338, 0x12340, 0x12348, 0x12350,
            0x12328, 0x12330, 0x12338, 0x12340, 0x12348, 0x12350,
            0x12368, 0x1236C, 0x12370, 0x12374, 0x1236C, 0x12368,
            0x12358, 0x12378, 0x12360))
    ops(0x002C07F0, "cmp sb, r3", "vmov d8, r0, r1", "ble #0x2c071a")
    ops(0x002C07FA, "cmp sb, r3", "bgt #0x2c0878", "movs r2, #0", "sub.w r3, sb, #0x200000")
    ops(0x002C088C, "b #0x2c0814")
    calls((0x002C0782, 0x002C0790, 0x002C07A2, 0x002C07B4, 0x002C07C6, 0x002C07D8, 0x002C07EA,
           0x002C0722, 0x002C0732, 0x002C0742, 0x002C081C, 0x002C0834, 0x002C0844), 0x002BBACC)
    calls((0x002C07AC, 0x002C07D0, 0x002C074E, 0x002C075A, 0x002C0766, 0x002C080C, 0x002C0824,
           0x002C0850, 0x002C085C, 0x002C0868), 0x002BB75C)
    calls((0x002C079A, 0x002C07BE, 0x002C07E2), 0x002BB760)

    sine_const, cosine_const = load_kernel_constants(data)
    for x, sl, cl in FIXTURES:
        s, c = trig_direct(x, sine_const, cosine_const)
        need((bits(s), bits(c)) == (sl, cl), f"direct host example {x!r}")
    for n, x, y, sl, cl in REDUCED_FIXTURES:
        s, c = trig_reduced(n, x, y, sine_const, cosine_const)
        need((bits(s), bits(c)) == (sl, cl), f"reduced host example {n}, {x!r}, {y!r}")


FIXTURES = (
    (-0.0, 0x8000000000000000, 0x3FF0000000000000),
    (0.25, 0x3FCFAAEED4F31577, 0x3FEF01549F7DEEA1),
    (0.65, 0x3FE35DAFE193D7AB, 0x3FE97984BAF498C2),
    (0.784, 0x3FE6988399BEEABA, 0x3FE6A8B64D225980),
)
REDUCED_FIXTURES = (
    (0, 0.5, 0.0, 0x3FDEAEE8744B05F0, 0x3FEC1528065B7D50),
    (0, 0.5, 2**-54, 0x3FDEAEE8744B05F1, 0x3FEC1528065B7D4F),
    (-1, f(0x3FD41B2F5110B461), f(0x3C5A626331000000), 0xBFEE6F0E1911810F, 0x3FD3C6EF137A219F),
    (-2, f(0x3FE41B2F5110B461), f(0x3C6A626331000000), 0xBFE2CF22E614E3E8, 0xBFE9E377B1A9E2DB),
)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("finite sine/cosine wrappers, binary64 kernels and host examples: OK")


if __name__ == "__main__":
    main()
