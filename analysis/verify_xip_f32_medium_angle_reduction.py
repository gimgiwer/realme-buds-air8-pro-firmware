#!/usr/bin/env python3
"""Verify the ordinary near and medium Main XIP binary32 angle reducer."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
RAM, XIP = 0x002B9B20 - 0x00B5A8, 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def f(x):
    return unpack("<f", pack("<I", x))[0]


def rn(x):
    return f(bits(x))


def fused(x, y, a):
    """Use an exact finite dyadic product-plus-add on the checked normal domain."""
    exact = Fraction(x) * Fraction(y) + Fraction(a)
    if not exact:
        return 0.0
    word = bits(float(exact))
    need(0x00800000 < word & 0x7FFFFFFF < 0x7F7FFFFF, "host fixture fused result is normal")
    return f(min((word-1, word, word+1), key=lambda w: (abs(Fraction(f(w)) - exact), w & 1)))


def exponent(x):
    return (bits(x) >> 23) & 0xFF


def refine(r, n, p, t):
    h = fused(-n, p, r)
    e = fused(-n, p, rn(r-h))
    return h, fused(n, t, -e)


def reduce_finite(x, const, table):
    """Return n, high, low and the pass count for the checked finite branches."""
    lim0, lim1, p1, near, t1, lim2, p2, t2, inv, p3, t3 = const
    ix = bits(x) & 0x7FFFFFFF
    if ix <= lim0:
        return 0, x, 0.0, 0
    s = -1 if x < 0 else 1
    if ix <= lim1:
        r = rn(x-s*p1)
        w, passes = s*t1, 1
        if ix & ~0xF == near:
            r = rn(r-s*p2)
            w, passes = s*t2, 2
        h = rn(r-w)
        return s, h, rn(rn(r-h)-w), passes
    need(ix <= lim2, "fixture stays on the medium path")
    t = abs(x)
    n = int(fused(t, inv, 0.5))
    r = fused(-n, p1, t)
    w = rn(n*t1)
    h = rn(r-w)
    passes = 1
    if (n > 31 or ix & ~0xFF == table[n-1]) and exponent(x)-exponent(h) > 8:
        r, w = refine(r, n, p2, t2)
        h = rn(r-w)
        passes = 2
        if exponent(x)-exponent(h) > 25:
            r, w = refine(r, n, p3, t3)
            h = rn(r-w)
            passes = 3
    return n*s, s*h, s*rn(rn(r-h)-w), passes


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

    def literals(*pairs):
        for pc, off in pairs:
            ins = one(pc)
            op = ins.operands[-1]
            need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load at {pc:#x}")
            need(((pc + 4) & ~3) + op.mem.disp - XIP == off, f"literal load at {pc:#x}")

    lim0, lim1, p1, near, t1, lim2 = unpack_from("<6I", data, 0x19B270)
    p2, t2, inv, table_va, p3, t3 = unpack_from("<6I", data, 0x19B290)
    need((lim0, lim1, p1, near, t1, lim2) ==
         (0x3F490FD8, 0x4016CBE3, 0x3FC90F80, 0x3FC90FD0, 0x37354443, 0x43490F80), "entry and split words")
    need((p2, t2, inv, table_va, p3, t3) ==
         (0x37354400, 0x2E85A308, 0x3F22F984, 0x200C6634, 0x2E85A300, 0x248D3132), "refinement words")
    need(unpack_from("<I", data, 0x19E21C)[0] == 0x002BA0C1, "RAM2 absolute-value veneer target")
    need(table_va - 0x200B9B20 + 0x00B5A8 == 0x0180BC, "Main RAM2 table load view")
    literals((0x0C1B3040, 0x19B270), (0x0C1B3050, 0x19B274), (0x0C1B305C, 0x19B278),
             (0x0C1B3064, 0x19B27C), (0x0C1B3072, 0x19B280), (0x0C1B3090, 0x19B284),
             (0x0C1B3140, 0x19B290), (0x0C1B3146, 0x19B294), (0x0C1B3158, 0x19B298),
             (0x0C1B315C, 0x19B278), (0x0C1B3164, 0x19B280), (0x0C1B3184, 0x19B29C),
             (0x0C1B31DC, 0x19B290), (0x0C1B31E0, 0x19B294), (0x0C1B321C, 0x19B2A0),
             (0x0C1B3220, 0x19B2A4), (0x0C1B323E, 0x19B280), (0x0C1B325C, 0x19B290),
             (0x0C1B3264, 0x19B294), (0x0C1B6212, 0x19E21C))
    ops(0x0C1B2F48, "bl #0xc1b303c")
    ops(0x0C1B2FD0, "bl #0xc1b303c")
    ops(0x0C1B3044, "bic r4, r3, #0x80000000", "sub sp, #0x18", "mov r5, r0", "cmp r4, r2", "ble #0xc1b3122")
    ops(0x0C1B3122, "movs r2, #0", "movs r0, #0", "vstr s0, [r5]", "str r2, [r5, #4]")
    ops(0x0C1B3056, "cmp r4, r2", "bgt #0xc1b3090", "cmp r3, #0", "vldr s15, [pc, #0x218]", "bic r4, r4, #0xf")
    ops(0x0C1B3066, "ble.w #0xc1b3236", "cmp r4, r2", "vsub.f32 s15, s0, s15", "beq #0xc1b3140")
    ops(0x0C1B3076, "movs r0, #1", "vsub.f32 s13, s15, s14", "vsub.f32 s15, s15, s13",
        "vstr s13, [r5]", "vsub.f32 s15, s15, s14", "vstr s15, [r5, #4]")
    ops(0x0C1B314A, "vsub.f32 s15, s15, s13", "b #0xc1b3078")
    ops(0x0C1B3236, "cmp r4, r2", "vadd.f32 s15, s0, s15", "beq #0xc1b325c")
    ops(0x0C1B3242, "mov.w r0, #-1", "vadd.f32 s13, s15, s14", "vsub.f32 s15, s15, s13",
        "vstr s13, [r5]", "vadd.f32 s15, s15, s14", "vstr s15, [r5, #4]")
    ops(0x0C1B3268, "vadd.f32 s15, s15, s13", "b #0xc1b3246")
    ops(0x0C1B3092, "cmp r4, r2", "ble #0xc1b3150")
    ops(0x0C1B6210, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x002BA0C0, "vmov r3, s0", "bic r3, r3, #0x80000000", "vmov s0, r3", "bx lr")
    ops(0x0C1B3150, "bl #0xc1b6210", "vmov.f32 s14, #5.000000e-01", "vldr s13, [pc, #0x13c]",
        "vldr s12, [pc, #0x118]", "vfma.f32 s14, s0, s13", "vldr s15, [pc, #0x118]",
        "vcvt.s32.f32 s14, s14", "vmov r0, s14", "vcvt.f32.s32 s13, s14", "cmp r0, #0x1f",
        "vfms.f32 s0, s13, s12", "vmul.f32 s15, s13, s15", "vneg.f32 s12, s13", "bgt #0xc1b31c2")
    ops(0x0C1B3186, "subs r1, r0, #1", "bic r3, r4, #0xff", "ldr.w r2, [r2, r1, lsl #2]", "cmp r3, r2", "beq #0xc1b31c2")
    ops(0x0C1B31C2, "vsub.f32 s14, s0, s15", "asrs r2, r4, #0x17", "vmov r3, s14", "ubfx r3, r3, #0x17, #8",
        "rsb r4, r3, r4, lsr #23", "cmp r4, #8", "ble #0xc1b3198", "vmov.f32 s11, s0")
    ops(0x0C1B31E4, "vfma.f32 s11, s12, s15", "vsub.f32 s0, s0, s11", "vfma.f32 s0, s12, s15",
        "vmov.f32 s15, s0", "vfnms.f32 s15, s13, s14", "vsub.f32 s14, s11, s15", "vmov r3, s14",
        "ubfx r3, r3, #0x17, #8", "subs r2, r2, r3", "cmp r2, #0x19", "bgt #0xc1b3218")
    ops(0x0C1B3218, "vmov.f32 s0, s11", "vldr s14, [pc, #0x80]", "vldr s10, [pc, #0x80]",
        "vfma.f32 s0, s12, s14", "vsub.f32 s15, s11, s0", "vfma.f32 s15, s12, s14", "vfnms.f32 s15, s13, s10",
        "b #0xc1b3194")
    ops(0x0C1B3194, "vsub.f32 s14, s0, s15", "vstr s14, [r5]", "vsub.f32 s0, s0, s14", "cmp r6, #0", "vsub.f32 s0, s0, s15",
        "vstr s0, [r5, #4]", "bge.w #0xc1b308c", "vneg.f32 s14, s14", "rsbs r0, r0, #0", "vneg.f32 s0, s0",
        "vstr s14, [r5]", "vstr s0, [r5, #4]")

    const = (lim0, lim1, f(p1), near, f(t1), lim2, f(p2), f(t2), f(inv), f(p3), f(t3))
    table = unpack_from("<32I", data, 0x0180BC)
    for x, q, y0, y1, passes in (
        (0x3F400000, 0, 0x3F400000, 0, 0),
        (0x3FCCCCCD, 1, 0x3CEF3C97, 0x306F4000, 1),
        (0x3FC90FDB, 1, 0x333BBD2E, 0x26F80000, 2),
        (0xBFC90FDB, -1, 0xB33BBD2E, 0xA6F80000, 2),
        (0x40400000, 2, 0xBE10FDAA, 0xB1086000, 1),
        (0x40490FDB, 2, 0x33BBBD2E, 0x27780000, 2),
        (0x4096CBE4, 3, 0x324CDE2E, 0xA553C9CB, 3),
        (0xC096CBE4, -3, 0xB24CDE2E, 0x2553C9CB, 3),
        (0x4242C28F, 31, 0xBB9999A2, 0xAE000000, 1),
        (0x42500000, 33, 0x3E27A689, 0xB14A0000, 1),
    ):
        n, h, l, c = reduce_finite(f(x), const, table)
        need((n, bits(h), bits(l), c) == (q, y0, y1, passes), f"host finite example {x:#x}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("finite binary32 reduction, RAM2 magnitude helper and fused host examples: OK")


if __name__ == "__main__":
    main()
