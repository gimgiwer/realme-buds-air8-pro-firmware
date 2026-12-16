#!/usr/bin/env python3
"""Verify the secondary FIR spectral state update and its two zeros in unpacked 1.1.0.90."""
import argparse
import sys
from hashlib import sha256
from math import isclose, sqrt
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    views = []
    for a, b, name, addr in inventory(data):
        if name.startswith("Sensor segment "):
            views.append((a, b, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((a, b, addr - 0x1FE00000))

    def off(addr):
        for a, b, base in views:
            if base <= addr < base + b - a:
                return a + addr - base
        raise ValueError(f"Unmapped sensor address {addr:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"operand at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", data, off(((addr + 4) & ~3) + m.disp))[0]

    def calls(target, *sites):
        for site in sites:
            ins(site, "bl", target)

    def verify_ops(operations):
        for a, op, *arg in operations:
            ins(a, op, *arg)

    def exact(site, name, args):
        check(ins(site, name).op_str == args, f"register operands at {site:#x}")

    # Constructor creates one 320-word partition; per-bin power starts at 10.
    calls(0x4c6c2c, 0x4c3be8)
    calls(0x4c75a0, 0x4c5872)
    verify_ops((
        (0x4c3bba, "movs", 0), (0x4c3bd2, "movs", 1), (0x4c3be0, "movs", 160),
        (0x4c6ca6, "cmp", 160), (0x4c6cac, "mov", 320),
        (0x4c7460, "movt", 0x4120), (0x4c74b4, "blt", 0x4c7468),
        (0x4c761e, "beq", 0x4c7a9c), (0x4c7626, "beq", 0x4c7a9c),
        (0x4c7fc8, "ble", 0x4c833c), (0x4c8302, "blt", 0x4c833c),
    ))
    for a, op, args in (
        (0x4c3bd4, "strh", "r5, [sp, #4]"), (0x4c3be2, "str", "r5, [sp, #8]"),
        (0x4c6c62, "str", "r5, [r4, #0x18]"), (0x4c6cea, "strd", "r2, r0, [r4, #0x20]"),
        (0x4c6e1a, "strd", "r0, r0, [r4, #0x58]"), (0x4c6d68, "add", "r0, r7, r1, lsl #2"),
        (0x4c6d76, "add", "r0, r7, r1, lsl #2"), (0x4c719e, "str", "r1, [r4, #0xac]"),
        (0x4c721a, "ldr", "r3, [r4, #0x3c]"), (0x4c721e, "str", "r0, [r3, #4]"),
        (0x4c7248, "ldr", "r3, [r4, #0x40]"), (0x4c724c, "str", "r0, [r3, r1]"),
        (0x4c72b0, "ldr", "r1, [sl, #4]"), (0x4c72d2, "strd", "r7, r2, [r1, #-0x1c]"),
        (0x4c744e, "ldr", "r1, [sl, #4]"), (0x4c7468, "ldr", "r3, [r4, #0x48]"),
        (0x4c746a, "str", "r1, [r3, r0]"), (0x4c746c, "ldr", "r3, [r4, #0x54]"),
        (0x4c746e, "str", "r1, [r3, r0]"), (0x4c75be, "ldrd", "fp, r8, [r4, #0x14]"),
        (0x4c7614, "ldrb", "r0, [r4, #4]"), (0x4c7622, "ldr", "r0, [r4, #0x58]"),
    ):
        exact(a, op, args)
    verify_ops(((0x4c6e18, "movs", 0), (0x4c7196, "movs", 0),
                (0x4c7204, "movs", 0), (0x4c7240, "movs", 0),
                (0x4c72ca, "movs", 0), (0x4c745c, "movs", 0)))

    # FFT contains two real endpoint slots; the interior count is N/2 - 1.
    calls(0x5410c4, 0x4c75d2, 0x4c75e0, 0x4c75ee, 0x4c8342, 0x4c8358)
    calls(0x4c9cb0, 0x4c75fa, 0x4c8364)
    calls(0x542218, 0x4c7610, 0x4c80a4, 0x4c8034)
    calls(0x541fcc, 0x4c7fa6)
    calls(0x4c12e4, 0x4c8074)
    for a, op, args in (
        (0x4c586e, "str", "r6, [sp]"), (0x4c5870, "str", "r7, [sp, #4]"),
        (0x4c75ae, "ldr", "r0, [sp, #0xbc]"), (0x4c75b2, "str", "r0, [sp, #0x10]"),
        (0x4c75b4, "ldrd", "r7, r0, [r4, #0x1c]"), (0x4c75b8, "ldr", "r6, [sp, #0xb8]"),
        (0x4c75f2, "ldr", "r2, [r4, #0x38]"), (0x4c7604, "vcvt", "s16, s0"),
        (0x4c760a, "vmov", "s0, s16"), (0x4c837e, "b", "#0x542218"),
        (0x4c9cd6, "vdiv", "s0, s2, s0"), (0x4c9f4e, "vadd", "s4, s2, s0"),
        (0x4c9f52, "vsub", "s0, s0, s2"), (0x4c9f56, "vstr", "s4, [sb]"),
        (0x4c9f5a, "vstr", "s0, [r0, #-4]"), (0x4c7f96, "add", "r3, r2, r1, asr #1"),
        (0x4c7f9e, "asrs", "r6, r1, #1"), (0x4c7fa4, "str", "r3, [sp, #0x44]"),
        (0x4c8056, "add", "r0, r8, r6, lsl #2"), (0x4c805e, "vldmia", "r0!, {s0}"),
        (0x4c8066, "add", "r1, r1, r6, lsl #2"), (0x4c806e, "ldr", "r3, [sp, #0x44]"),
        (0x4c8070, "vstr", "s0, [sb]"), (0x4c809a, "vstr", "s0, [sl]"),
    ):
        exact(a, op, args)
    ins(0x4c7f8a, "mov", -1)
    for a, op, args in (
        (0x541fe4, "vldr", "s13, [r4, #-0x10]"),
        (0x541fe8, "vmul", "s14, s14, s13"), (0x541ff4, "vmul", "s15, s15, s13"),
        (0x4c1310, "vmul", "s8, s4, s0"), (0x4c1314, "vmul", "s10, s6, s2"),
        (0x4c1318, "vmul", "s0, s6, s0"), (0x4c131c, "vmul", "s2, s4, s2"),
        (0x4c1320, "vadd", "s4, s10, s8"), (0x4c1324, "vsub", "s0, s0, s2"),
        (0x4c1328, "vstr", "s4, [r2]"), (0x4c1330, "vstr", "s0, [r2, #4]"),
        (0x4c159c, "vadd", "s4, s10, s8"), (0x4c15a0, "vsub", "s0, s0, s2"),
    ):
        exact(a, op, args)

    # Raw delta square-sum feeds convergence, then radial clipping and decay.
    calls(0x542180, 0x4c80b0)
    calls(0x5420d0, 0x4c8040)
    calls(0x5411dc, 0x4c834e)
    for a, op, args in (
        (0x4c7fd6, "ldrd", "r0, r8, [r4, #0x3c]"), (0x4c7fdc, "ldr", "r1, [r4, #0x90]"),
        (0x4c800e, "add", "r5, r4, #0xac"), (0x4c80a8, "mov", "r0, sb"),
        (0x4c80aa, "mov", "r1, sb"), (0x4c80ac, "mov", "r2, r7"),
        (0x4c80ae, "mov", "r3, r5"), (0x5421b0, "vfma", "s15, s8, s9"),
        (0x5421c6, "vadd", "s14, s14, s15"), (0x54220e, "vstr", "s14, [r3]"),
        (0x4c8404, "vldr", "s0, [r0, #0xac]"), (0x4c80b4, "movw", "r0, #0x6ad0"),
        (0x4c80bc, "movt", "r0, #0x2030"), (0x4c80d2, "vmul", "s2, s2, s0"),
        (0x4c80d6, "vdiv", "s2, s2, s4"), (0x4c80da, "vstr", "s2, [sb]"),
        (0x4c81c8, "vmul", "s0, s2, s0"), (0x4c81cc, "vdiv", "s0, s0, s4"),
        (0x4c81d0, "vstr", "s0, [sl]"), (0x4c8108, "vsqrt", "s6, s6"),
        (0x4c8116, "vdiv", "s6, s0, s6"), (0x4c8230, "vsqrt", "s6, s6"),
        (0x4c823e, "vdiv", "s6, s0, s6"), (0x4c8242, "vmul", "s2, s6, s2"),
        (0x4c8246, "vmul", "s4, s6, s4"), (0x4c824a, "vstr", "s2, [r2, #-0x1c]"),
        (0x4c824e, "vstr", "s4, [r2, #-0x18]"), (0x4c8026, "vldr", "s0, [r4, #0xc]"),
        (0x542238, "vmul", "s12, s0, s12"), (0x4c8038, "mov", "r0, r6"),
        (0x4c803a, "mov", "r1, sb"), (0x4c803c, "mov", "r2, r6"),
        (0x5420ec, "vadd", "s15, s15, s14"), (0x4c833c, "ldr", "r0, [r4, #0x38]"),
        (0x4c833e, "ldr", "r1, [r4, #0x40]"), (0x4c834a, "ldr", "r1, [sp, #0xc]"),
        (0x4c8352, "ldrd", "r0, r2, [sp, #0x10]"), (0x4c835c, "ldr", "r2, [r4, #0x3c]"),
    ):
        exact(a, op, args)
    verify_ops(((0x4c80d0, "ble", 0x4c80de), (0x4c823c, "ble", 0x4c8252),
                (0x4c81c4, "ble", 0x4c8024)))
    for site, va, file_offset in ((0x542184, 0x542214, 0x1cb0b4), (0x4c8346, 0x4c8384, 0x1efb90)):
        m = ins(site, "vldr").operands[1].mem
        check(m.base == ARM_REG_PC and ((site + 4) & ~3) + m.disp == va
              and off(va) == file_offset and literal(site, "vldr") == 0,
              f"positive zero at {va:#x}")
    check(unpack_from("<I", data, off(0x20306ad0))[0] == 0x3b449ba6, "radial step limit")
    limit = unpack_from("<f", data, off(0x20306ad0))[0]

    # Host-only synthetic cross-check: sign, 320 packed words, and pre-limit metric.
    a, b = 1+2j, 3+4j
    re = a.real*b.real + a.imag*b.imag
    im = a.real*b.imag - a.imag*b.real
    check(complex(re, im) == a.conjugate()*b == 11-2j, "synthetic conjugation sign")
    packed = [0.006, re, im] + [0.0]*316 + [-0.009]
    norm_before = sum(v*v for v in packed)
    gain = limit / sqrt(re*re + im*im)
    limited = [limit, re*gain, im*gain] + [0.0]*316 + [-limit]
    check(len(packed) == len(limited) == 320 and limited[-1] < 0
          and isclose(sqrt(limited[1]**2 + limited[2]**2), limit)
          and norm_before > sum(v*v for v in limited), "synthetic limiting and pre-limit step size")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Verified 320-word sensor spectral state, conjugated update, pre-limit convergence metric, and two zero literals.")


if __name__ == "__main__":
    main()
