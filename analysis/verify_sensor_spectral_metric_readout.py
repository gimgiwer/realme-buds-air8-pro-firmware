#!/usr/bin/env python3
"""Verify the FIR convergence metric reader and its diagnostic bounds in unpacked 1.1.0.90."""
import argparse
import sys
from hashlib import sha256
from math import nan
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

    # Secondary steps finish before one read and one comparison in the parent.
    calls(0x4c75a0, 0x4c5872)
    calls(0x4c8404, 0x4c58b4)
    calls(0x4c656c, 0x4c58be)
    calls(0x4c839c, 0x4c5908)
    verify_ops((
        (0x4c5830, "cmp", 160), (0x4c5836, "blt", 0x4c58b2),
        (0x4c58a4, "sub", 160), (0x4c58a8, "cmp", 320), (0x4c58b0, "bge", 0x4c583e),
        (0x4c58c6, "lsls", 30), (0x4c58c8, "beq", 0x4c58d8),
    ))
    for a, op, args in (
        (0x4c58a0, "ldr", "r0, [r4, #0x978]"), (0x4c58ac, "str", "r1, [r4, #0x978]"),
        (0x4c58b2, "ldr", "r0, [r4, #0x60]"), (0x4c58b8, "mov", "r0, r4"),
        (0x4c58ba, "vmov", "s16, s0"), (0x4c58c2, "ldrb", "r0, [r4, #0x3c]"),
        (0x4c8404, "vldr", "s0, [r0, #0xac]"),
    ):
        exact(a, op, args)
    ins(0x4c8408, "bx")

    # The live threshold is copied from the supplied config; comparison order matters.
    calls(0x554c88, 0x549fea)
    calls(0x4c2f80, 0x54a07c)
    check(literal(0x549fd2) == 0x2031a384, "FIR configuration scratch address")
    verify_ops(((0x549fe0, "movw", 0x13d4), (0x4c6584, "ble", 0x4c65a8),
                (0x4c658c, "cmp", 30), (0x4c6592, "bne", 0x4c65ae),
                (0x4c6594, "movw", 0x0101), (0x4c65a4, "b", 0x543574)))
    for a, op, args in (
        (0x549fe4, "ldr", "r1, [ip, #4]"), (0x549fe8, "mov", "r0, sb"),
        (0x54a072, "mov", "r2, sb"), (0x4c2f98, "mov", "r6, r2"),
        (0x4c306a, "ldr", "r0, [r6, #8]"), (0x4c3070, "str", "r0, [r4, #0x1d0]"),
        (0x4c656e, "ldrb", "r0, [r0, #0x1c1]"), (0x4c6574, "it", "ne"), (0x4c6576, "bx", "lr"),
        (0x4c6578, "vldr", "s2, [r3, #0x1d0]"), (0x4c657c, "vcmp", "s2, s0"),
        (0x4c6580, "vmrs", "apsr_nzcv, fpscr"), (0x4c6586, "ldr", "r0, [r3, #0x1c4]"),
        (0x4c658a, "adds", "r0, #1"), (0x4c658e, "str", "r0, [r3, #0x1c4]"),
        (0x4c65a0, "strh", "ip, [r3, #0x1c0]"), (0x4c65a8, "movs", "r0, #0"),
        (0x4c65aa, "str", "r0, [r3, #0x1c4]"),
    ):
        exact(a, op, args)

    # Rearm is not a coefficient-bank reset; a positive frame limit is a different gate.
    verify_ops(((0x4c48a8, "cbz", 0x4c48d0), (0x4c48ae, "cbz", 0x4c48d0),
                (0x4c48c2, "movs", 1), (0x4c48c8, "movs", 0), (0x4c48d2, "cmp", 1),
                (0x4c48d4, "blt", 0x4c48f0), (0x4c48da, "ble", 0x4c48f0),
                (0x4c48e2, "movw", 0x0101), (0x4c48fa, "movs", 5)))
    for a, op, args in (
        (0x4c45c8, "ldm", "r0, {r1, r2, r3, r7}"), (0x4c45ce, "stm", "ip, {r1, r2, r3}"),
        (0x4c4722, "ldrb", "r1, [r4, #0x1b0]"), (0x4c472a, "strb", "r1, [r4, #0x19c]"),
        (0x4c48a0, "ldrb", "r0, [r4, #0x19c]"), (0x4c48aa, "ldrb", "r0, [r4, #0x1c1]"),
        (0x4c48c4, "strh", "r0, [r4, #0x1c0]"), (0x4c48ca, "str", "r0, [r4, #0x1c4]"),
        (0x4c48ce, "str", "r0, [r4, #0x3c]"), (0x4c48d0, "ldr", "r0, [r4, #0x34]"),
        (0x4c48d6, "ldr", "r1, [r4, #0x3c]"), (0x4c48d8, "cmp", "r1, r0"),
        (0x4c48e6, "strh", "r0, [r4, #0x1c0]"),
    ):
        exact(a, op, args)

    # Optional diagnostic displays the saved metric and the pre-increment frame word.
    check(literal(0x4c5e2e, "vldr") == 0x4b189680, "metric log multiplier")
    check(ins(0x4c5e40, "vcvt").mnemonic == "vcvt.s32.f32", "signed metric-log conversion")
    ins(0x4c5e1a, "cbz", 0x4c5e64)
    calls(0x543574, 0x4c5e60)
    for a, op, args in (
        (0x4c5e18, "ldr", "r0, [r4, #4]"), (0x4c5e36, "vmul", "s2, s16, s2"),
        (0x4c5e3a, "ldr", "r0, [r4, #0x3c]"), (0x4c5e4c, "vstr", "s0, [sp, #4]"),
        (0x4c5e56, "str", "r0, [sp, #8]"), (0x4c58ce, "adds", "r0, #1"),
        (0x4c58d0, "str", "r0, [r4, #0x3c]"),
    ):
        exact(a, op, args)
    ins(0x4c5e48, "movw", 0x06cf)
    ins(0x4c5e58, "movt", 0x202e)
    p = off(0x202e06cf)
    check(data[p: p+78].endswith(b"delta_W = %de-7, stop_cnt = %d\x00"), "metric and frame log slots")
    for site, va, start, end, diagnostic in (
        (0x4c6598, 0x4c65b8, 0x1eddc4, 0x1edddf, b"[%s] ff fir is convergent.\x00"),
        (0x4c659a, 0x4c65d4, 0x1edde0, 0x1eddf7, b"detect_fir_convergence\x00"),
    ):
        i = ins(site, "adr")
        check(((site + 4) & ~3) + i.operands[-1].imm == va
              and off(va) == start and data[start:end] == diagnostic, f"exact string at {va:#x}")

    # Synthetic host-only checks: the inner loop compares only the final step.
    def streak(previous, metric, threshold):
        return previous + 1 if metric < threshold else 0

    staged = count = 0
    outputs = []
    for supplied in ((1.0,), (4.0, 2.0), (0.25,), (0.25, 3.0)):
        staged += 240
        nsteps = staged // 160
        staged -= nsteps * 160
        check(len(supplied) == nsteps, "synthetic 240-to-160 cadence")
        count = streak(count, supplied[-1], 3.0)
        outputs.append((nsteps, staged, count))
    check(outputs == [(1, 80, 1), (2, 0, 2), (1, 80, 3), (2, 0, 0)],
          "synthetic final-step-only metric and equality reset")
    check(streak(29, 0.1, 0.2) == 30 and streak(29, nan, 0.2) == 0
          and streak(29, 0.1, nan) == 0, "strict and unordered threshold behavior")
    rearm_flags = ins(0x4c48c2, "movs", 1).operands[-1].imm.to_bytes(2, "little")
    reset_count = ins(0x4c48c8, "movs", 0).operands[-1].imm
    check((rearm_flags[0], rearm_flags[1], reset_count) == (1, 0, 0),
          "decoded rearm mode, latch and counter")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Verified parent FIR metric cadence, rearm, diagnostic scale and two exact NUL-terminated strings.")


if __name__ == "__main__":
    main()
