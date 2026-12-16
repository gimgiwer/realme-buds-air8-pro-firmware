#!/usr/bin/env python3
"""Verify the nominal CP0 ANF score means and two residual-copy gates."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80
ANNOTATIONS = (
    (0x021FAC, 0x021FB0, "cp0-anf-state-score-compare"),
    (0x0252F0, 0x0252F4, "cp0-anf-mean-initial-zero"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image")
    directory = unpack_from("<52I", d, 0x1C1414)
    start, end = (directory[i] - 0x2C018000 for i in (26, 39))
    need((start, end) == (0x01DCA8, 0x02B3B8), "slot 0 text directory")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if TEXT <= addr < TEXT + end - start:
            return start + addr - TEXT
        if 0x002B0200 <= addr < 0x002B0200 + 0x00B5A8 - 0x0020B0:
            return 0x0020B0 + addr - 0x002B0200
        raise ValueError(f"Unmapped instruction address {addr:#x}")

    def ins(addr, mnemonic, args):
        f = off(addr)
        i = next(md.disasm(d[f:f + 4], addr, count=1), None)
        need(i and i.mnemonic.removesuffix(".w") == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    def literal(load, dest_reg, va, bits, annotation):
        i = ins(load, "vldr", None)
        reg, op = i.operands
        need(i.reg_name(reg.reg) == dest_reg and op.type == ARM_OP_MEM and
             op.mem.base == ARM_REG_PC and ((load + 4) & ~3) + op.mem.disp == va,
             f"PC-relative float load at {load:#x}")
        lo, hi, name = annotation
        need((off(va), off(va) + 4) == (lo, hi), f"{name} span")
        need(unpack_from("<I", d, lo)[0] == bits, f"{name} bits")

    for addr, mnemonic, args in (
        (0x002057A2, "bl", 0x00204B2C),
        (0x00204B3A, "mov", "r6, r1"),
        (0x00204B4C, "mov", "r7, r3"),
        (0x00204B56, "ldr", "r8, [r0]"),
        # The state mean uses the 33-score array, not the residual score array.
        (0x00204C5E, "ldrd", "r0, r1, [r4, #0x68]"),
        (0x00204C62, "movs", "r2, #0x21"),
        (0x00204C64, "bl", 0x002030F4),
        (0x00204C68, "movs", "r2, #0x21"),
        (0x00204C6A, "ldr", "r0, [r4, #0x6c]"),
        (0x00204C6C, "movs", "r1, #1"),
        (0x00204C6E, "bl", 0x0020819C),
        (0x00204C76, "vmov.f32", "s20, s0"),
        (0x00205054, "vcmpe.f32", "s20, s15"),
        (0x00205058, "vmrs", "apsr_nzcv, fpscr"),
        (0x0020505C, "ble", 0x00205260),
        (0x00204D92, "ldr", "r1, [r4, #0x60]"),
        (0x00204D96, "movs", "r2, #0x24"),
        (0x00204D98, "bl", 0x002030F4),
        (0x00204DA6, "mov", "r1, r6"),
        (0x00204DA8, "mov", "r5, r7"),
        (0x00204DE8, "vstr", "s13, [r5, #4]"),
        (0x00204DEC, "vstr", "s15, [r5]"),
        (0x00204DFA, "ldr", "r0, [r4, #0x60]"),
        (0x00204DFC, "movs", "r2, #0x14"),
        (0x00204DFE, "movs", "r1, #4"),
        (0x00204E00, "bl", 0x0020819C),
        (0x00204E04, "ldr", "r0, [r4, #0x60]"),
        (0x00204E06, "movs", "r2, #0x24"),
        (0x00204E08, "movs", "r1, #0x14"),
        (0x00204E0A, "vmov.f32", "s17, s0"),
        (0x00204E0E, "bl", 0x0020819C),
        (0x00204E12, "ldr", "r3, [r4, #0x50]"),
        (0x00204E14, "vldr", "s15, [r3, #8]"),
        (0x00204E18, "vcmpe.f32", "s15, s17"),
        (0x00204E1C, "vmrs", "apsr_nzcv, fpscr"),
        (0x00204E20, "vmov.f32", "s16, s0"),
        (0x00204E24, "bgt", 0x00205142),
        (0x00205142, "movs", "r2, #0xa0"),
        (0x00205144, "mov", "r1, r6"),
        (0x00205146, "mov", "r0, r7"),
        (0x00205148, "bl", 0x002B3014),
        (0x0020514C, "ldr", "r3, [r4, #0x50]"),
        (0x0020514E, "vldr", "s15, [r3, #8]"),
        (0x00205152, "b", 0x00204E28),
        # BPL skips a copy for greater or equal finite means.
        (0x00204E28, "vcmpe.f32", "s16, s15"),
        (0x00204E2C, "vmrs", "apsr_nzcv, fpscr"),
        (0x00204E30, "bpl", 0x00204E4E),
        (0x00204E32, "sub", "r2, r8, #0x14"),
        (0x00204E36, "lsls", "r2, r2, #3"),
        (0x00204E38, "add", "r1, r6, #0xa0"),
        (0x00204E3C, "add", "r0, r7, #0xa0"),
        (0x00204E4A, "b", 0x002B3014),
        (0x002B3014, "b", 0x002B0298),
        (0x002B029A, "ldr", "r3, [r3, #0x34]"),
        (0x002B029C, "bx", "r3"),
        # Initialize sum once; advance source by one float per addition.
        (0x0020819C, "subs", "r3, r2, r1"),
        (0x0020819E, "cmp", "r2, r1"),
        (0x002081A0, "vmov", "s0, r3"),
        (0x002081A8, "ble", 0x002081BE),
        (0x002081AA, "add", "r1, r0, r1, lsl #2"),
        (0x002081AE, "add", "r0, r0, r2, lsl #2"),
        (0x002081B2, "vldmia", "r1!, {s14}"),
        (0x002081B6, "cmp", "r0, r1"),
        (0x002081B8, "vadd.f32", "s15, s15, s14"),
        (0x002081BC, "bne", 0x002081B2),
        (0x002081BE, "vcvt.f32.s32", "s0, s0"),
        (0x002081C2, "vdiv.f32", "s0, s15, s0"),
        (0x002081C6, "bx", "lr"),
    ):
        ins(addr, mnemonic, args)
    literal(0x00205050, "s15", 0x00204E84, 0x3F6B851F, ANNOTATIONS[0])
    literal(0x002081A4, "s15", 0x002081C8, 0, ANNOTATIONS[1])

    # Evaluates the documented nominal model on synthetic arrays, not firmware.
    def f32(x):
        return unpack("<f", pack("<f", x))[0]

    def mean(xs, a, b):
        acc = 0.0
        for x in xs[a:b]:
            acc = f32(acc + x)
        return f32(acc / (b - a))

    need(tuple(mean(range(36), a, b) for a, b in ((4, 20), (20, 36), (1, 33))) ==
         (11.5, 27.5, 16.5), "example half-open score ranges")
    target, residual = list(range(40)), [-1] * 40
    for low, high, expected in (
        (1, 1, residual),
        (0, 2, target[:20] + residual[20:]),
        (2, 0, residual[:20] + target[20:]),
        (0, 0, target),
    ):
        scores = [1] * 36
        scores[19], scores[20] = low, high
        out = residual.copy()
        for start_bin, end_bin, first, last in ((0, 20, 4, 20), (20, 40, 20, 36)):
            if mean(scores, first, last) < 1:
                out[start_bin:end_bin] = target[start_bin:end_bin]
        need(out == expected, f"example restore spans for boundary scores {low}, {high}")
    # Reordering a near-half-ULP add changes a sequential binary32 mean.
    edge = [1.0] + [2.0**-24] * 15
    need(mean(edge, 0, 16) == 0.0625 and
         mean(edge[::-1], 0, 16) == 0.06250005960464478, "example rounded accumulation")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: CP0 three score means, independent strict restore gates, and two float literals")


if __name__ == "__main__":
    main()
