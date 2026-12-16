#!/usr/bin/env python3
"""Read-only proof of two ordinary CP0 beamformer helpers and inline constants."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80
FIRST, LAST = 0x01F000, 0x025400
ANNOTATIONS = (
    (0x021618, 0x02161C, "cp0-bf-power-threshold-scale"),
    (0x0217DC, 0x0217E4, "cp0-bf-control-score-literals"),
    (0x022788, 0x022798, "cp0-bf-cross-statistic-literals"),
)
LITERALS = (
    (0x00204482, 0x021618, 0x47800000),
    (0x00204558, 0x0217DC, 0x00000000),
    (0x00204562, 0x0217E0, 0x0DA24260),
    (0x00205488, 0x022788, 0x2EDBE6FF),
    (0x0020548C, 0x02278C, 0x26901D7D),
    (0x00205490, 0x022790, 0x00000000),
    (0x00205494, 0x022794, 0x0DA24260),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image")
    t = unpack_from("<52I", d, 0x1C1414)
    t0, t1 = (t[x] - 0x2C018000 for x in (26, 39))
    need((t0, t1) == (0x01DCA8, 0x02B3B8), "slot 0 text directory")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        f = t0 + addr - TEXT
        need(FIRST <= f < LAST, f"scoped instruction address {addr:#x}")
        return f

    def ins(addr, mnemonic, args=None):
        f = off(addr)
        i = next(md.disasm(d[f:f + 4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    # Previously known nominal callback pointers, not new data annotations.
    need(unpack_from("<III", d, 0x04FF4C) ==
         (0x00205671, 0x00205731, 0x002056F1), "beamformer method pointers")
    for addr, mnemonic, args in (
        (0x00205708, "bl", 0x00204418),
        (0x00205766, "cbnz", 0x00205784),
        (0x00205784, "ldrb", "r1, [r1, #0x5c]"),
        (0x0020578E, "bl", 0x002044F8),
        (0x00205796, "strb", "r0, [r3, #0x5d]"),
        (0x002057C8, "bl", 0x00205444),
        (0x002057CE, "cbz", 0x002057F2),
        (0x002057DC, "bl", 0x002046BC),
        # Threshold preparing, inclusive interval, and saved-versus-recomputed flag.
        (0x00204486, "vmul", "s0, s0, s15"),
        (0x0020449A, "vstr", "s0, [r5, #0x1c]"),
        (0x00204512, "vldr", "s3, [r0, #0x1c]"),
        (0x0020451E, "vldr", "s8, [sb, #4]"),
        (0x00204528, "cbz", 0x0020454E),
        (0x0020452A, "ldr", "r1, [r4, #0x34]"),
        (0x0020452C, "ldr", "r0, [r4, #0x3c]"),
        (0x00204530, "beq", 0x0020468C),
        (0x0020454E, "ldrd", "r7, sl, [r4, #0x20]"),
        (0x00204552, "add", "r6, sl, #1"),
        (0x0020455C, "bhs", 0x002046A2),
        (0x00204582, "vsub", "s7, s7, s8"),
        (0x00204594, "add", "r7, r7, sl, lsl #3"),
        # Per-bin ordinary two-input powers, cross product, and weighted score.
        (0x002045AE, "vmul", "s12, s11, s11"),
        (0x002045B2, "vmul", "s13, s15, s15"),
        (0x002045B6, "vfma", "s12, s9, s9"),
        (0x002045BE, "vfma", "s13, s10, s10"),
        (0x002045D2, "vfma", "s12, s14, s8"),
        (0x002045E6, "vfma", "s13, s12, s8"),
        (0x002045EA, "vfma", "s14, s10, s9"),
        (0x002045FA, "vnmul", "s15, s9, s15"),
        (0x00204602, "vfma", "s15, s10, s11"),
        (0x0020462E, "vfma", "s10, s12, s13"),
        (0x00204632, "vfma", "s15, s14, s14"),
        (0x00204636, "vadd", "s6, s6, s12"),
        (0x0020463A, "vdiv", "s14, s15, s10"),
        (0x0020463E, "vadd", "s5, s5, s13"),
        (0x00204642, "vfma", "s4, s11, s14"),
        (0x00204646, "bne", 0x0020459A),
        # Strict comparisons and directional count limits.
        (0x00204648, "vcmpe", "s6, s5"),
        (0x00204650, "ite", "gt"),
        (0x00204660, "it", "eq"),
        (0x00204662, "vmov", "s6, s5"),
        (0x0020465C, "vcmpe", "s15, s4"),
        (0x0020466A, "ble", 0x0020467A),
        (0x0020466C, "vcmpe", "s3, s6"),
        (0x00204674, "ite", "mi"),
        (0x00204676, "movs", "r1, #1"),
        (0x00204678, "movs", "r1, #0"),
        (0x0020467C, "str", "r1, [r4, #0x34]"),
        (0x00204688, "bne", 0x00204534),
        (0x0020468E, "str", "r3, [r4, #0x38]"),
        (0x00204536, "adds", "r3, #1"),
        (0x00204538, "str", "r3, [r4, #0x38]"),
        (0x0020453C, "beq", 0x00204694),
        (0x00204540, "ldr", "r2, [r4, #0x40]"),
        (0x00204544, "ble", 0x0020454A),
        (0x00204546, "str", "r1, [r4, #0x3c]"),
        (0x00204694, "ldr", "r2, [r4, #0x44]"),
        (0x00204698, "ble", 0x0020454A),
        (0x0020469C, "str", "r1, [r4, #0x3c]"),
        # Independent update gate and normalize/floor stages.
        (0x0020559C, "vnmul", "s14, s28, s21"),
        (0x002055A0, "vfma", "s14, s26, s27"),
        (0x002055A4, "vcmpe", "s14, #0"),
        (0x002055AC, "bpl", 0x002055F6),
        (0x002055E6, "vstr", "s15, [r4]"),
        (0x002055EA, "vstr", "s12, [r4, #4]"),
        (0x002055EE, "vstr", "s20, [r4, #8]"),
        (0x002055F2, "vstr", "s16, [r4, #0xc]"),
        (0x002055F6, "ldr", "r3, [ip, #0x10]"),
        (0x002055FC, "bls", 0x002054A2),
        (0x002054A2, "ldr", "r3, [ip, #0x14]"),
        (0x002054A8, "blo", 0x00205600),
        (0x0020560E, "vneg", "s15, s15"),
        (0x00205618, "vneg", "s12, s12"),
        (0x0020561C, "vmul", "s0, s12, s15"),
        (0x00205620, "bl", 0x002081D8),
        (0x00205624, "vadd", "s0, s0, s19"),
        (0x0020562C, "vdiv", "s13, s22, s0"),
        (0x00205638, "vmul", "s20, s20, s13"),
        (0x0020563C, "vmul", "s16, s16, s13"),
        (0x00205644, "b", 0x002054B0),
        (0x002054AC, "vmul", "s14, s15, s12"),
        (0x002054B0, "vmul", "s13, s16, s16"),
        (0x002054B6, "vfma", "s13, s20, s20"),
        (0x002054C4, "vsub", "s14, s14, s13"),
        (0x002054CA, "vcmpe", "s14, s23"),
        (0x002054D2, "it", "mi"),
        (0x002054D4, "vmov", "s14, s23"),
        (0x002054D8, "vdiv", "s10, s22, s14"),
    ):
        ins(addr, mnemonic, args)

    for addr, p, bits in LITERALS:
        op = ins(addr, "vldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
             off(((addr + 4) & ~3) + op.mem.disp) == p, f"PC literal at {addr:#x}")
        need(unpack_from("<I", d, p)[0] == bits, f"binary32 word at {p:#x}")
    need(all(FIRST <= a < b <= LAST for a, b, _ in ANNOTATIONS) and
         all(ANNOTATIONS[i - 1][1] <= ANNOTATIONS[i][0] for i in range(1, len(ANNOTATIONS))),
         "scoped disjoint data spans")
    need([p for _, p, _ in LITERALS] == [p for a, b, _ in ANNOTATIONS for p in range(a,b,4)],
         "complete 28-byte literal coverage")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        parser.exit(1, f"{e}\n")
    print("OK: 2 ordinary CP0 voice filter helpers, directional hold, determinant floor and 28 typed bytes")


if __name__ == "__main__":
    main()
