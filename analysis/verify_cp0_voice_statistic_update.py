#!/usr/bin/env python3
"""Read-only proof of two ordinary CP0 masked complex-bin statistic updates."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80
ANNOTATIONS = ()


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
        need(t0 <= f < t1, f"slot 0 address {addr:#x}")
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

    def literal(addr, p, bits):
        op = ins(addr, "vldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
             off(((addr + 4) & ~3) + op.mem.disp) == p, f"PC literal at {addr:#x}")
        need(unpack_from("<I", d, p)[0] == bits, f"binary32 word at {p:#x}")

    # Established ordinary callback registration and local parameter routing.
    need(unpack_from("<III", d, 0x050290) ==
         (0x002070C5, 0x0020722D, 0x002071C5), "registered noise-suppression callbacks")
    for addr, mnemonic, args in (
        (0x00207162, "bl", 0x00205E9C),
        (0x00207166, "str", "r0, [r4, #0xe4]"),
        (0x0020733A, "ldr", "r2, [sp, #0x20]"),
        (0x00207340, "ldr", "r3, [r4, #0x13c]"),
        (0x00207344, "str", "r3, [sp]"),
        (0x00207348, "ldr", "r3, [r4, #0x124]"),
        (0x0020734C, "ldr", "r0, [r4, #0xe4]"),
        (0x00207350, "mov", "r1, fp"),
        (0x00207352, "bl", 0x00205FC0),
        (0x00205FC0, "push", "{r4, r5, r6, r7, lr}"),
        (0x00205FC2, "vpush", "{d8, d9, d10, d11}"),
        (0x00205FC6, "ldr", "r7, [sp, #0x34]"),
        (0x00205FE6, "ldr", "ip, [r0, #0xc]"),
        (0x00205FEA, "ldr", "lr, [r0]"),
        (0x00205FEE, "ldr", "r4, [ip]"),
        (0x00205FF2, "cmp", "r4, #0"),
        (0x00205FF4, "beq", 0x002061B2),
        (0x00205FF8, "ldrd", "r4, r5, [r0, #4]"),
        (0x00205FFC, "vldr", "s11, [ip, #0xc]"),
        (0x00206000, "vldr", "s10, [ip, #0x10]"),
        (0x00206004, "cmp", "lr, #0"),
        (0x00206008, "beq", 0x002061AC),
        (0x00206018, "vldr", "s5, [ip, #4]"),
        (0x0020601C, "vldr", "s6, [ip, #8]"),
        (0x00206022, "mov", "ip, r4"),
        (0x00206024, "vmov", "s9, #1.000000e+00"),
        (0x00206028, "mov", "r4, r5"),
        (0x0020602A, "add", "r5, r3, lr, lsl #2"),
        # Input positions, same scalar mask consumed by both comparisons.
        (0x0020602E, "vldr", "s1, [r1, #4]"),
        (0x00206032, "vldmia", "r3!, {s15}"),
        (0x00206036, "vldr", "s0, [r1]"),
        (0x0020603A, "vldr", "s3, [r2, #4]"),
        (0x0020603E, "vldr", "s2, [r2]"),
        (0x0020604E, "vmul", "s16, s1, s1"),
        (0x00206052, "vcmpe", "s15, s5"),
        (0x00206056, "vmrs", "apsr_nzcv, fpscr"),
        (0x0020605A, "vfma", "s16, s0, s0"),
        (0x00206060, "add", "r1, r1, #8"),
        (0x00206064, "vcmpe", "s15, s6"),
        (0x00206068, "vmul", "s12, s3, s3"),
        (0x0020606C, "vmul", "s15, s3, s1"),
        (0x00206070, "vnmul", "s17, s0, s3"),
        (0x00206074, "vmov", "s14, s7"),
        (0x00206078, "vfma", "s12, s2, s2"),
        (0x0020607C, "add", "ip, ip, #0x10"),
        (0x00206080, "add", "r2, r2, #8"),
        (0x00206084, "it", "mi"),
        (0x00206086, "vsub", "s14, s9, s11"),
        (0x0020608A, "vfma", "s17, s2, s1"),
        (0x0020608E, "adds", "r4, #0x10"),
        (0x00206092, "vfma", "s15, s2, s0"),
        # Each A field: fresh product followed by old-field FMA and matching store.
        (0x00206042, "vldr", "s23, [ip]"),
        (0x00206046, "vldr", "s22, [ip, #8]"),
        (0x0020604A, "vldr", "s21, [ip, #0xc]"),
        (0x00206096, "vmul", "s20, s14, s16"),
        (0x0020609A, "vmul", "s19, s14, s12"),
        (0x0020609E, "vfma", "s20, s23, s11"),
        (0x002060A2, "vmul", "s18, s14, s15"),
        (0x002060A6, "vldr", "s23, [ip, #-0xc]"),
        (0x002060AA, "vstr", "s20, [ip, #-0x10]"),
        (0x002060AE, "vmul", "s14, s14, s17"),
        (0x002060B2, "vfma", "s18, s22, s11"),
        (0x002060B6, "vfma", "s14, s21, s11"),
        (0x002060BA, "vfma", "s19, s23, s11"),
        (0x002060BE, "vmrs", "apsr_nzcv, fpscr"),
        (0x002060C2, "it", "gt"),
        (0x002060C4, "vsub", "s13, s9, s10"),
        (0x002060C8, "vstr", "s14, [ip, #-4]"),
        (0x002060CC, "vstr", "s19, [ip, #-0xc]"),
        (0x002060D0, "vstr", "s18, [ip, #-8]"),
        # B uses its own decay factor and explicitly injects 0.001f on LE.
        (0x002060D4, "it", "le"),
        (0x002060D6, "vmov", "s13, s4"),
        (0x002060DA, "vldr", "s20, [r4, #-0x10]"),
        (0x002060DE, "vldr", "s18, [r4, #-0xc]"),
        (0x002060E2, "vldr", "s21, [r4, #-8]"),
        (0x002060E6, "vldr", "s19, [r4, #-4]"),
        (0x002060EA, "vmul", "s14, s13, s12"),
        (0x002060EE, "vmul", "s16, s13, s16"),
        (0x002060F2, "vmul", "s15, s13, s15"),
        (0x002060F6, "vmul", "s13, s13, s17"),
        (0x002060FA, "vfma", "s15, s21, s10"),
        (0x002060FE, "cmp", "r5, r3"),
        (0x00206100, "vfma", "s13, s19, s10"),
        (0x00206104, "vfma", "s16, s20, s10"),
        (0x00206108, "vfma", "s14, s18, s10"),
        (0x0020610C, "vstr", "s15, [r4, #-8]"),
        (0x00206110, "vstr", "s16, [r4, #-0x10]"),
        (0x00206114, "vstr", "s13, [r4, #-4]"),
        (0x00206118, "vstr", "s14, [r4, #-0xc]"),
        (0x002061A8, "bne", 0x0020602E),
        # Disabled branch copies the original first input and does not update rows.
        (0x002061B6, "lsl", "r2, lr, #3"),
        (0x002061BA, "mov", "r0, r7"),
        (0x002061C0, "b", 0x002B3014),
    ):
        ins(addr, mnemonic, args)

    # Read witnesses for existing float words, not new annotations.
    literal(0x0020600C, 0x0232EC, 0x00000000)
    literal(0x00206010, 0x0232F0, 0x3A83126F)
    xr, xi, yr, yi = 2, 1, 1, -1
    obs = (xr*xr + xi*xi, yr*yr + yi*yi, xr*yr + xi*yi, xi*yr - xr*yi)
    need(obs == (5, 2, 1, 3), "synthetic observation order and conjugation")
    mask, t0, t1, d0, d1 = 0.5, 0.5, 0.5, 0.75, 0.5
    w0 = (1-d0) if mask < t0 else 0
    w1 = (1-d1) if mask > t1 else unpack_from("<f", d, 0x0232F0)[0]
    need(tuple(x*d0 + o*w0 for x, o in zip((4, 8, -2, 2), obs)) ==
         (3, 6, -1.5, 1.5) and w1 > 0, "equality keeps A factor and B observation term")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        parser.exit(1, f"{e}\n")
    print("OK: CP0 two masked statistic rows, strict thresholds and distinct equality updates")


if __name__ == "__main__":
    main()
