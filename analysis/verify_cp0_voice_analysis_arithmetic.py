#!/usr/bin/env python3
"""Read-only proof of the nominal CP0 transfer estimate, score and subtraction."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80
ANNOTATIONS = (
    (0x020218, 0x02021C, "cp0-anf-transfer-epsilon"),
    (0x020260, 0x020264, "cp0-anf-cross-score-epsilon"),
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

    def literal(addr, p):
        op = ins(addr, "vldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
             off(((addr + 4) & ~3) + op.mem.disp) == p, f"PC literal at {addr:#x}")
        need(unpack_from("<I", d, p)[0] == 0x0DA24260, f"binary32 epsilon at {p:#x}")

    # Established ordinary beamformer registration, call and local argument order.
    need(unpack_from("<III", d, 0x04FF4C) ==
         (0x00205671, 0x00205731, 0x002056F1), "beamformer method pointers")
    for addr, mnemonic, args in (
        (0x00205766, "cbnz", 0x00205784),
        (0x00205794, "ldr", "r1, [sp, #0xc]"),
        (0x002057A0, "mov", "r2, r7"),
        (0x002057A2, "bl", 0x00204B2C),
        (0x00204B3A, "mov", "r6, r1"),
        (0x00204B44, "mov", "r5, r2"),
        (0x00204B4C, "mov", "r7, r3"),
        (0x00204B56, "ldr", "r8, [r0]"),
        (0x00204D78, "ldr", "r2, [r4, #0x58]"),
        (0x00204D7E, "mov", "r3, r8"),
        (0x00204D80, "mov", "r1, r6"),
        (0x00204D82, "mov", "r0, r5"),
        (0x00204D84, "bl", 0x00203024),
        # Cross-statistic observation: R comes from updater r0, T from r1.
        (0x00203034, "vldr", "s9, [r0]"),
        (0x00203038, "vldr", "s11, [r0, #4]"),
        (0x0020303C, "vldr", "s15, [r1, #4]"),
        (0x00203040, "vldr", "s10, [r1]"),
        (0x00203048, "vmul", "s14, s15, s11"),
        (0x0020304C, "vmul", "s12, s11, s11"),
        (0x00203050, "vmul", "s13, s15, s15"),
        (0x00203054, "vnmul", "s15, s9, s15"),
        (0x00203058, "vfma", "s14, s10, s9"),
        (0x00203060, "vfma", "s15, s10, s11"),
        (0x00203068, "add", "r2, r2, #0x10"),
        (0x0020306C, "vfma", "s12, s9, s9"),
        (0x00203070, "vfma", "s13, s10, s10"),
        (0x002030A0, "vstr", "s12, [r2, #-0x10]"),
        (0x002030A4, "vstr", "s13, [r2, #-0xc]"),
        (0x002030A8, "vstr", "s14, [r2, #-8]"),
        (0x002030AC, "vstr", "s15, [r2, #-4]"),
        # Transfer normalization is per row and uses only first power.
        (0x00204D88, "ldrd", "r0, r1, [r4, #0x58]"),
        (0x00204D8C, "mov", "r2, r8"),
        (0x00204D8E, "bl", 0x002030B4),
        (0x002030B4, "cbz", 0x002030EE),
        (0x002030BA, "add", "r2, r0, r2, lsl #4"),
        (0x002030BE, "vmov", "s11, #1.000000e+00"),
        (0x002030C2, "vldr", "s13, [r0]"),
        (0x002030C6, "vldr", "s14, [r0, #0xc]"),
        (0x002030CA, "vldr", "s15, [r0, #8]"),
        (0x002030CE, "vadd", "s13, s13, s10"),
        (0x002030D2, "adds", "r0, #0x10"),
        (0x002030D4, "vdiv", "s12, s11, s13"),
        (0x002030D8, "adds", "r1, #8"),
        (0x002030DC, "vmul", "s14, s12, s14"),
        (0x002030E0, "vmul", "s15, s15, s12"),
        (0x002030E4, "vstr", "s14, [r1, #-4]"),
        (0x002030E8, "vstr", "s15, [r1, #-8]"),
        (0x002030EC, "bne", 0x002030C2),
        # The separate score writes scalars from both powers and cross magnitude.
        (0x00204D92, "ldr", "r1, [r4, #0x60]"),
        (0x00204D94, "ldr", "r0, [r4, #0x58]"),
        (0x00204D96, "movs", 36),
        (0x00204D98, "bl", 0x002030F4),
        (0x00204C5E, "ldrd", "r0, r1, [r4, #0x68]"),
        (0x00204C62, "movs", 33),
        (0x00204C64, "bl", 0x002030F4),
        (0x002030F4, "cbz", 0x00203134),
        (0x002030FA, "add", "r2, r0, r2, lsl #4"),
        (0x00203102, "vldr", "s13, [r0]"),
        (0x00203106, "vldr", "s14, [r0, #4]"),
        (0x0020310A, "vldr", "s15, [r0, #0xc]"),
        (0x0020310E, "vmov", "s12, s10"),
        (0x00203112, "vfma", "s12, s13, s14"),
        (0x00203116, "adds", "r0, #0x10"),
        (0x00203118, "vldr", "s13, [r0, #-8]"),
        (0x0020311C, "vdiv", "s14, s11, s12"),
        (0x00203122, "vmul", "s15, s15, s15"),
        (0x00203126, "vfma", "s15, s13, s13"),
        (0x0020312A, "vmul", "s15, s14, s15"),
        (0x0020312E, "vstmia", "r1!, {s15}"),
        (0x00203132, "bne", 0x00203102),
        # Residual loop applies conjugation to H here, not in either helper.
        (0x00204DA2, "mov", "r2, r5"),
        (0x00204DA4, "ldr", "r3, [r4, #0x5c]"),
        (0x00204DA6, "mov", "r1, r6"),
        (0x00204DA8, "mov", "r5, r7"),
        (0x00204DAA, "add", "r0, r2, r8, lsl #3"),
        (0x00204DAE, "vldr", "s13, [r2, #4]"),
        (0x00204DB2, "vldr", "s11, [r2]"),
        (0x00204DB6, "vldr", "s15, [r3, #4]"),
        (0x00204DBA, "vldr", "s14, [r3]"),
        (0x00204DBE, "vmul", "s12, s13, s15"),
        (0x00204DC2, "vnmul", "s15, s15, s11"),
        (0x00204DC6, "vfma", "s12, s11, s14"),
        (0x00204DCC, "adds", "r2, #8"),
        (0x00204DCE, "vfma", "s15, s13, s14"),
        (0x00204DD4, "add", "r1, r1, #8"),
        (0x00204DD8, "vldr", "s13, [r1, #-4]"),
        (0x00204DDC, "vldr", "s14, [ip]"),
        (0x00204DE0, "vsub", "s13, s13, s15"),
        (0x00204DE4, "vsub", "s15, s14, s12"),
        (0x00204DE8, "vstr", "s13, [r5, #4]"),
        (0x00204DEC, "vstr", "s15, [r5]"),
        (0x00204DF0, "add", "r3, r3, #8"),
        (0x00204DF4, "add", "r5, r5, #8"),
        (0x00204DF8, "bne", 0x00204DAE),
    ):
        ins(addr, mnemonic, args)

    literal(0x002030B6, ANNOTATIONS[0][0])
    literal(0x002030F6, ANNOTATIONS[1][0])
    need(all(t0 <= a < b <= t1 and b-a == 4 for a, b, _ in ANNOTATIONS) and
         ANNOTATIONS[0][1] <= ANNOTATIONS[1][0], "two disjoint epsilon words")
    # Dyadic synthetic sign witness; no firmware execution.
    p_ref, p_target, cr, ci = 4, 8, 4, -4
    eps = unpack_from("<f", d, ANNOTATIONS[0][0])[0]
    h = complex(cr, ci)/(p_ref+eps)
    R, T = complex(2, 0), complex(2, 2)
    need(h == complex(1,-1) and T-R*h.conjugate() == 0 and T-R*h == complex(0,4)
         and (cr*cr+ci*ci)/(p_ref*p_target+eps) == 1, "synthetic conjugation and score")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        parser.exit(1, f"{e}\n")
    print("OK: CP0 complex coefficient, scalar score, conjugate residual and two epsilon words")


if __name__ == "__main__":
    main()
