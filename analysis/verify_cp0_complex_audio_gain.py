#!/usr/bin/env python3
"""Read-only proof of the nominal CP0 post-fusion gain and complex mix tail."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT, RAM2 = 0x00200B80, 0x002B9B20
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
        if TEXT <= addr < TEXT + t1 - t0:
            return t0 + addr - TEXT
        if RAM2 <= addr < RAM2 + 0x019B88 - 0x00B5A8:
            return 0x00B5A8 + addr - RAM2
        raise ValueError(f"Unmapped instruction address {addr:#x}")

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

    def literal(addr, v, bits):
        op = ins(addr, "vldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
             ((addr + 4) & ~3) + op.mem.disp == v, f"PC literal at {addr:#x}")
        need(unpack_from("<I", d, off(v))[0] == bits, f"literal bits at {v:#x}")

    # Previously known registration; ordinary wrapper and final mask provenance.
    need(unpack_from("<III", d, 0x050290) ==
         (0x002070C5, 0x0020722D, 0x002071C5), "registered noise-suppression callbacks")
    for addr, mnemonic, args in (
        (0x0020738C, "bl", 0x00206278),
        (0x00207398, "ldr", "r2, [r4, #0x140]"),
        (0x00207420, "ldr", "r3, [r4, #0x124]"),
        (0x00207440, "vstr", "s15, [r3]"),
        (0x0020739E, "str", "sb, [sp]"),
        (0x002073A2, "ldr", "r3, [r4, #0x124]"),
        (0x002073A6, "ldr", "r0, [r4, #0xf0]"),
        (0x002073AA, "mov", "r1, r6"),
        (0x002073AC, "bl", 0x00206938),
        (0x00206938, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}"),
        (0x0020693C, "vpush", "{d8, d9}"),
        (0x00206940, "sub", "sp, #0x54"),
        (0x00206942, "strd", "r2, r1, [sp, #0x10]"),
        (0x00206946, "str", "r3, [sp, #0xc]"),
        (0x00206960, "ldr", "r3, [sp, #0x88]"),
        (0x00206968, "ldr", "r2, [r0, #0x64]"),
        (0x0020696A, "ldr", "sb, [r0]"),
        (0x0020696E, "ldr", "r3, [r2]"),
        (0x00206972, "cmp", "r3, #0"),
        (0x00206974, "beq", 0x00207036),
        # Build one stored weight per bin, from the actual stack mask pointer.
        (0x00206F70, "cmp", "sb, #0"),
        (0x00206F74, "beq", 0x00207012),
        (0x00206F76, "ldr", "r8, [sp, #0xc]"),
        (0x00206F7A, "movs", "r4, #0"),
        (0x00206F7C, "vldmia", "r8!, {s0}"),
        (0x00206F80, "bl", 0x002081D0),
        (0x00206F84, "ldr", "r3, [r5, #0x2c]"),
        (0x00206F86, "lsls", "r6, r4, #2"),
        (0x00206F8A, "vldr", "s15, [r3]"),
        (0x00206F8E, "vmul", "s0, s0, s15"),
        (0x00206F92, "bl", 0x002081CC),
        (0x00206F96, "ldr", "r2, [r5, #0x3c]"),
        (0x00206F98, "ldr", "r3, [r5, #0x40]"),
        (0x00206FA2, "vmul", "s15, s15, s0"),
        (0x00206FA6, "adds", "r1, r3, r6"),
        (0x00206FA8, "cmp", "sb, r4"),
        (0x00206FAA, "vstr", "s15, [r1]"),
        (0x00206FAE, "bne", 0x00206F7C),
        # The local log/exp calls and their range-reduction signatures.
        (0x002081D0, "b", 0x002BA83C),
        (0x002BA846, "bl", 0x002B9C60),
        (0x002B9C80, "ubfx", "r1, r3, #0, #0x17"),
        (0x002B9C86, "asrs", "r3, r3, #0x17"),
        (0x002B9CAE, "vsub", "s0, s0, s15"),
        (0x002B9DF2, "vmul", "s0, s15, s0"),
        (0x002B9DF6, "vfma", "s0, s15, s14"),
        (0x002081CC, "b", 0x002B9E60),
        (0x002B9E6A, "bl", 0x002B9EDC),
        (0x002BA056, "vfma", "s15, s0, s14"),
        (0x002BA066, "vfms", "s8, s14, s12"),
        (0x002BA06A, "vmul", "s14, s14, s13"),
        # Both components get the same weight/complement but separate FMAs.
        (0x00206FB0, "ldrd", "r7, r6, [sp, #0x10]"),
        (0x00206FB4, "ldr", "r1, [r5, #0x28]"),
        (0x00206FB6, "ldr", "r2, [sp, #0x88]"),
        (0x00206FB8, "add", "sb, r3, sb, lsl #2"),
        (0x00206FBC, "vmov", "s13, #1.000000e+00"),
        (0x00206FC0, "vldr", "s14, [r3]"),
        (0x00206FC4, "vldr", "s12, [r1]"),
        (0x00206FC8, "vldr", "s11, [r6]"),
        (0x00206FCC, "vsub", "s15, s13, s14"),
        (0x00206FD0, "adds", "r2, #8"),
        (0x00206FD2, "vmul", "s15, s15, s12"),
        (0x00206FD6, "vldr", "s12, [r7]"),
        (0x00206FDA, "vmul", "s15, s15, s11"),
        (0x00206FDE, "adds", "r6, #8"),
        (0x00206FE0, "vfma", "s15, s12, s14"),
        (0x00206FE4, "adds", "r7, #8"),
        (0x00206FE6, "vstr", "s15, [r2, #-8]"),
        (0x00206FEA, "vldmia", "r3!, {s14}"),
        (0x00206FEE, "vldmia", "r1!, {s12}"),
        (0x00206FF2, "vldr", "s11, [r6, #-4]"),
        (0x00206FF6, "vsub", "s15, s13, s14"),
        (0x00206FFA, "cmp", "sb, r3"),
        (0x00206FFC, "vmul", "s15, s15, s12"),
        (0x00207000, "vldr", "s12, [r7, #-4]"),
        (0x00207004, "vmul", "s15, s15, s11"),
        (0x00207008, "vfma", "s15, s12, s14"),
        (0x0020700C, "vstr", "s15, [r2, #-4]"),
        (0x00207010, "bne", 0x00206FC0),
        # The alternate path is multiplication, not a byte-for-byte pass-through.
        (0x00207036, "cmp", "sb, #0"),
        (0x0020703A, "beq", 0x00207012),
        (0x0020703C, "ldrd", "r8, r7, [sp, #0xc]"),
        (0x00207040, "ldr", "r3, [sp, #0x88]"),
        (0x00207042, "add", "sb, r7, sb, lsl #3"),
        (0x00207046, "vldr", "s15, [r7]"),
        (0x0020704A, "vldr", "s14, [r8]"),
        (0x0020704E, "vmul", "s15, s15, s14"),
        (0x00207052, "adds", "r7, #8"),
        (0x00207054, "vstr", "s15, [r3]"),
        (0x00207058, "vldr", "s15, [r7, #-4]"),
        (0x0020705C, "vldmia", "r8!, {s14}"),
        (0x00207060, "vmul", "s15, s15, s14"),
        (0x00207066, "add", "r3, r3, #8"),
        (0x0020706A, "vstr", "s15, [r3, #-4]"),
        (0x0020706E, "bne", 0x00207046),
    ):
        ins(addr, mnemonic, args)

    # Natural-log/exponential constants: witnesses only, not new annotations.
    literal(0x002B9DE6, 0x002B9E58, 0x3717F7D1)
    literal(0x002B9DEA, 0x002B9E5C, 0x3F317180)
    literal(0x002BA042, 0x002BA0B4, 0x3FB8AA3B)
    literal(0x002BA04A, 0x002BA0B8, 0x3F317180)
    literal(0x002BA04E, 0x002BA0BC, 0x3717F7D1)
    # Exact dyadic host arithmetic makes these example results unambiguous.
    reference, fused, g, w, mask = (2, 4), (8, -4), 0.5, 0.25, 0.25
    need(tuple(w*y + (1-w)*g*x for x, y in zip(reference, fused)) == (2.75, 0.5),
         "synthetic enabled complex mix")
    need(tuple(mask*y for y in fused) == (2, -1), "synthetic disabled complex gain")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        parser.exit(1, f"{e}\n")
    print("OK: CP0 post-fusion mask shaping, two-component mix, and disabled mask gain")


if __name__ == "__main__":
    main()
