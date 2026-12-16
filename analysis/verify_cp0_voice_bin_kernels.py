#!/usr/bin/env python3
"""Read-only proof of the ordinary CP0 voice fusion output stage."""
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

    def literal(addr, mnemonic):
        op = ins(addr, mnemonic).operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC literal at {addr:#x}")
        f = off(((addr + 4) & ~3) + op.mem.disp)
        return f, unpack_from("<I", d, f)[0]

    # Ordinary module entries and argument/scratch routing.
    need(unpack_from("<III", d, 0x050290) ==
         (0x002070C5, 0x0020722D, 0x002071C5), "registered noise-suppression callbacks")
    for addr, mnemonic, args in (
        (0x002070CA, "ldrh", "r6, [r0, #0x4c]"),
        (0x00207170, "mov", "r1, r6"),
        (0x00207174, "bl", 0x002061D0),
        (0x00207178, "str", "r0, [r4, #0xe8]"),
        (0x002061D4, "mov", "r6, r1"),
        (0x002061F4, "lsls", "r7, r6, #3"),
        (0x002061FA, "mov", "r1, r7"),
        (0x00206200, "str", "r6, [r4]"),
        (0x00206204, "bl", 0x0020E280),
        (0x0020620A, "str", "r0, [r4, #0x44]"),
        (0x0020620C, "mov", "r1, r7"),
        (0x00206210, "bl", 0x0020E280),
        (0x00206216, "str", "r0, [r4, #0x48]"),
        (0x00207368, "ldr", "r3, [r4, #0x140]"),
        (0x0020736C, "ldr", "r2, [sp, #0x18]"),
        (0x00207372, "strd", "sl, r3, [sp, #0xc]"),
        (0x00207382, "ldr", "r3, [r4, #0x13c]"),
        (0x00207386, "ldr", "r0, [r4, #0xe8]"),
        (0x0020738A, "mov", "r1, r6"),
        (0x0020738C, "bl", 0x00206278),
        (0x00206278, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}"),
        (0x0020627C, "vpush", "{d8, d9}"),
        (0x00206280, "sub", "sp, #0xc"),
        (0x00206282, "mov", "r6, r3"),
        (0x00206288, "ldr", "r3, [sp, #0x50]"),
        (0x0020628C, "str", "r3, [sp]"),
        (0x00206294, "ldr", "r3, [r0, #8]"),
        (0x00206296, "mov", "r4, r2"),
        (0x00206298, "ldr", "r2, [r3]"),
        (0x0020629C, "cmp", "r2, #0"),
        (0x0020629E, "beq", 0x00206598),
        # Pass-through copies exact source/destination regions.
        (0x00206598, "mov", "r1, r4"),
        (0x0020659C, "mov", "r2, #0x308"),
        (0x002065A2, "bl", 0x002B3014),
        (0x002065A6, "ldr", "r2, [r5]"),
        (0x002065A8, "subs", "r2, #0x61"),
        (0x002065AA, "add", "r1, r6, #0x308"),
        (0x002065AE, "lsls", "r2, r2, #3"),
        (0x002065B0, "add", "r0, r4, #0x308"),
        (0x002065BE, "b", 0x002B3014),
        # Normalization of the base spectrum, then of the alternate.
        (0x0020638E, "ldr", "sl, [r5]"),
        (0x00206392, "ldr", "r3, [r5, #0x44]"),
        (0x002063F4, "vstr", "s15, [r5, #0x40]"),
        (0x002063FC, "beq", 0x00206506),
        (0x00206404, "mov", "sb, r3"),
        (0x00206406, "mov", "r7, r6"),
        (0x0020640C, "vldr", "s0, [r7, #4]"),
        (0x00206410, "vldr", "s15, [r7]"),
        (0x00206414, "vmul", "s0, s0, s0"),
        (0x00206418, "add", "sb, sb, #8"),
        (0x0020641C, "vfma", "s0, s15, s15"),
        (0x00206420, "bl", 0x002081D8),
        (0x00206428, "vadd", "s0, s0, s16"),
        (0x0020642C, "adds", "r7, #8"),
        (0x0020642E, "vdiv", "s15, s14, s0"),
        (0x00206436, "cmp", "sl, fp"),
        (0x00206438, "vstr", "s15, [sb, #-8]"),
        (0x00206440, "vdiv", "s15, s14, s0"),
        (0x00206444, "vstr", "s15, [sb, #-4]"),
        (0x00206448, "bne", 0x0020640C),
        (0x0020644A, "ldr", "sb, [r5]"),
        (0x0020644E, "ldr", "r7, [r5, #0x48]"),
        (0x00206454, "beq", 0x00206506),
        (0x0020645E, "vldr", "s0, [r4, #4]"),
        (0x00206462, "vldr", "s15, [r4]"),
        (0x00206466, "vmul", "s0, s0, s0"),
        (0x0020646C, "vfma", "s0, s15, s15"),
        (0x00206470, "bl", 0x002081D8),
        (0x00206478, "vadd", "s0, s0, s16"),
        (0x0020647C, "adds", "r4, #8"),
        (0x0020647E, "vdiv", "s15, s14, s0"),
        (0x00206486, "cmp", "sb, sl"),
        (0x00206488, "vstr", "s15, [r7, #-8]"),
        (0x00206490, "vdiv", "s15, s14, s0"),
        (0x00206494, "vstr", "s15, [r7, #-4]"),
        (0x00206498, "bne", 0x0020645E),
        (0x002081E6, "vsqrt", "s0, s15"),
        # Per-bin donor selection and output multiplications.
        (0x002064A0, "movs", "r4, #0"),
        (0x002064A6, "vmov", "s16, #5.000000e-01"),
        (0x002064DE, "vldr", "s0, [r6, #4]"),
        (0x002064E2, "vldr", "s15, [r6]"),
        (0x002064E6, "vmul", "s0, s0, s0"),
        (0x002064EA, "lsls", "r7, r4, #3"),
        (0x002064EC, "vfma", "s0, s15, s15"),
        (0x002064F0, "bl", 0x002081D8),
        (0x002064F4, "vldr", "s15, [r5, #0x40]"),
        (0x002064F8, "vcmpe", "s15, s16"),
        (0x00206500, "bgt", 0x002064AC),
        (0x002064AC, "cmp", "r4, #0x60"),
        (0x002064AE, "bhi", 0x00206502),
        (0x002064B0, "ldr", "r3, [r5, #0x48]"),
        (0x00206502, "ldr", "r3, [r5, #0x44]"),
        (0x00206504, "b", 0x002064B2),
        (0x002064B2, "add", "r3, r7"),
        (0x002064B8, "vmul", "s15, s15, s0"),
        (0x002064BE, "vstr", "s15, [r8, #-4]"),
        (0x002064C2, "vldr", "s15, [r3, #4]"),
        (0x002064C8, "vmul", "s0, s0, s15"),
        (0x002064D4, "vstr", "s0, [r2]"),
        (0x002064D8, "add", "r6, r6, #8"),
        (0x002064DC, "bls", 0x00206506),
    ):
        ins(addr, mnemonic, args)

    # These literals were already indexed; the report adds no coverage.
    for pc in (0x00206400, 0x00206456):
        need(literal(pc, "vldr") == (0x0236FC, 0x33D6BF95), "shared float epsilon")
    _, ptr = literal(0x0020622E, "ldr")
    name = b"ele_tm_fusion_v2_op_init: failed to allocate phase buffers\n\0"
    file_name = 0x042180 + ptr - 0x20010300
    need(d[file_name:file_name + len(name)] == name, "constructor diagnostic")
    need(0x308 == (0x60 + 1)*8 == 0x61*8, "same 97-pair crossover")
    # Edge cases of the reconstructed pure selector, not firmware execution.
    donor = lambda control, index: control > 0.5 and index <= 0x60
    need(not donor(0.5, 96) and donor(0.75, 96) and not donor(0.75, 97),
         "strict control comparison and inclusive index cutoff")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        parser.exit(1, f"{e}\n")
    print("OK: CP0 voice fusion normalization, strict phase choice and 97-pair copy cutoff")


if __name__ == "__main__":
    main()
