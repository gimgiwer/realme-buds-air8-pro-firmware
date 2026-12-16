#!/usr/bin/env python3
"""Read-only proof of CP0 sample headroom and amplitude math helpers."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT, XIP = 0x00200B80, 0x0C018000
# CP exec entry, MCU veneer, ordinary direct call.
ROOTS = (
    (0x00207F38, 0x0C1B5730, 0x0C105BF2),
    (0x00207FE4, 0x0C1B6610, 0x0C1072A8),
    (0x00208088, 0x0C1B6130, 0x0C107436),
)
WALK_ROOTS = tuple(a for a, *_ in ROOTS)
ANNOTATIONS = (
    (0x022FC0, 0x022FC4, "cp0-band-ratio-epsilon"),
    (0x025106, 0x025108, "cp0-complex-rms-align"),
    (0x025108, 0x02510C, "cp0-complex-rms-zero"),
    (0x0251AA, 0x0251AC, "cp0-s16-rms-align"),
    (0x0251AC, 0x0251B0, "cp0-s16-rms-zero"),
    (0x0251D8, 0x0251DC, "cp0-f32-rms-zero"),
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
        if TEXT <= addr < TEXT + t1 - t0:
            return t0 + addr - TEXT
        if 0x002B9B20 <= addr < 0x002B9B20 + 0x19B88 - 0xB5A8:
            return 0xB5A8 + addr - 0x002B9B20
        if XIP <= addr < XIP + len(d):
            return addr - XIP
        raise ValueError(f"Unmapped address {addr:#x}")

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

    def literal(addr, mnemonic, f):
        m = ins(addr, mnemonic).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC and
             off(((addr + 4) & ~3) + m.mem.disp) == f, f"PC literal at {addr:#x}")
        return unpack_from("<I", d, f)[0]

    for a, v, caller in ROOTS:
        ins(caller, "bl", v)
        ins(v, "push", "{r0}")
        need(literal(v + 2, "ldr", off(v + 12)) == a | 1, "odd veneer target")
        ins(v + 4, "mov", "ip, r0")
        ins(v + 6, "pop", "{r0}")
        ins(v + 8, "bx", "ip")

    ins(0x0C105BF0, "mov", "r1, r2")
    ins(0x0C105BF6, "strh", "r0, [r4, #0xa]")
    ins(0x00207F38, "cbz", 0x00207F9C)
    ins(0x00207F44, "movs", 0)
    ins(0x00207F52, "ldrsh", "ip, [lr, #2]!")
    ins(0x00207F56, "cmn", 0x8000)
    ins(0x00207F5A, "beq", 0x00207F90)
    ins(0x00207F5C, "rsb", 0)
    ins(0x00207F68, "cmp", "r3, r2")
    ins(0x00207F72, "cbz", 0x00207F96)
    ins(0x00207F74, "cmp", 0x4000)
    ins(0x00207F78, "mov", 0)
    ins(0x00207F7E, "lsls", 1)
    ins(0x00207F86, "add", 1)
    ins(0x00207F8A, "blt", 0x00207F7E)
    ins(0x00207F90, "movw", 0x7FFF)
    ins(0x00207F96, "mov", "r0, r3")
    ins(0x00207F9C, "mov", "r0, r1")

    ins(0x0C10728C, "ldrh", "r2, [r3, #0x48]")
    ins(0x0C10729A, "cmp", 0x200)
    ins(0x0C10729E, "bne", 0x0C107428)
    ins(0x0C1072A2, "ldrsh", "r1, [r0, #0x12]")
    for addr, op, args in (
        (0x0C107290, "ldr", "r3, [r4, #0x18]"), (0x0C107292, "str", "r3, [r4, #0x14]"),
        (0x0C107294, "ldr", "r3, [r4, #0x1c]"), (0x0C107296, "str", "r3, [r4, #0x18]"),
        (0x0C1072D0, "vadd", "s16, s16, s15"), (0x0C1072E2, "vmul", "s16, s16, s18"),
    ):
        ins(addr, op, args)
    ins(0x0C1072B8, "vstr", "s0, [r4, #0x1c]")
    ins(0x0C107428, "movw", 0x403)
    ins(0x0C10742C, "cmp", "r3, r1")
    ins(0x0C107434, "mov", "r1, r2")
    ins(0x0C10743A, "b", 0x0C1072AC)
    # S16 sums two signed squares per 32-bit load, with a 64-bit accumulator.
    ins(0x00207FE8, "mov", "r7, r2")
    ins(0x00207FEA, "cmp", 1)
    ins(0x00207FF6, "ble", 0x0020807C)
    ins(0x00207FFC, "asrs", 1)
    ins(0x00208006, "ldr", "r6, [lr, #4]!")
    ins(0x0020800E, "smlalbb", "r4, r5, r6, r6")
    ins(0x00208012, "asrs", 16)
    ins(0x0020801C, "smlal", "r6, r4, r3, r3")
    ins(0x00208020, "cmp", "ip, r2")
    ins(0x00208026, "blt", 0x00208006)
    ins(0x00208028, "bl", 0x002BC2D0)
    ins(0x0020802C, "vmov", "s0, r0")
    ins(0x002BC2D8, "ands", "r3, r1, #0x80000000")
    ins(0x002BC2FE, "clz", "r2, ip")
    ins(0x002BC304, "sub", "r3, r3, r2, lsl #23")
    ins(0x00208038, "lsl", "r3, r3, r8")
    ins(0x00208048, "vdiv", "s16, s14, s15")
    ins(0x0020804C, "vmov", "s15, r7")
    ins(0x00208054, "vdiv", "s0, s0, s15")
    ins(0x00208058, "bl", 0x002081D8)
    ins(0x0020805C, "vmul", "s0, s16, s0")
    ins(0x00208068, "rsb", 0)
    ins(0x0020806E, "lsl", "r3, r3, r8")
    ins(0x00208076, "vcvt", "s16, s15")
    # Binary32 takes one sample per FMA and shares the square-root primitive.
    ins(0x00208090, "add", "r3, r0, r1, lsl #2")
    ins(0x00208094, "vldmia", "r0!, {s15}")
    ins(0x0020809A, "vfma", "s14, s15, s15")
    ins(0x002080A0, "vmov", "s15, r1")
    ins(0x002080A8, "vdiv", "s0, s14, s0")
    ins(0x002080AC, "b", 0x002081D8)
    # Existing complex-band caller: representative interval [4,12] inclusive.
    ins(0x00205E14, "movs", 12)
    ins(0x00205E16, "movs", 4)
    ins(0x00205E1A, "bl", 0x00207FA0)
    ins(0x00205E36, "bl", 0x00207FA0)
    ins(0x00207FA0, "subs", "r3, r2, r1")
    ins(0x00207FA2, "adds", 1)
    ins(0x00207FB0, "add", "r0, r0, r1, lsl #3")
    ins(0x00207FC2, "vfma", "s15, s14, s14")
    ins(0x00207FCC, "vadd", "s13, s13, s15")
    ins(0x00207FD0, "bhs", 0x00207FB4)
    ins(0x00207FD6, "vdiv", "s0, s13, s0")
    ins(0x00207FDA, "b", 0x002081D8)
    ins(0x002081E6, "vsqrt", "s0, s15")
    ins(0x002081EC, "b", 0x002C0574)
    need(literal(0x00205E48, "vldr", 0x022FC0) == unpack_from("<I", pack("<f", 1e-10))[0],
         "binary32 epsilon")
    ins(0x00205E4E, "vadd", "s16, s16, s14")
    ins(0x00205E56, "vdiv", "s13, s18, s16")

    for a, f in ((0x00207FAA, 0x025108), (0x0020807C, 0x0251AC), (0x0020808A, 0x0251D8)):
        need(literal(a, "vldr", f) == 0, f"binary32 zero at {f:#x}")
    for a, f in ((0x00207FDE, 0x025106), (0x00208082, 0x0251AA)):
        need(off(a) == f and f % 4 == 2, f"halfword alignment at {f:#x}")
        ins(a, "nop")
    prev = t0
    for a, b, tag in ANNOTATIONS:
        need(prev <= a < b <= t1, tag)
        prev = b
    need(sum(b - a for a, b, _ in ANNOTATIONS) == 20, "metadata bytes")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
    print("OK: 3 veneer-backed CP0 roots, 3 amplitude variants, 20 literal/alignment bytes")
