#!/usr/bin/env python3
"""Read-only proof of CP0's ordinary PCM concealment math and five inline words."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80
ANNOTATIONS = ((0x02AAB4, 0x02AAC8, "cp0-plc-synthesis-and-ramp-literals"),)
# The span above replaces (does not add to) cp0-tail-literal-or-alignment-27.
LITERALS = (
    (0x0020D71E, 0x02AAB4, 0x2001E6B4),
    (0x0020D78E, 0x02AAB8, 0x2001EA68),
    (0x0020D574, 0x02AABC, 0x7FFF0000),
    (0x0020D570, 0x02AAC0, 0x06660000),
    (0x0020D578, 0x02AAC4, 0xFFFF0000),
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

    for start, n, p in ((0x0020DB16, 0xA0, 0x0020DB18), (0x00209B44, 0x98, 0x00209B44)):
        f = off(start)
        sequence = list(md.disasm(d[f:f+n], start))
        need(sum(i.mnemonic == "smulbb" for i in sequence) == 9, f"nine halfword products at {p:#x}")

    for addr, mnemonic, args in (
        # The existing fallback counter reaches the nominal first-block branch.
        (0x0020D4C0, "ldrh", "r2, [r0, #0x6f0]"),
        (0x0020D4C8, "adds", "r2, #1"),
        (0x0020D4D8, "strh", "r2, [r0, #0x6f0]"),
        (0x0020D4CE, "mov", "r6, #0x10000"),
        (0x0020D4E0, "qsub", "r7, r3, r6"),
        (0x0020D4E6, "beq", 0x0020D9A0),
        (0x0020D9B2, "bl", 0x0020C778),
        (0x0020DABC, "cmp", "r5, #0"),
        (0x0020DABE, "beq", 0x0020DCF0),
        # Twenty output halfwords in the history step and its scaling loop.
        (0x0020DAE8, "addw", "r0, r4, #0x5c2"),
        (0x0020DB0C, "vmov", "s15, r0"),
        (0x0020DB14, "add", "r6, sp, #0x68"),
        (0x0020DB18, "ldrh", "r3, [r2, #2]!"),
        (0x0020DB76, "ldrh", "r1, [r2, #-0x10]"),
        (0x0020DBAC, "strh", "r1, [r6], #2"),
        (0x0020DBB0, "add", "r3, sp, #0x90"),
        (0x0020DBB4, "bne", 0x0020DB18),
        (0x0020DBBE, "ldrsh", "r6, [r4, #0x5e6]"),
        (0x0020DBC2, "add", "r2, sp, #0x66"),
        (0x0020DBC6, "add", "r0, sp, #0x8e"),
        (0x0020DBEA, "ldrh", "r3, [r2, #2]!"),
        (0x0020DBEE, "smulbb", "r3, r3, r6"),
        (0x0020DC12, "addw", "r3, r4, #0x5b2"),
        (0x0020DC16, "vmov", "r0, s15"),
        (0x0020DC1A, "add", "r1, sp, #0x68"),
        (0x0020DC1C, "str", "r3, [sp]"),
        (0x0020DC1E, "add", "r2, sp, #0x40"),
        (0x0020DC20, "movs", "r3, #0x14"),
        (0x0020DC22, "bl", 0x00209AE4),
        (0x0020DC2E, "str", "r1, [r4, #0x450]"),
        (0x0020DC74, "str", "r1, [r4, #0x474]"),
        # Generic helper's seeds, last previous-output read and fixed-point round.
        (0x00209AE6, "ldr", "r5, [sp, #0xc]"),
        (0x00209AE8, "sub", "ip, r2, #0x10"),
        (0x00209AF0, "beq", 0x00209BFC),
        (0x00209AF6, "str", "r4, [r2, #-0x10]"),
        (0x00209B08, "str", "r4, [r2, #-0x4]"),
        (0x00209B18, "mov", "lr, #0x8000"),
        (0x00209B1C, "subs", "r2, #2"),
        (0x00209B32, "qadd", "r3, r3, r3"),
        (0x00209B3A, "asrs", "r3, r3, #0x10"),
        (0x00209B44, "ldrh", "r3, [r0, #2]"),
        (0x00209B46, "ldrh", "r4, [r2]"),
        (0x00209B50, "ldrh", "r3, [ip, #2]!"),
        (0x00209B54, "ldrh", "r5, [r0]"),
        (0x00209B56, "smulbb", "r3, r3, r5"),
        (0x00209BCA, "ldrh", "r4, [r0, #0x10]"),
        (0x00209BCC, "ldrh", "r5, [r2, #-0xe]"),
        (0x00209BE0, "beq", 0x00209B24),
        (0x00209BE8, "ble", 0x00209B24),
        (0x00209BEA, "lsls", "r3, r3, #3"),
        (0x00209BEC, "qadd", "r3, r3, lr"),
        (0x00209BF0, "asrs", "r3, r3, #0x10"),
        (0x00209BF4, "strh", "r3, [r2, #2]!"),
        (0x00209BF8, "bne", 0x00209B44),
        (0x00209C38, "strh", "r4, [r2, #-0x2]"),
        # Counts 3..6: lookup slopes and scale 120 working samples.
        (0x0020D670, "mov", "r3, #0x20000"),
        (0x0020D674, "qsub", "r3, ip, r3"),
        (0x0020D678, "cmp", "r3, #0x10000"),
        (0x0020D67C, "blt", 0x0020D6A2),
        (0x0020D67E, "mov", "r3, #0x60000"),
        (0x0020D682, "qsub", "r3, ip, r3"),
        (0x0020D686, "cmp", "r3, #0x10000"),
        (0x0020D68A, "blt", 0x0020D712),
        (0x0020D712, "mov", "r2, #0x30000"),
        (0x0020D716, "qsub", "r2, ip, r2"),
        (0x0020D71A, "movw", "r3, #0x7fff"),
        (0x0020D720, "asrs", "r2, r2, #0x10"),
        (0x0020D722, "ldrsh", "r0, [r1, r2, lsl #1]"),
        (0x0020D726, "addw", "r5, r4, #0x44e"),
        (0x0020D72C, "addw", "r1, r4, #0x35e"),
        (0x0020D730, "ldrh", "r2, [r1, #2]!"),
        (0x0020D734, "smulbb", "r2, r2, r3"),
        (0x0020D738, "qadd", "r2, r2, r2"),
        (0x0020D73C, "asrs", "r2, r2, #0x10"),
        (0x0020D73E, "strh", "r2, [r1]"),
        (0x0020D742, "qadd", "r3, r3, r0"),
        (0x0020D746, "cmp", "r1, r5"),
        (0x0020D748, "asr", "r3, r3, #0x10"),
        (0x0020D74C, "bne", 0x0020D730),
        # Tail: continue scaling for counts 3..5, otherwise clear 177 samples.
        (0x0020D74E, "ldrsh", "r2, [r4, #0x6f0]"),
        (0x0020D752, "mov", "r5, #0x60000"),
        (0x0020D758, "qsub", "r2, r2, r5"),
        (0x0020D75C, "cmp", "r2, #0"),
        (0x0020D75E, "blt", 0x0020DCF4),
        (0x0020DCF4, "add", "r5, r4, #0x5b0"),
        (0x0020DCF8, "ldrh", "r2, [r1, #2]!"),
        (0x0020DD06, "strh", "r2, [r1]"),
        (0x0020DD14, "bne", 0x0020DCF8),
        (0x0020D762, "movs", "r2, #0"),
        (0x0020D764, "ldr", "r3, [sp, #0x24]"),
        (0x0020D4B2, "add", "r3, r0, #0x450"),
        (0x0020D4CC, "str", "r3, [sp, #0x24]"),
        (0x0020D766, "add", "r1, r4, #0x5b0"),
        (0x0020D76A, "str", "r2, [r3], #4"),
        (0x0020D772, "strh", "r2, [r4, #0x5b0]"),
        # Count 7+ clears the full interval.
        (0x0020D68C, "movs", "r2, #0"),
        (0x0020D68E, "add", "r3, r4, #0x360"),
        (0x0020D692, "add", "r1, r4, #0x5b0"),
        (0x0020D696, "str", "r2, [r3], #4"),
        (0x0020D69E, "strh", "r2, [r4, #0x5b0]"),
        (0x0020D6DE, "bl", 0x0020CCB4),
        # Other reads of the existing five-word pool.
        (0x0020D7B0, "and", "r2, r2, #0x7f"),
        (0x0020D7B4, "ldrh", "r2, [r5, r2, lsl #1]"),
        (0x0020D5C4, "qadd", "r0, r1, sb"),
        (0x0020D5D2, "and", "r0, r0, lr"),
        (0x0020D5D6, "qsub", "r0, r8, r0"),
        (0x0020D5F2, "strh", "r2, [r3, #2]!"),
        (0x0020D5F8, "bne", 0x0020D58C),
    ):
        ins(addr, mnemonic, args)

    # Seven previous outputs follow the separately loaded y[n-1] at 0x209b46.
    for a, tap in zip((0x209B5E, 0x209B70, 0x209B82, 0x209B94,
                       0x209BA6, 0x209BB8, 0x209BCA), range(2, 9)):
        ins(a, "ldrh", f"r4, [r0, #{2*tap:#x}]" if tap >= 5 else f"r4, [r0, #{2*tap}]")
        ins(a+2, "ldrh", f"r5, [r2, #-{2*(tap-1):#x}]")
        ins(a+6, "smulbb", "r4, r4, r5")
        ins(a+10, "qadd", "r4, r4, r4")
        ins(a+14, "qsub", "r3, r3, r4")

    for addr, f, val in LITERALS:
        op = ins(addr, "ldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
             off(((addr + 4) & ~3) + op.mem.disp) == f, f"literal source at {addr:#x}")
        need(unpack_from("<I", d, f)[0] == val, f"literal word at {f:#x}")
    a, b, _ = ANNOTATIONS[0]
    need([f for _, f, _ in LITERALS] == list(range(a, b, 4)), "complete inline pool")
    # Read witness only, no new data classification outside the assigned text interval.
    slope_fo = 0x042180 + 0x2001E6B4 - 0x20010300
    need(slope_fo == 0x050534 and unpack_from("<4h", d, slope_fo) == (-52, -69, -104, -207),
         "four signed slope values")
    need((0x90 - 0x68) // 2 == 20 and (0x44E - 0x35E) // 2 == 120 and
         (0x5B0 - 0x44E) // 2 == 177 and (0x5B2 - 0x360) // 2 == 297,
         "halfword loop lengths")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        parser.exit(1, f"{e}\n")
    print("OK: 20-sample CP0 synthesis, eight feedback terms, four fade slopes, 20 relabelled bytes")


if __name__ == "__main__":
    main()
