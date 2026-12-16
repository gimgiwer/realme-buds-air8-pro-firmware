#!/usr/bin/env python3
"""Verify local CP slot-0 activation labels and bounded resolver witnesses."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, CP_TEXT, CP = 0x2C018000, 0x01DCA8, 0x00200B80
SPANS = ((0x1A1C80, 0x1A1D20, "enn-activation-worker-diagnostic-formats"),)

TEXT = (
    (0x1A1C80, b"ENN: %s input or output dtype is not supported!\n", (0x00208EF4,)),
    (0x1A1CB4, b"ENN: %s invalid dtype!\n", (0x00208F96,)),
    (0x1A1CCC, b"ENN: %s, dtype invalid!\n", (0x00208FC6,)),
    (0x1A1CE8, b"ENN: %s dtype invalid!\n", (0x00209012, 0x00209036, 0x00209086)),
    (0x1A1D00, b"ENN: %s, unkown afun_type: %d!\n", (0x002090E4,)),
)

# CP slot 0 only, not the overlapping instruction view of any other overlay.
CP_TBB = (0x002090CE, 0x002090D2, 0x0261FA, 10)
LEAVES = (
    (0x002090EA, 0),
    (0x00209102, 0x00208F0D),
    (0x002090E0, 0),
    (0x002090E0, 0),
    (0x002090EE, 0x00209079),
    (0x002090F2, 0x00209029),
    (0x002090F6, 0x00208FAD),
    (0x002090FA, 0x00208FDD),
    (0x002090FE, 0x00208EED),
    (0x002090DC, 0x00208EF1),
)


def verify(d):
    def check(v, label):
        if not v:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        return addr-CP+CP_TEXT

    def inst(a, mnemonic=None, imm=None, operand=None):
        p = off(a)
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        check(i is not None, f"decode at {a:#x}")
        if mnemonic is not None:
            check(i.mnemonic.split(".")[0] == mnemonic, f"{mnemonic} at {a:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {a:#x}")
        if operand is not None:
            check(i.op_str == operand, f"operands at {a:#x}")
        return i

    def lit(a, register=None):
        i = inst(a, "ldr")
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load at {a:#x}")
        if register is not None:
            check(i.reg_name(i.operands[0].reg) == register, f"literal destination at {a:#x}")
        p = off(((a+4)&~3)+op.mem.disp)
        return unpack_from("<I", d, p)[0]

    start, end, _ = SPANS[0]
    p = start
    for i, (offset, fmt, refs) in enumerate(TEXT):
        text = fmt + b"\0"
        check(p == offset and d[p:p+len(text)] == text, f"exact text at {offset:#x}")
        p += len(text)
        if i+1 < len(TEXT):
            aligned = (p+3)&~3
            check(not any(d[p:aligned]), f"internal alignment at {p:#x}")
            p = aligned
        for addr in refs:
            check(lit(addr, "r0") == FLASH+offset, f"format argument at {addr:#x}")
            inst(addr+2, "bl", 0x002B2A70)
    check(p == end, "exact last NUL and span end")

    # Exact companion diagnostic names, outside this annotation span.
    for a, va, name in (
        (0x00208EF2, 0x2C21F118, b"afun_softmax"),
        (0x00208F94, 0x2C21F128, b"afun_qcvt"),
        (0x00208FC4, 0x2C21F134, b"afun_relu"),
        (0x00209010, 0x2C21F140, b"afun_prelu"),
        (0x00209034, 0x2C21F14C, b"afun_tanh"),
        (0x00209084, 0x2C21F158, b"afun_sigm"),
        (0x002090E2, 0x2C21F164, b"enn_get_afun"),
    ):
        check(lit(a, "r1") == va and d[va-FLASH:va-FLASH+len(name)+1] == name+b"\0",
              f"companion function name at {a:#x}")

    # The local graph stores the result, and the linked CONV worker reads and calls it.
    inst(0x00208570, "bl", 0x002090C8)
    inst(0x00208576, "str", operand="r0, [r5, #0x40]")
    check(lit(0x00208B6E) == 0x00208D1D, "registered CONV1 run callback")
    inst(0x00208B78, "str", operand="r3, [r1, #0x44]")
    inst(0x00208E1E, "ldr", operand="r5, [r4, #0x40]")
    inst(0x00208E2C, "blx", operand="r5")

    tbb, pc, table, count = CP_TBB
    inst(0x002090CA, "cmp", count-1)
    inst(0x002090CC, "bhi", 0x002090E0)
    inst(tbb, "tbb", operand="[pc, r0]")
    check(pc == tbb+4 and off(pc) == table, "activation table base")
    check(tuple(pc+2*i for i in d[table:table+count]) == tuple(a for a,_ in LEAVES),
          "activation table destinations")
    for a, target in LEAVES:
        if target:
            check(lit(a, "r0") == target, f"returned Thumb pointer at {a:#x}")
            inst(a+2, "pop", operand="{r3, pc}")
    inst(0x002090EA, "movs", 0, "r0, #0")
    inst(0x002090EC, "pop", operand="{r3, pc}")

    # Semantic limits are local to the checked activation leaves.
    inst(0x00208EEC, "movs", 0, "r0, #0")
    inst(0x00208EEE, "bx", operand="lr")
    inst(0x00208FC0, "movs", 0, "r0, #0")
    inst(0x00208FC2, "pop", operand="{r3, pc}")
    check(lit(0x00208EFA, "r0") == 0x80000010, "softmax-labelled stub status")
    inst(0x00208EFC, "pop", operand="{r3, pc}")

    print(f"{start:06x}..{end:06x} {end-start} bytes; {len(TEXT)} diagnostic formats verified")
    print(f"CP0 optional witness: TBB {tbb:#010x}, PC {pc:#010x}, file {table:06x}..{table+count:06x}")
    for selector, (a, out) in enumerate(LEAVES):
        print(f"selector {selector}: leaf {a:#010x}, returns {out:#010x}")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
