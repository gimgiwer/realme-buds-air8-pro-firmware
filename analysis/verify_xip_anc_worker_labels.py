#!/usr/bin/env python3
"""Check ordinary Elevoc/ENN audio-operator labels; no target execution."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE, FLASH, CP_TEXT, CP = 0x0C018000, 0x2C018000, 0x01DCA8, 0x00200B80
SPANS = (
    (0x1A2124, 0x1A22B5, "enn-audio-operator-registry-diagnostics"),
    (0x1A2578, 0x1A266D, "enn-conv1-context-and-diagnostics"),
    (0x1A2678, 0x1A267E, "enn-conv1-registry-display-name"),
    (0x1A275C, 0x1A2798, "enn-gru-context-diagnostic-and-display-name"),
    (0x1A28B8, 0x1A28F0, "enn-reshape-diagnostic-and-display-name"),
    (0x1A2928, 0x1A296C, "enn-vmul-run-diagnostics"),
    (0x1A298C, 0x1A2991, "enn-vmul-registry-display-name"),
)
TEXT = (
    (0x1A2124, b"ENN: %s, invalid parameters!\n", ((0x0C108CCA, "r0"), (0x0C108D5C, "r0"))),
    (0x1A2144, b"ENN: %s, too many OPs to register: %d (max: %d)\n", ((0x0C108CD4, "r0"),)),
    (0x1A2178, b"ENN: Registering %d OPs...\n", ((0x0C108BF4, "r0"),)),
    (0x1A2194, b"ENN: %s, NULL OP descriptor at index %d\n", ((0x0C108C96, "r0"),)),
    (0x1A21C0, b"ENN: %s, OP type %d (%s) already registered with different init_fn!\n", ((0x0C108C66, "r0"),)),
    (0x1A2208, b"ENN: %s, OP registry full!\n", ((0x0C108CB4, "r0"),)),
    (0x1A2224, b"ENN: Total registered OPs: %d\n", ((0x0C108C82, "r0"),)),
    (0x1A2244, b"ENN: %s, OP type %d not registered for layer [%s]!\n", ((0x0C108D48, "r0"),)),
    (0x1A2278, b"ENN: Please register model OPs before calling enn_create()!\n", ((0x0C108D50, "r0"),)),
    (0x1A2578, b"conv1", ((0x00208B72, "r2"),)),
    (0x1A2580, b"ENN: %s.%s: input concat error!\n", ((0x00208C40, "r0"),)),
    (0x1A25A4, b"ENN: %s.%s: cat_out_chan(%d) is not match conv1.input_chan(%d)!\n", ((0x00208C24, "r0"),)),
    (0x1A25E8, b"ENN: %s.%s: input dtype error!\n", ((0x00208C18, "r0"),)),
    (0x1A2608, b"ENN: %s.%s: weight layout(%d) invalid!\n", ((0x00208C34, "r0"),)),
    (0x1A2630, b"ENN: %s.%s: afun_type = %d and param_num = %d is not match!\n", ((0x00208BD4, "r0"),)),
    (0x1A2678, b"CONV1", ()),
    (0x1A275C, b"gru_layer", ((0x0020924E, "r2"),)),
    (0x1A2768, b"ENN: %s.%s: param_num = %d is too less!\n", ((0x002092A2, "r0"),)),
    (0x1A2794, b"GRU", ()),
    (0x1A28B8, b"ENN: %s.%s error, unsupported input dtype: %d\n", ((0x0020922E, "r0"),)),
    (0x1A28E8, b"RESHAPE", ()),
    (0x1A2928, b"%s.%s: input 0 type not support!\n", ((0x002094A6, "r0"),)),
    (0x1A294C, b"%s: input %d type not support!\n", ((0x002094C6, "r0"), (0x002095AE, "r0"))),
    (0x1A298C, b"VMUL", ()),
)


def verify(d):
    def check(v, label):
        if not v:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        return addr-BASE if addr >= BASE else addr-CP+CP_TEXT

    def inst(a, mnemonic=None, imm=None, operand=None):
        p = off(a)
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        check(i is not None, f"decode at {a:#x}")
        if mnemonic is not None:
            check(i.mnemonic.split(".")[0] == mnemonic, f"{mnemonic} at {a:#x}")
        if imm is not None:
            opt = i.operands[-1]
            check(opt.type == ARM_OP_IMM and opt.imm == imm, f"immediate at {a:#x}")
        if operand is not None:
            check(i.op_str == operand, f"operands at {a:#x}")
        return i

    def lit(a, register=None):
        i = inst(a, "ldr")
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load {a:#x}")
        if register is not None:
            check(i.reg_name(i.operands[0].reg) == register, f"literal destination at {a:#x}")
        return unpack_from("<I", d, off(((a+4)&~3)+op.mem.disp))[0]

    previous = 0x1A1BC0
    for start, end, name in SPANS:
        check(previous <= start < end <= 0x1A2CDE, f"disjoint extent for {name}")
        previous = end
        p = start
        rows = [(o, t, refs) for o, t, refs in TEXT if start <= o < end]
        check(rows, name)
        for i, (offset, text, refs) in enumerate(rows):
            text += b"\0"
            check(p == offset and d[p:p+len(text)] == text, f"exact text at {offset:#x}")
            p += len(text)
            if i+1 < len(rows):
                aligned = (p+3)&~3
                check(not any(d[p:aligned]), f"internal alignment at {p:#x}")
                p = aligned
            for addr, reg in refs:
                check(lit(addr, reg) == FLASH+offset, f"literal argument at {addr:#x}")
        check(p == end, f"exact NUL end of {name}")

    # The stock call plugin carries four 12-byte operator records into the
    # MCU registry. Text is used for diagnostics, while lookup compares IDs.
    inst(0x00207638, "movs", 4)
    check(lit(0x0020763A, "r0") == 0x200CC5A8, "operator pointer-list address")
    inst(0x0020763C, "b", 0x0020E0F0)
    check(lit(0x0020E0F2) == 0x0C108BE1, "registry veneer destination")
    inst(0x0020E0F8, "bx", operand="ip")
    ordered = (
        (0x207300, 0x0002, 0x00208B6D, 0x1A2678),
        (0x207408, 0x0105, 0x0020912D, 0x1A28E8),
        (0x20737C, 0x000D, 0x00209249, 0x1A2794),
        (0x207438, 0x010A, 0x00209685, 0x1A298C),
    )
    check(unpack_from("<4I", d, 0x24252C) == tuple(FLASH+o for o, _, _, _ in ordered),
          "four stock descriptor pointers")
    for record, op_id, ctor, label in ordered:
        check(unpack_from("<3I", d, record) == (op_id, ctor, FLASH+label), f"descriptor at {record:#x}")
    check(lit(0x0C108BFA) == lit(0x0C108D12) == 0x20101968, "same operator registry array")
    inst(0x0C108C16, "ldm", operand="r0, {r0, r1, r2}")
    inst(0x0C108C20, "stm", operand="r3, {r0, r1, r2}")
    inst(0x0C108C6E, "cmp", 32)
    inst(0x0C108C62, "ldr", operand="r3, [r0, #8]")
    inst(0x0C108C68, "bl", 0x0C1B54B0)
    inst(0x0C108D2A, "ldrh", operand="lr, [r4, r3, lsl #1]")
    inst(0x0C108D2E, "cmp", operand="lr, r2")
    inst(0x0C108D3E, "ldr", operand="r3, [r4, #4]")
    inst(0x0C108D44, "bx", operand="r3")

    # Lowercase labels enter separate temporary allocation contexts.
    inst(0x00208B7E, "bl", 0x0020E1C0)
    inst(0x0020925A, "bl", 0x0020E1C0)
    check(lit(0x0020E1C2, "r0") == 0x0C106B81, "temporary-context veneer")
    inst(0x0020E1C8, "bx", operand="ip")
    inst(0x0C106B88, "strd", operand="r2, r4, [r1]")
    check(lit(0x00208B6E) == 0x00208D1D and lit(0x0020924A) == 0x002092C1, "CONV1/GRU run pointers")
    inst(0x00208B78, "str", operand="r3, [r1, #0x44]")
    inst(0x00209254, "str", operand="r3, [r1, #0x44]")
    check(lit(0x0020912C) == 0x00209139 and lit(0x00209688) == 0x00209461, "RESHAPE/VMUL run pointers")
    inst(0x0020912E, "str", operand="r3, [r1, #0x44]")
    inst(0x00209694, "str", operand="r3, [r1, #0x44]")

    for a in (0x0C108CCC, 0x0C108D5E, 0x0C108CDA, 0x0C108BF6, 0x0C108C9A,
              0x0C108CB6, 0x0C108C84, 0x0C108D4C, 0x0C108D52):
        inst(a, "bl", 0x0C1B54B0)
    for a in (0x00208C42, 0x00208C28, 0x00208C1A, 0x00208C36, 0x00208BD8, 0x002092A4,
              0x00209232, 0x002094A8, 0x002094C8, 0x002095B0):
        inst(a, "bl", 0x002B2A70)

    for start, end, name in SPANS:
        print(f"{start:06x}..{end:06x} {end-start:3} {name}")
    print(f"{sum(b-a for a,b,_ in SPANS)} bytes and {len(TEXT)} audio-operator strings verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
