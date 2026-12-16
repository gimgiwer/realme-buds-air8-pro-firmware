#!/usr/bin/env python3
"""Check directly read PNC/custom slots and ordinary local leakage results."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def reduce_once(state, status, metric, numerator):
    interval, pos, slot, reports, scratch, means = state
    if status in (0, 3):
        return state, None, None
    interval += 1
    if interval == 25:
        scratch[pos] = f32(abs(f32(metric)) * 100000)
        pos += 1
        interval = 0
    if pos > 9:
        total = 0.0
        for x in scratch:
            total = f32(total + x)
        means[slot] = f32(total / 10)
        slot = min(slot + 1, 2)
        pos = 0
    quotient = indicator = None
    if status == 2:
        mean = f32(f32(f32(means[1] + 0.0) + means[2]) * 0.5)
        quotient = f32(numerator / mean)  # Only synthetic finite nonzero means.
        slot = 0
        reports += 1
        if reports == 1:
            indicator = int(int(mean) > 39999)
    return (interval, pos, slot, reports, scratch, means), quotient, indicator


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ins(pc, expected):
        off = pc - XIP
        got = next(cs.disasm(data[off:off + 4], pc, count=1), None)
        need(got and f"{got.mnemonic} {got.op_str}" == expected, f"{pc:#x} {expected}")
        return got

    def block(pc, expected):
        off = pc - XIP
        got = tuple(f"{op.mnemonic} {op.op_str}" for op in cs.disasm(data[off:off + 4 * len(expected)],
                                                                      pc, count=len(expected)))
        need(got == expected, f"conditional operands {pc:#x}")

    def literal(pc, expected, off, value):
        ref = ins(pc, expected).operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    for p, first, second, selector, rate, result in (
        (0x24224C, 0x2059A4, 0x205984, 0x0C0F7D71, 0x0C0F7D69, 0x0C0F7D65),
        (0x24225C, 0x2059D0, 0x2059B0, 0x0C0F7DBD, 0x0C0F7DB5, 0x0C0F7DE1),
    ):
        need(unpack_from("<2I", data, p) == (FLASH + first, FLASH + second), f"table pair {p:#x}")
        need(unpack_from("<2I", data, first) == (selector, 0), f"first +0/+4 {first:#x}")
        need(unpack_from("<2I", data, second + 12) == (0, rate), f"second +0xc/+0x10 {second:#x}")
        need(unpack_from("<I", data, second + 28)[0] == result, f"second +0x1c {second:#x}")
    need(unpack_from("<2f", data, 0x242254) == (1.0, 2000.0), "ratio/scale source initializers")
    checked = """
c0f55dc ldr.w r3, [r8, r4, lsl #2]
c0f55e2 ldr r3, [r3]
c0f55e6 blx r3
c0f55e8 orrs r7, r0
c0f55f0 ubfx r0, r7, #0, #0x14
c0f561a ldr r3, [r3, #4]
c0f561c cbz r3, #0xc0f5622
c0f5654 ldr r3, [r3, #0xc]
c0f5656 cbz r3, #0xc0f565c
c0f64d6 ldr r2, [r3, #0x1c]
c0f64da ldr r3, [r3, #0x10]
c0f64de blx r3
c0f64e0 cmp.w r0, #0x3e80
c0f64e4 bne #0xc0f64ee
c0f64ea ldr r3, [r3, #0x1c]
c0f64ec blx r3
c0f70ee movw r3, #0x5ec
c0f70f6 ldr r0, [pc, #0xc]
c0f711e ldr r0, [r3, #0x30]
c0f7120 cmp r0, #1
c0f7122 beq #0xc0f7130
c0f7d64 movs r0, #0
c0f7d66 bx lr
c0f7d68 mov.w r0, #0x3e80
c0f7d6c bx lr
c0f7d72 bl #0xc0f70e8
c0f7d76 movs r2, #1
c0f7d7a str r2, [r3, #0x30]
c0f7db4 mov.w r0, #0x3e80
c0f7db8 bx lr
c0f7dbe bl #0xc0f70e8
c0f7dc2 movs r2, #1
c0f7dc6 movs r1, #0
c0f7dc8 str r2, [r3, #0x2c]
c0f7dca str.w r1, [r3, #0x260]
c0f7dce str.w r1, [r3, #0x2bc]
c0f7dd2 str.w r2, [r3, #0x2f8]
c0f7de8 bl #0xc0f61c4
c0f7dec ldr r3, [r0, #4]
c0f7df0 beq #0xc0f7ef2
c0f7df2 ldrb.w r2, [r3, #0xb0]
c0f7df6 cbz r2, #0xc0f7e52
c0f7df8 cmp r2, #3
c0f7dfa beq #0xc0f7e52
c0f7dfe vldr s15, [r3, #0xac]
c0f7e04 adds r3, #1
c0f7e06 cmp r3, #0x19
c0f7e08 str r3, [r1]
c0f7e0a beq #0xc0f7ec4
c0f7e10 cmp r3, #9
c0f7e12 ble #0xc0f7e4e
c0f7e1a add.w r1, r3, #0x28
c0f7e1e vldmia r3!, {s14}
c0f7e22 cmp r3, r1
c0f7e24 vadd.f32 s15, s15, s14
c0f7e28 bne #0xc0f7e1e
c0f7e2a vmov.f32 s13, #1.000000e+01
c0f7e32 ldr r3, [r4]
c0f7e34 vdiv.f32 s14, s15, s13
c0f7e38 add.w r1, r1, r3, lsl #2
c0f7e3c adds r3, #1
c0f7e3e cmp r3, #2
c0f7e40 it gt
c0f7e44 str r3, [r4]
c0f7e48 vstr s14, [r1]
c0f7e4c str r3, [r0]
c0f7e4e cmp r2, #2
c0f7e50 beq #0xc0f7e5a
c0f7e56 movs r0, #0
c0f7e60 vldr s16, [r3, #4]
c0f7e64 vldr s13, [r3, #8]
c0f7e68 vadd.f32 s16, s16, s12
c0f7e6c vmov.f32 s15, #5.000000e-01
c0f7e70 vadd.f32 s16, s16, s13
c0f7e76 vmul.f32 s16, s16, s15
c0f7e7a vldr s14, [r3]
c0f7e7e movs r5, #0
c0f7e80 vdiv.f32 s15, s14, s16
c0f7e8c adds r4, #1
c0f7e8e cmp r4, #1
c0f7e90 vstr s15, [r2]
c0f7e94 str r4, [r3]
c0f7e96 str r5, [r1]
c0f7e98 bne #0xc0f7e52
c0f7eaa vcvt.s32.f32 s16, s16
c0f7eae movw r3, #0x9c3f
c0f7eb2 vmov r2, s16
c0f7eb6 cmp r2, r3
c0f7eb8 ite gt
c0f7ebe bl #0xc07446c
c0f7ec4 vcmpe.f32 s15, #0
c0f7ed0 ite mi
c0f7ee4 vstr s15, [r4]
c0f7eea adds r3, #1
c0f7eec str r3, [r0]
c0f7eee str r4, [r1]
c0f7ef0 b #0xc0f7e10
c0f7ef6 bl #0xc1b60c0
c0f7f72 movs r4, #0
c0f7f92 str r4, [r0]
c0f7f96 str r4, [r1]
c0f7f98 str r4, [r2]
c0f7f9a str r4, [r3]
"""
    for line in checked.strip().splitlines():
        pc, op = line.split(" ", 1)
        ins(int(pc, 16), op)
    for pc, expected in (
        (0x0C0F7E40, ("it gt", "movgt r3, #2")),
        (0x0C0F7EB8, ("ite gt", "movgt r0, r4", "movle r0, r5")),
        (0x0C0F7ED0, ("ite mi", "vnmulmi.f32 s15, s14, s15", "vmulpl.f32 s15, s15, s14")),
    ):
        block(pc, expected)
    literals = (
        (0x0C0F7D7C, "ldr r0, [pc, #0]", 0x0DFD80, 0x80007),
        (0x0C0F7DD6, "ldr r0, [pc, #4]", 0x0DFDDC, 0x80002),
        (0x0C0F7DFC, "ldr r1, [pc, #0x100]", 0x0DFF00, 0x200F6CD0),
        (0x0C0F7E0C, "ldr r0, [pc, #0xf4]", 0x0DFF04, 0x200F6CD4),
        (0x0C0F7E14, "vldr s15, [pc, #0xf0]", 0x0DFF08, 0),
        (0x0C0F7E18, "ldr r3, [pc, #0xf0]", 0x0DFF0C, 0x200F6CD8),
        (0x0C0F7E2E, "ldr r4, [pc, #0xe0]", 0x0DFF10, 0x200F6D10),
        (0x0C0F7E30, "ldr r1, [pc, #0xe0]", 0x0DFF14, 0x200F6D00),
        (0x0C0F7E74, "ldr r3, [pc, #0xa0]", 0x0DFF18, 0x200CC2D4),
        (0x0C0F7E84, "ldr r3, [pc, #0x94]", 0x0DFF1C, 0x200F6D0C),
        (0x0C0F7E86, "ldr r2, [pc, #0x98]", 0x0DFF20, 0x200CC2D0),
        (0x0C0F7EC8, "vldr s14, [pc, #0x5c]", 0x0DFF28, 0x47C35000),
        (0x0C0F7F8A, "ldr r0, [pc, #0x1c]", 0x0DFFA8, 0x200F6D0C),
        (0x0C0F7F8C, "ldr r1, [pc, #0x1c]", 0x0DFFAC, 0x200F6CD0),
        (0x0C0F7F8E, "ldr r2, [pc, #0x20]", 0x0DFFB0, 0x200F6CD4),
        (0x0C0F7F90, "ldr r3, [pc, #0x20]", 0x0DFFB4, 0x200F6D10),
    )
    for args in literals:
        literal(*args)
    state = (24, 9, 2, 0, [50000.0] * 10, [0.0, 30000.0, 12000.0])
    for st in (0, 3):
        need(reduce_once(state, st, -0.5, 2000.0) == (state, None, None), f"skip status {st}")
    state, quo, report = reduce_once(state, 2, -0.5, 2000.0)
    need(state[:4] == (0, 0, 0, 1) and state[-1] == [0, 30000, 50000], "block precedes status=2")
    need(bits(quo) == 0x3D4CCCCD and report == 1, "mean 40000, quotient .05, first indicator 1")
    state, quo, report = reduce_once(state, 2, -0.5, 2000.0)
    need(state[:4] == (1, 0, 0, 2) and bits(quo) == 0x3D4CCCCD and report is None, "repeated status=2")
    _, quo, report = reduce_once((0, 0, 0, 0, [0.0] * 10, [0.0, 39999, 39999]), 2, -0.5, 2000.0)
    need(bits(quo) == 0x3D4CCE1C and report == 0, "strict threshold (mean 39999)")


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    args = ap.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as err:
        ap.exit(1, f"{err}\n")
    print("PNC/custom assist: exact slots, active vs stub, quotient and report ordering passed")


if __name__ == "__main__":
    main()
