#!/usr/bin/env python3
"""Verify the finite near and medium Main RAM2 binary64 reduction paths."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
RAM, XIP = 0x002B9B20 - 0x00B5A8, 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def bits(x):
    return unpack("<Q", pack("<d", x))[0]


def f(x):
    return unpack("<d", pack("<Q", x))[0]


def high(x):
    return (bits(x) >> 32) & 0x7FFFFFFF


def refine(r, n, p, tail):
    t = r
    u = n * p
    r = t - u
    w = n * tail - ((t - r) - u)
    return r, w


def reduce_finite(x, const, table):
    """Use host binary64 for the explicitly checked finite example paths."""
    p1, t1, p2, t2, inv, p3, t3 = const
    ix = high(x)
    if ix <= 0x3FE921FB:
        return 0, x, 0.0, 0
    s = -1 if x < 0 else 1
    if ix <= 0x4002D97B:
        z = x - s * p1
        tail = t1
        passes = 1
        if ix == 0x3FF921FB:
            z = z - s * p2
            tail = t2
            passes = 2
        y0 = z - s * tail
        return s, y0, (z - y0) - s * tail, passes
    need(ix <= 0x413921FB, "fixture stays on medium path")
    t = abs(x)
    n = int(t * inv + 0.5)
    fn = float(n)
    r = t - fn * p1
    w = fn * t1
    y0 = r - w
    passes = 1
    if not (n <= 31 and table[n - 1] != ix) and (ix >> 20) - (high(y0) >> 20) > 16:
        r, w = refine(r, fn, p2, t2)
        y0 = r - w
        passes = 2
        if (ix >> 20) - (high(y0) >> 20) > 49:
            r, w = refine(r, fn, p3, t3)
            y0 = r - w
            passes = 3
    return n * s, y0 * s, ((r - y0) - w) * s, passes


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected, base=RAM):
        off = pc - base
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * len(expected)], pc, count=len(expected)))
        need(got == expected, f"instruction block {pc:#x}")

    def literal(pc, expected, off, value, base=RAM):
        ops(pc, expected, base=base)
        ins = next(cs.disasm(data[pc - base:pc - base + 4], pc, count=1))
        ref = ins.operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - base == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    def dbl(pc, disp, off, value):
        ops(pc, f"adr r3, #{disp:#x}", "ldrd r2, r3, [r3]")
        ins = next(cs.disasm(data[pc - RAM:pc - RAM + 4], pc, count=1))
        ref = ins.operands[-1]
        need(ref.type == ARM_OP_IMM and ref.imm == disp
             and ((pc + 4) & ~3) + disp - RAM == off, f"double literal offset {off:#x}")
        need(unpack_from("<Q", data, off)[0] == value, f"double literal value {off:#x}")

    ops(0x0C1B2EAE, "bl #0xc1b5da0", base=XIP)
    literal(0x0C1B5DA2, "ldr r0, [pc, #8]", 0x19DDAC, 0x002C0A89, base=XIP)
    ops(0x0C1B5DA4, "mov ip, r0", "pop {r0}", "bx ip", base=XIP)

    literal(0x002C0A90, "ldr r1, [pc, #0x244]", 0x12760, 0x3FE921FB)
    literal(0x002C0AA4, "ldr r1, [pc, #0x234]", 0x12764, 0x4002D97B)
    literal(0x002C0AC2, "ldr r3, [pc, #0x21c]", 0x12768, 0x3FF921FB)
    literal(0x002C0B04, "ldr r1, [pc, #0x1dc]", 0x1276C, 0x413921FB)
    literal(0x002C0C4A, "ldr r3, [pc, #0xa8]", 0x1277C, 0x3FE00000)
    literal(0x002C0C9A, "ldr r3, [pc, #0x5c]", 0x12780, 0x200C6494)
    literal(0x002C0E32, "ldr r3, [pc, #0x8c]", 0x12948, 0x3FF921FB)
    for pc, disp, off, val in (
        (0x002C0AB4, 0x1F8, 0x12738, 0x3FF921FB54400000),
        (0x002C0AD0, 0x1E4, 0x12740, 0x3DD0B4611A626331),
        (0x002C0BEC, 0xD0, 0x12748, 0x3DD0B4611A600000),
        (0x002C0BFC, 0xC8, 0x12750, 0x3BA3198A2E037073),
        (0x002C0C3C, 0x90, 0x12758, 0x3FE45F306DC9C883),
        (0x002C0C62, 0x4C, 0x12738, 0x3FF921FB54400000),
        (0x002C0C84, 0x30, 0x12740, 0x3DD0B4611A626331),
        (0x002C0D1C, 0x190, 0x12938, 0x3DD0B4611A600000),
        (0x002C0D5A, 0x15C, 0x12940, 0x3BA3198A2E037073),
        (0x002C0D90, 0x130, 0x1294C, 0x3BA3198A2E000000),
        (0x002C0DCA, 0x100, 0x12954, 0x397B839A252049C1),
        (0x002C0E40, 0x64, 0x12930, 0x3DD0B4611A626331),
        (0x002C0E6A, 0x44, 0x12938, 0x3DD0B4611A600000),
        (0x002C0E7C, 0x38, 0x12940, 0x3BA3198A2E037073),
    ):
        dbl(pc, disp, off, val)

    ops(0x002C0A92, "bic r5, r3, #0x80000000", "mov r4, r0", "cmp r5, r1",
        "vpush {d8, d9, d10}", "sub sp, #0x2c", "ble.w #0x2c0bbc")
    ops(0x002C0AA6, "mov r7, r3", "cmp r5, r1", "bgt #0x2c0b04", "cmp r7, #0")
    ops(0x002C0B06, "cmp r5, r1", "ble.w #0x2c0c30")
    ops(0x002C0BBC, "movs r0, #0", "movs r1, #0", "movs r6, #0", "strd r0, r1, [r4, #8]")
    ops(0x002C0BC8, "vstr d0, [r4]")
    ops(0x002C0ABA, "ble.w #0x2c0e2e", "bl #0x2bb75c")
    ops(0x002C0AC8, "cmp r5, r3", "beq.w #0x2c0bec", "movs r6, #1")
    ops(0x002C0AD6, "bl #0x2bb75c", "mov r2, r0", "mov r3, r1", "mov r0, r8",
        "mov r1, sb", "strd r2, r3, [r4]", "bl #0x2bb75c")
    ops(0x002C0AF0, "bl #0x2bb75c", "strd r0, r1, [r4, #8]")
    ops(0x002C0BF2, "bl #0x2bb75c")
    ops(0x002C0C02, "bl #0x2bb75c")
    ops(0x002C0E2E, "bl #0x2bb760")
    ops(0x002C0E38, "cmp r5, r3", "beq #0x2c0e6a", "mov.w r6, #-1")
    ops(0x002C0E46, "bl #0x2bb760")
    ops(0x002C0E70, "bl #0x2bb760")
    ops(0x002C0E82, "bl #0x2bb760")

    ops(0x002B9B28, "bic r3, r1, #0x80000000", "vmov d0, r2, r3", "bx lr")
    ops(0x002BB75C, "eor r3, r3, #0x80000000", "push {r4, r5, lr}")
    ops(0x002C0C30, "bl #0x2b9b20")
    ops(0x002C0C44, "bl #0x2bbacc", "movs r2, #0", "ldr r3, [pc, #0xa8]",
        "bl #0x2bb760", "bl #0x2bc000", "mov r6, r0", "bl #0x2bb9f8")
    ops(0x002C0C68, "bl #0x2bbacc")
    ops(0x002C0C7C, "bl #0x2bb75c")
    ops(0x002C0C8E, "bl #0x2bbacc", "cmp r6, #0x1f", "vmov d8, r0, r1",
        "bgt #0x2c0cfc", "ldr r3, [pc, #0x5c]", "subs r2, r6, #1",
        "ldr.w r3, [r3, r2, lsl #2]", "cmp r3, r5", "beq #0x2c0cfc")
    ops(0x002C0D0C, "ubfx r3, r1, #0x14, #0xb", "mov r8, r0", "mov sb, r1",
        "rsb r5, r3, r5, lsr #20", "cmp r5, #0x10", "ble #0x2c0df4")
    ops(0x002C0D82, "ubfx r3, r1, #0x14, #0xb", "mov r8, r0", "mov sb, r1",
        "subs r3, r2, r3", "cmp r3, #0x31", "ble #0x2c0df4")
    for pc, op in (
        (0x002C0D26, "bl #0x2bbacc"), (0x002C0D36, "bl #0x2bb75c"),
        (0x002C0D4A, "bl #0x2bb75c"), (0x002C0D52, "bl #0x2bb75c"),
        (0x002C0D64, "bl #0x2bbacc"), (0x002C0D6C, "bl #0x2bb75c"),
        (0x002C0D7C, "bl #0x2bb75c"), (0x002C0D9A, "bl #0x2bbacc"),
        (0x002C0DAA, "bl #0x2bb75c"), (0x002C0DBA, "bl #0x2bb75c"),
        (0x002C0DC2, "bl #0x2bb75c"), (0x002C0DD4, "bl #0x2bbacc"),
        (0x002C0DDC, "bl #0x2bb75c"), (0x002C0DEC, "bl #0x2bb75c"),
    ):
        ops(pc, op)
    ops(0x002C0DFC, "strd r8, sb, [r4]", "bl #0x2bb75c", "vmov r2, r3, d8",
        "bl #0x2bb75c", "cmp r7, #0", "strd r0, r1, [r4, #8]", "bge.w #0x2c0af8",
        "add.w r3, sb, #-0x80000000", "rsbs r6, r6, #0", "strd r8, r3, [r4]",
        "add.w r3, r1, #-0x80000000", "strd r0, r3, [r4, #8]")

    const = (*unpack_from("<5d", data, 0x12738), *unpack_from("<2d", data, 0x1294C))
    table = unpack_from("<32I", data, 0x17F1C)
    pi = f(0x400921FB54442D18)
    for x, n, y0, y1, passes in (
        (0.75, 0, 0x3FE8000000000000, 0, 0),
        (1.6, 1, 0x3F9DE791555B206E, 0x3C3676733C000000, 1),
        (pi/2, 1, 0xBC91A62633145C07, 0x391F1A0000000000, 2),
        (-pi/2, -1, 0x3C91A62633145C07, 0xB91F1A0000000000, 2),
        (3.0, 2, 0xBFC21FB54442D184, 0xBC6A626331000000, 1),
        (pi + 2**-22, 2, 0x3E8FFFFFFFB96767, 0x3B19D747F23E3400, 2),
        (pi, 2, 0xBCA1A62633145C07, 0x392F1976B7ED8FC0, 3),
        (-pi, -2, 0x3CA1A62633145C07, 0xB92F1976B7ED8FC0, 3),
    ):
        k, hi, lo, stage = reduce_finite(x, const, table)
        need((k, bits(hi), bits(lo), stage) == (n, y0, y1, passes), f"finite fixture {x!r}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("RAM2 finite binary64 reduction: split remainder, compensated refinements and 108 data bytes")


if __name__ == "__main__":
    main()
