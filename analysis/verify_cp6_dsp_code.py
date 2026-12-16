#!/usr/bin/env python3
"""Verify LLAC DSP memory permutations, literal pools and exact terminal sites."""
from argparse import ArgumentParser
from hashlib import sha256
from math import cos, pi, sin, sqrt
from pathlib import Path
from struct import pack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT, XIP = 0x00200B80, 0x0C018000
TERMINAL_CALLS = (0x002064C0, 0x00208178)
# Physical spans and, in order, one independently verified load per word.
POOLS = (
    (0x02F414, 0x02F424, "llac-fft10-trig-literals", (0x202CA4, 0x202CA8, 0x202CAC, 0x202CB0)),
    (0x02F86C, 0x02F894, "llac-fft11-trig-literals",
     (0x202EC2, 0x202EF2, 0x202F1E, 0x202F22, 0x202F26, 0x202F56, 0x202F5A, 0x202F5E, 0x202F62, 0x202F66)),
    (0x02FA0C, 0x02FA14, "llac-fft8-trig-literals", (0x2033B4, 0x2033C4)),
    (0x02FF08, 0x02FF64, "llac-fft15-numeric-literals",
     (0x20358A, 0x20358E, 0x20359A, 0x2035AA, 0x2035BE, 0x2035C2, 0x2035F2, 0x203636, 0x20364A,
      0x20364E, 0x20366E, 0x203676, 0x203682, 0x203696, 0x2036BA, 0x2036C6, 0x2036CA, 0x2036DE,
      0x203706, 0x203752, 0x203766, 0x20379E, 0x2037C2)),
    (0x032A80, 0x032A8C, "llac-mdct-diagnostic-literals", (0x2064BA, 0x2064BC, 0x2064BE)),
    (0x03473C, 0x034754, "llac-signal-exponent-diagnostic-literals",
     (0x208050, 0x20805C, 0x208098, 0x208172, 0x208174, 0x208176)),
)
ANNOTATIONS = tuple((start, end, name) for start, end, name, _ in POOLS)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image")
    table = unpack_from("<52I", d, 0x1C1414)
    t0, t1, p0, p1 = (table[n] - 0x2C018000 for n in (32, 45, 6, 19))
    need((t0, t1, p0, p1) == (0x02D13C, 0x039884, 0x050F24, 0x05A4C8), "slot 6")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if TEXT <= addr < TEXT + t1 - t0:
            return t0 + addr - TEXT
        if 0x002B0200 <= addr < 0x002B96F8:
            return 0x20B0 + addr - 0x002B0200
        if 0x002B9B20 <= addr < 0x002C8110:
            return 0xB5A8 + addr - 0x002B9B20
        if XIP <= addr < XIP + len(d):
            return addr - XIP
        raise ValueError(f"Unmapped instruction address {addr:#x}")

    def ins(addr, mnemonic, args=None):
        f = off(addr)
        i = next(md.disasm(d[f:f + 4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} {args}")
        return i

    def literal(addr, mnemonic):
        op = ins(addr, mnemonic).operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC literal at {addr:#x}")
        return off(((addr + 4) & ~3) + op.mem.disp)

    def word(f):
        return unpack_from("<I", d, f)[0]

    for site, dest in ((0x200C00, 0x2064D0), (0x2064E6, 0x2039A8),
                       (0x200F9C, 0x207EF0)):
        ins(site, "bl", dest)
    ins(0x2039C2, "asrs", "r7, r1, #1")
    ins(0x2039DC, "vsqrt", "s15, s0")
    ins(0x2039E0, "vmov", "s14, #1.000000e+00")
    ins(0x2039E6, "vdiv", "s16, s14, s15")
    ins(0x2039FC, "vldr", "s15, [r3, #4]")
    ins(0x203A00, "vldr", "s12, [r2, #-4]")
    ins(0x203A04, "vldr", "s14, [r3]")
    ins(0x203A08, "vldr", "s13, [ip]")
    ins(0x203A0C, "vnmul", "s15, s15, s12")
    ins(0x203A10, "vfma", "s15, s13, s14")
    ins(0x203A28, "vmul", "s15, s15, s12")
    ins(0x203A2C, "vfma", "s15, s13, s14")
    ins(0x203A84, "cmp", 220)
    ins(0x203A86, "beq", 0x203B1E)
    ins(0x203A88, "cmp", 240)
    ins(0x203A8A, "beq", 0x204EE6)
    ins(0x203ABE, "vmul", "s14, s16, s14")
    ins(0x203AC2, "vnmul", "s15, s15, s16")

    def moves(lo, hi, src, dst):
        last, out = None, []
        for i in md.disasm(d[off(lo):off(hi)], lo):
            m = i.mnemonic.split(".")[0]
            if m == "mov" and i.op_str in ("r0, r4", "r0, r5", "r8, #0x3c0"):
                continue
            need(m in ("ldr", "str") and len(i.operands) == 2 and
                 md.reg_name(i.operands[0].reg) == "r3" and i.operands[1].type == ARM_OP_MEM,
                 f"permutation move at {i.address:#x}")
            op = i.operands[1].mem
            base = md.reg_name(op.base)
            if m == "ldr":
                need(last is None and base == src, f"load pair at {i.address:#x}")
                last = op.disp
            else:
                need(last is not None and base == dst, f"store pair at {i.address:#x}")
                out.append((last, op.disp))
                last = None
        need(last is None, "terminated move block")
        return out

    def stage(site, kernel, count, stride, base):
        for j in range(count):
            if j:
                ins(site + j * 8 - 4, "add", f"r0, {base}, #{j * stride:#x}")
            ins(site + j * 8, "bl", kernel)

    for p, q, m0, m1, gather, a0, a1, stop, k0, k1 in (
        (10, 11, 11, -10, 0x203B1E, 0x204180, 0x2041CC, 0x20482E, 0x202E68, 0x202C08),
        (15, 8, 16, -15, 0x204EE6, 0x2055EC, 0x205660, 0x205D62, 0x2032D8, 0x203458),
    ):
        total = p * q
        need({(m0 * i + m1 * j) % total for i in range(p) for j in range(q)} == set(range(total)),
             f"bijective CRT layout {total}")
        expected = [(8 * ((m0 * i + m1 * j) % total) + k, 8 * (i * q + j) + k)
                    for i in range(p) for j in range(q) for k in (0, 4)]
        need(moves(gather, a0, "r5", "r4") == expected, f"CRT gather {total}")
        stage(a0, k0, p, q * 8, "r4")
        expected = {(8 * (i * q + j) + k, 8 * (j * p + i) + k)
                    for i in range(p) for j in range(q) for k in (0, 4)}
        transposed = moves(a1, stop, "r4", "r5")
        need(len(transposed) == 2 * total and set(transposed) == expected, f"transpose {total}")
        stage(stop, k1, q, p * 8, "r5")

    for lo, hi, n in ((0x202C08, 0x202E58, 10), (0x202E68, 0x2032B0, 11),
                      (0x2032D8, 0x203450, 8), (0x203458, 0x20394C, 15)):
        mem = {"vldr": set(), "vstr": set()}
        for i in md.disasm(d[off(lo):off(hi)], lo):
            m = i.mnemonic.split(".")[0]
            if m in mem and i.operands[1].type == ARM_OP_MEM:
                op = i.operands[1].mem
                if md.reg_name(op.base) == "r0":
                    mem[m].add(op.disp)
        expect = set(range(0, 8 * n, 4))
        need(mem == {"vldr": expect, "vstr": expect}, f"in-place {n}-complex butterfly extent")

    # Exact scoped terminal edges; the final RAM1 self-loop CFG is checked by
    # verify_cp0_tail.py. The intervening formatter returns only into abort.
    for a in TERMINAL_CALLS:
        ins(a, "bl", 0x002BC7F0)
    ins(0x002BC7FE, "cbz", 0x002BC814)
    ins(0x002BC818, "b", 0x002BC802)
    ins(0x002BC80C, "bl", 0x002BCC34)
    ins(0x002BC810, "bl", 0x002BC7E0)
    ins(0x002BC7E8, "movs", 1)
    ins(0x002BC7EA, "bl", 0x002C48E0)
    for v, target in ((0x002C48E0, 0x0C0B3309), (0x0C1B60C0, 0x002B4A49)):
        ins(v, "push", "{r0}")
        need(word(literal(v + 2, "ldr")) == target, f"veneer {v:#x}")
        ins(v + 4, "mov", "ip, r0")
        ins(v + 6, "pop", "{r0}")
        ins(v + 8, "bx", "ip")
    ins(0x0C0B330C, "cbnz", 0x0C0B3318)
    ins(0x0C0B331C, "bl", 0x0C1B60C0)
    ins(0x002B4A96, "bl", 0x002B547C)
    ins(0x002B55C8, "b", 0x002B55C8)

    prev = t0
    for start, end, name, sites in POOLS:
        need(prev <= start < end <= t1 and end - start == 4 * len(sites), name)
        for j, a in enumerate(sites):
            mnemonic = "vldr" if name.endswith(("trig-literals", "numeric-literals")) or a == 0x208098 else "ldr"
            need(literal(a, mnemonic) == start + 4 * j, f"direct literal reference at {a:#x}")
        prev = end

    pool10 = (cos(pi / 5), sin(2 * pi / 5), sin(pi / 5), cos(2 * pi / 5))
    pool11 = tuple(sin(2 * pi * k / 11) for k in (3, 4, 2, 1, 5))
    pool11 += tuple(abs(cos(2 * pi * k / 11)) for k in (2, 1, 3, 4, 5))
    for f, values in ((0x02F414, pool10), (0x02F86C, pool11), (0x02FA0C, (1 / sqrt(2), -1 / sqrt(2))),
                      (0x02FF0C, (-sin(pi / 5),)), (0x02FF48, (-sqrt(3) / 2, sqrt(3) / 2))):
        for j, v in enumerate(values):
            need(d[f + j * 4:f + j * 4 + 4] == pack("<f", v), f"numeric literal {f + j * 4:#x}")
    need(d[0x034744:0x034748] == pack("<f", 100), "fractional scale multiplier")
    need(sum(end - start for start, end, _ in ANNOTATIONS) == 192, "typed byte total")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
    print("OK: 920 gather/transpose word moves, four in-place kernels, 192 referenced literal bytes")
