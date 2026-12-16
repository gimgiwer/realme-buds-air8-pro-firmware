#!/usr/bin/env python3
"""Check the CP8 five-way gathers and symbolic output dependencies at 120 and 480 pairs."""

from argparse import ArgumentParser
from cmath import exp, pi
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import verify_cp8_outer_radix4_merges as r4
import verify_cp8_r240_numeric_check as stages
import verify_cp8_r240_twiddle_replay as factory
import verify_cp8_radix2_combination as r2
import verify_cp8_radix5_input_normalization as prep
import verify_cp8_radix5_symmetric_outputs as r5
import verify_cp8_three_way_merges as r3
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
OPS = """
002025fc ldr r3, [sp, #0x34]
002025fe ldr r2, [sp, #0x38]
00202600 adds r3, #1
00202602 str r3, [sp, #0x34]
00202604 ldr r3, [sp, #4]
00202606 ldrb r1, [r2, #1]!
0020260a mov r5, r3
0020260c str r2, [sp, #0x38]
0020260e ldr r2, [sp, #0x70]
00202610 add.w r6, r3, #0x50
00202614 add.w r1, r2, r1, lsl #3
00202618 mov r2, r3
0020261a add.w r8, r1, #0xc0
0020261e add.w lr, r1, #0x180
00202622 add.w ip, r1, #0x240
00202626 add.w r7, r1, #0x300
0020262a ldm r1, {r0, r1}
0020262c stm.w r6, {r0, r1}
00202630 adds r5, #0x58
00202632 ldm.w r8, {r0, r1}
00202636 stm.w r5, {r0, r1}
0020263a add.w r4, r3, #0x60
0020263e ldm.w lr, {r0, r1}
00202642 stm.w r4, {r0, r1}
00202646 adds r2, #0x68
00202648 ldm.w ip, {r0, r1}
0020264c stm.w r2, {r0, r1}
00202650 adds r3, #0x70
00202652 ldm.w r7, {r0, r1}
00202656 mov.w r4, #0x40000000
0020265a stm.w r3, {r0, r1}
00202952 b #0x20295c
002030d4 ldr r3, [sp, #0x28]
002030d6 ldr r2, [sp, #0x34]
002030d8 adds r3, #1
002030da str r3, [sp, #0x28]
002030dc ldr r3, [sp]
002030de ldrb r1, [r2, #1]!
002030e2 mov r4, r3
002030e4 str r2, [sp, #0x34]
002030e6 ldr r2, [sp, #0x70]
002030e8 add.w r6, r3, #0x50
002030ec add.w r1, r2, r1, lsl #3
002030f0 mov r2, r3
002030f2 add.w r8, r1, #0x300
002030f6 add.w lr, r1, #0x600
002030fa add.w ip, r1, #0x900
002030fe add.w r7, r1, #0xc00
00203102 ldm r1, {r0, r1}
00203104 stm.w r6, {r0, r1}
00203108 add.w r5, r3, #0x58
0020310c ldm.w r8, {r0, r1}
00203110 stm.w r5, {r0, r1}
00203114 adds r4, #0x60
00203116 ldm.w lr, {r0, r1}
0020311a stm.w r4, {r0, r1}
0020311e adds r2, #0x68
00203120 ldm.w ip, {r0, r1}
00203124 stm.w r2, {r0, r1}
00203128 adds r3, #0x70
0020312a ldm.w r7, {r0, r1}
0020312e mov.w lr, #0x40000000
00203132 stm.w r3, {r0, r1}
00203428 b #0x203434
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def plus(a, b, sign=1):
    # Reordering is allowed within a wrapping 32-bit sum only. Q31 nodes
    # are indivisible terms and never commute across a rounding boundary.
    def terms(t):
        return dict(t[1]) if t[0] == "sum" else {t: 1}

    c = Counter(terms(a))
    for k, v in terms(b).items():
        c[k] += v * sign
    return ("sum", tuple(sorted(c.items(), key=repr)))


def minus(a, b):
    return plus(a, b, -1)


def mul(a, b):
    return ("*", *sorted((a, b), key=repr))


def q(x):
    return ("q", x)


def expected():
    # Build ten target expressions directly from the five-way formula.
    def prepared(j):
        a, b = (q(mul(f"x{j}{c}", "fifth")) for c in "ri")
        if not j:
            return a, b
        return q(minus(mul(a, "w0r"), mul(b, "w0i"))), q(plus(mul(a, "w0i"), mul(b, "w0r")))

    x, y, z, u, v = map(prepared, range(5))
    a, b, c, d = zip(
        *(
            (plus(y[i], v[i]), minus(y[i], v[i]), plus(z[i], u[i]), minus(z[i], u[i]))
            for i in (0, 1)
        ),
        strict=True,
    )

    def center(i, m, n):
        return plus(plus(x[i], q(mul(a[i], m))), q(mul(c[i], n)))

    f = [center(i, "w1r", "w2r") for i in (0, 1)]
    g = [center(i, "w2r", "w1r") for i in (0, 1)]
    p = [plus(q(mul(b[i], "w1i")), q(mul(d[i], "w2i"))) for i in (0, 1)]
    h = [minus(q(mul(b[i], "w2i")), q(mul(d[i], "w1i"))) for i in (0, 1)]
    return [
        *(plus(plus(x[i], a[i]), c[i]) for i in (0, 1)),
        minus(f[0], p[1]),
        plus(f[1], p[0]),
        minus(g[0], h[1]),
        plus(g[1], h[0]),
        plus(g[0], h[1]),
        minus(g[1], h[0]),
        plus(f[0], p[1]),
        minus(f[1], p[0]),
    ]


def corrected(term):
    # Abstract high half of the signed product made out of UMULL plus two
    # sign-mask corrections. The low word needs no correction.
    _, a, b = term
    return plus(("uhi", term), plus(mul(a, ("sign", b)), mul(b, ("sign", a))))


def trace(data, rows, size):
    slots = {12: "ctx", (4 if size == 120 else 0): "buf", (0x34 if size == 120 else 0x28): "group"}
    regs = {}
    work = {80 + 8 * j + 4 * k: f"x{j}{'ri'[k]}" for j in range(5) for k in (0, 1)}
    scaled = {}
    roots = {8 * (size // 5) * j + 4 * k: f"w{j}{'ri'[k]}" for j in range(3) for k in (0, 1)}
    flag = None
    for ins in rows:
        at = f"{ins.address:x}"
        op = ins.mnemonic.removesuffix(".w")
        args = ins.op_str.split(", ")
        dest = args[0]
        if flag is not None and op in ("adds", "subs", "asrs", "lsrs", "rsbs", "movs", "cmp"):
            raise ValueError(f"Unpaired carry at {at}")
        if op in ("ldr", "ldrd", "str", "strd"):
            m = ins.operands[-1].mem
            base = ins.reg_name(m.base)
            p = m.disp
            values = args[:2] if op in ("ldrd", "strd") else args[:1]
            key = base if base in ("sp", "pc") else regs[base]
            for reg in values:
                if key == "pc":
                    target = ((ins.address + 4) & ~3) + p - VIEW
                    need(
                        target in (0x03B660, 0x03C138)
                        and unpack_from("<I", data, target)[0] == prep.COEF,
                        at,
                    )
                    regs[reg] = "fifth"
                elif key == "ctx":
                    need(op == "ldr" and p == 0x108, at)
                    regs[reg] = "table"
                elif key == "table":
                    need(op.startswith("ldr"), at)
                    regs[reg] = roots[p]
                else:
                    need(key in ("sp", "buf"), at)
                    pool = slots if key == "sp" else work
                    if op.startswith("str"):
                        if key == "buf" and p not in scaled:
                            scaled[p] = regs[reg]
                        pool[p] = regs[reg]
                    else:
                        regs[reg] = pool[p]
                p += 4
        elif op in ("mov", "movs"):
            regs[dest] = args[1] if args[1].startswith("#") else regs[args[1]]
        elif op == "smlal":
            a, b, c, d = args
            need((regs[a], regs[b]) == ("#0x40000000", "#0"), at)
            val = mul(regs[c], regs[d])
            regs[a], regs[b] = ("biased-lo", val), ("biased-hi", val)
        elif op == "umull":
            a, b, c, d = args
            val = mul(regs[c], regs[d])
            regs[a], regs[b] = ("lo", val), ("uhi", val)
        elif op in ("mul", "mla"):
            z = mul(regs[args[1]], regs[args[2]])
            regs[dest] = z if op == "mul" else plus(z, regs[args[3]])
        elif op in ("asr", "asrs"):
            a = regs[args[1]]
            need(args[2] == "#0x1f", at)
            if a[0] == "biased-hi":
                need("fifth" in a[1], at)
                a = q(a[1])
            regs[dest] = ("sign", a)
        elif op in ("add", "adds", "sub", "subs"):
            a, b = regs[args[-2]], args[-1]
            if b == "#0x40000000":
                need(op == "adds" and a[0] == "lo", at)
                flag = ("bias", a[1])
                regs[dest] = ("biased-lo", a[1])
            elif a[0] == "lo":
                need(op in ("adds", "subs") and regs[b][0] == "lo", at)
                f = plus if op == "adds" else minus
                flag = (op, a[1], regs[b][1])
                regs[dest] = ("lo", f(a[1], regs[b][1]))
            else:
                regs[dest] = (plus if op.startswith("add") else minus)(a, regs[b])
        elif op in ("adc", "sbc"):
            a = regs[args[1]]
            if args[2] == "#0":
                need(op == "adc" and a[0] == "hi" and flag == ("bias", a[1]), at)
                regs[dest] = ("biased-hi", a[1])
            else:
                b = regs[args[2]]
                kind, lo, hi = flag
                need((kind, op) in (("adds", "adc"), ("subs", "sbc")), at)
                need((a, b) == (corrected(lo), corrected(hi)), at)
                regs[dest] = ("hi", (plus if op == "adc" else minus)(lo, hi))
            flag = None
        elif op in ("lsr", "lsrs"):
            a = regs[args[1]]
            need(args[2] == "#0x1f" and a[0] == "biased-lo", at)
            regs[dest] = ("bit", a[1])
        elif op == "orr":
            a, b = regs[args[1]], regs[args[2]]
            need(args[3] == "lsl #1" and a[0] == "bit" and b == ("biased-hi", a[1]), at)
            regs[dest] = q(a[1])
        elif op == "rsbs":
            need(args[2] == "#0", at)
            regs[dest] = ("sum", ((regs[args[1]], -1),))
        elif op == "cmp":
            need(regs[dest] == "group" and args[1] == "#3", at)
        else:
            raise ValueError(f"Unexpected operation at {at}")
    need(flag is None, "no open carry")
    wanted = expected()
    for j in range(10):
        p = 80 + 4 * j
        need(scaled[p] == q(mul(f"x{j // 2}{'ri'[j % 2]}", "fifth")), f"scaled word {j}")
        need(work[p] == wanted[j], f"output word {j}")


def join(x, tw, order):
    size = len(x)
    n = size // 5
    work = []
    for p in order:
        row = [prep.scale(x[p + n * j]) for j in range(5)]
        rotated = [row[0], *(prep.multiply(a, tw[0]) for a in row[1:])]
        work.extend(r5.radix5(rotated, tw[n], tw[2 * n])[2])
    r3.stage(work, tw)
    for k in range(0, size, 30):
        vals = work[k : k + 30]
        r2.merge(vals, tw, size // 30)
        work[k : k + 30] = vals
    r4.stage(work, 30, size // 120, tw)
    if size == 480:
        r4.stage(work, 120, 1, tw)
    return work


def test(d, size):
    off = 0x5A6C0 if size == 120 else 0x5A708
    tw = factory.roots(d, size)[0]
    need(factory.signature(tw) == factory.CHECKS[size][1], "twiddle sequence")
    perm = d[off : off + size // 5]
    offsets = (0, 4) if size == 120 else (0, 16, 4, 20, 8, 24, 12, 28)
    need(
        list(perm)
        == [i + j + k * (size // 15) for i in range(4) for j in offsets for k in range(3)],
        "layout",
    )
    need(
        sorted(p + size // 5 * m for p in perm for m in range(5)) == list(range(size)),
        "gather census",
    )
    vectors = [
        [(0, 0)] * size,
        [(1 << 20, -(1 << 19))] * size,
        [(1 << 20, 0), (0, 1 << 20), (-(1 << 20), 0), (0, -(1 << 20))] * (size // 4),
        [
            (
                (7919 * n * n + 23 * n + 17) % 2000003 - 1000001,
                (1607 * n * n + 333 * n + 101) % 1999999 - 999999,
            )
            for n in range(size)
        ],
    ]
    vectors[0][17] = (1 << 23, -(1 << 22))
    roots = [exp(-2j * pi * j / size) for j in range(size)]
    for j, x in enumerate(vectors):
        y = join(x, tw, perm)
        ref = [
            sum(complex(*z) * roots[(n * k) % size] for n, z in enumerate(x)) / size
            for k in range(size)
        ]
        distance = stages.distance(y, ref)
        target = {120: (1.36071, 4, 2, 3.81053), 480: (1.62901, 4, 2, 4.96062)}
        need(abs(distance - target[size][j]) < 0.00001, "normalized DFT")
        print(f"R={size} example {j}: largest component difference {distance:.5f}")
        if j == 1:
            need(y[0] == (1048572, -524292), "constant DC")
        if j == 2:
            peak = max(range(size), key=lambda k: abs(complex(*y[k])))
            need(peak == size // 4 and y[peak] == (1048574, 0), "quarter cycle")
        if j == 3:
            delta = stages.distance(join(x, tw, range(size // 5)), ref)
            need(
                abs(delta - {120: 257076.55522, 480: 124206.10565}[size]) < 0.00001,
                "identity control",
            )
            print(f"R={size} mixed with identity order: {delta:.5f}")


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True
    for line in OPS.strip().splitlines():
        anchor, text = line.split(" ", 1)
        pc = int(anchor, 16)
        i = next(cs.disasm(data[pc - VIEW : pc - VIEW + 4], pc, count=1))
        need(f"{i.mnemonic} {i.op_str}" == text, line)
    for module in (prep, r5, r3, r2, r4):
        module.verify(data)
    # Recheck the comparison column's negative control with generated
    # rotations rather than the earlier ideal-angle approximation.
    tw, _ = factory.roots(data, 240)
    need(factory.signature(tw) == factory.CHECKS[240][1], "240-pair table")
    mixed = dict(stages.vectors())["mixed"]
    error = stages.distance(stages.joined(mixed, range(48), tw), stages.dft(mixed))
    need(abs(error - 169350.66135) < 0.00001, "240-pair control")
    print(f"R=240 mixed with identity order: {error:.5f}")
    for size, spans in (
        (120, ((0x2656, 0x265A), (0x265E, 0x2952), (0x295C, 0x2B7C))),
        (480, ((0x312E, 0x3132), (0x3136, 0x3428), (0x3434, 0x3670))),
    ):
        rows = []
        for a, b in spans:
            pc = 0x200000 + a
            block = list(cs.disasm(data[pc - VIEW : pc - VIEW + (b - a)], pc))
            need(sum(i.size for i in block) == b - a, "complete arithmetic block")
            rows.extend(block)
        trace(data, rows, size)
        print(f"R={size}: {len(rows)} arithmetic witnesses, all ten component expressions")
        test(data, size)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
