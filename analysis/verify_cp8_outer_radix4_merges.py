#!/usr/bin/env python3
"""Check all three outer CP8 radix-4 merges by matching local expression trees."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path

import verify_cp8_r240_twiddle_replay as factory
import verify_cp8_radix4_final_combination as r4
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x00200B80 - 0x039888
# size, count, twiddle step in pairs, first instruction, other-sign stores,
# loop increment, arithmetic body, last branch, initial work/rotation registers.
BLOCKS = (
    (120, 30, 1, 0x2E9C, 0x2ED0, 0x2EEC, 0x2F02, 0x3082, "ip", "r8", 0x20, 0x24),
    (480, 30, 4, 0x3974, 0x39A8, 0x39C4, 0x39DA, 0x3B5C, "r8", "sb", 0x2C, 0x30),
    (480, 120, 1, 0x3B5E, 0x3B8C, 0x3BA8, 0x3BBE, 0x3D40, "r8", "sb", 0x24, 0x2C),
)
OPS = """
002025b8 sub.w r7, r2, #0x50
002025c6 str r7, [sp, #4]
002025dc ldr r3, [sp, #0x7c]
002025de cmp r3, #4
002025e0 beq.w #0x202e9c
002025e4 ldr r3, [sp, #4]
002025e6 adds r3, #0x28
002025e8 str r3, [sp, #4]
00202e8a ldr r3, [sp, #0x7c]
00202e8c adds r3, #1
00202e8e str r3, [sp, #0x7c]
00202e90 movs r3, #0
00202e92 str r3, [sp, #0x78]
00202e94 ldr r3, [sp, #0x7c]
00202e96 cmp r3, #4
00202e98 bne.w #0x2025e4
00202e9c mvn r0, #0xf
00202ea0 mvn r4, #0xb
00202ea4 ldr r3, [sp, #0xc]
00202ea6 ldr r2, [sp, #4]
00202ea8 ldr.w r3, [r3, #0x108]
00202eac sub.w ip, r2, #0x340
00202eb0 sub.w r2, r2, #0x250
00202eb4 add.w r1, r3, #0x18
00202eb8 add.w r8, r3, #8
00202ebc str r2, [sp, #0x28]
00202ebe subs r2, r0, r3
00202ec0 subs r3, r4, r3
00202ec2 str r1, [sp, #8]
00202ec4 str r2, [sp, #0x20]
00202ec6 str r3, [sp, #0x24]
00202ec8 b #0x202f02
00202eec ldr r3, [sp, #8]
00202eee add.w ip, ip, #8
00202ef2 adds r3, #0x18
00202ef4 str r3, [sp, #8]
00202ef6 ldr r3, [sp, #0x28]
00202ef8 add.w r8, r8, #8
00202efc cmp r3, ip
00202efe beq.w #0x2025e4
00203082 b #0x202eec
00203088 sub.w r3, r2, #0x50
0020308c str r3, [sp]
00203096 strd r3, r3, [sp, #0x78]
0020309a str r3, [sp, #0x74]
002030ac ldr r3, [sp, #0x78]
002030ae cmp r3, #4
002030b0 beq.w #0x203974
002030b4 ldr r3, [sp, #0x7c]
002030b6 cmp r3, #4
002030b8 beq.w #0x203b5e
002030bc ldr r3, [sp]
002030be adds r3, #0x28
002030c0 str r3, [sp]
00203962 ldr r3, [sp, #0x78]
00203964 adds r3, #1
00203966 str r3, [sp, #0x78]
00203968 movs r3, #0
0020396a str r3, [sp, #0x74]
0020396c ldr r3, [sp, #0x78]
0020396e cmp r3, #4
00203970 bne.w #0x2030b4
00203974 mvn r0, #0x3f
00203978 mvn r4, #0x3b
0020397c ldr r3, [sp, #0xc]
0020397e ldr r2, [sp]
00203980 ldr.w r3, [r3, #0x108]
00203984 sub.w r8, r2, #0x340
00203988 sub.w r2, r2, #0x250
0020398c add.w r1, r3, #0x60
00203990 add.w sb, r3, #0x20
00203994 str r2, [sp, #0x24]
00203996 subs r2, r0, r3
00203998 subs r3, r4, r3
0020399a str r1, [sp, #8]
0020399c str r2, [sp, #0x2c]
0020399e str r3, [sp, #0x30]
002039a0 b #0x2039da
002039c4 ldr r3, [sp, #8]
002039c6 add.w r8, r8, #8
002039ca adds r3, #0x60
002039cc str r3, [sp, #8]
002039ce ldr r3, [sp, #0x24]
002039d0 add.w sb, sb, #0x20
002039d4 cmp r8, r3
002039d6 beq.w #0x203d42
00203b5c b #0x2039c4
00203b5e mvn r0, #0xf
00203b62 mvn r4, #0xb
00203b66 ldr r3, [sp, #0xc]
00203b68 ldr r2, [sp]
00203b6a ldr.w r3, [r3, #0x108]
00203b6e sub.w r8, r2, #0xe80
00203b72 sub.w r2, r2, #0xac0
00203b76 add.w r1, r3, #0x18
00203b7a add.w sb, r3, #8
00203b7e str r2, [sp, #0x30]
00203b80 subs r2, r0, r3
00203b82 subs r3, r4, r3
00203b84 str r1, [sp, #8]
00203b86 str r2, [sp, #0x24]
00203b88 str r3, [sp, #0x2c]
00203b8a b #0x203bbe
00203ba8 ldr r3, [sp, #8]
00203baa add.w r8, r8, #8
00203bae adds r3, #0x18
00203bb0 str r3, [sp, #8]
00203bb2 ldr r3, [sp, #0x30]
00203bb4 add.w sb, sb, #8
00203bb8 cmp r8, r3
00203bba beq.w #0x2030bc
00203d40 b #0x203ba8
00203d42 ldr r3, [sp, #0x7c]
00203d44 adds r3, #1
00203d46 str r3, [sp, #0x7c]
00203d48 movs r3, #0
00203d4a str r3, [sp, #0x78]
00203d4c b.w #0x2030b4
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def plus(a, b):
    return ("+", *sorted((a, b), key=repr))


def minus(a, b):
    return ("-", a, b)


def product(a, b):
    return ("*", *sorted((a, b), key=repr))


def expect(swapped):
    # No association changes: only commute the operands of a single add or multiply.
    def lane(j):
        a, b = (("asr2", f"x{j}{c}") for c in "ri")
        if j == 0:
            return a, b
        p, q = f"w{j}r", f"w{j}i"
        return (
            ("q31", minus(product(a, p), product(b, q))),
            ("q31", plus(product(a, q), product(b, p))),
        )

    (a, b), (c, d), (e, f), (g, h) = map(lane, range(4))
    p, q, r, s = plus(a, e), plus(b, f), minus(a, e), minus(b, f)
    u, v, w, z = plus(c, g), plus(d, h), minus(c, g), minus(d, h)
    y1, y3 = (plus(r, z), minus(s, w)), (minus(r, z), plus(s, w))
    if swapped:
        y1, y3 = y3, y1
    return (plus(p, u), plus(q, v), *y1, minus(p, u), minus(q, v), *y3)


def expressions(insns, n, stride, base, tw, re_slot, im_slot, swapped):
    # A symbolic dependency check for these particular arithmetic blocks.
    # No concrete CPU state, firmware calls, or instructions outside the blocks.
    word = 8 * stride
    slots = {8: "triple", 12: "context", re_slot: "double-r", im_slot: "double-i"}
    regs = {tw: "single"}
    out = {8 * j * n + 4 * c - 8: f"x{j}{'ri'[c]}" for j in range(4) for c in range(2)}
    indices = sorted(out)
    shifted = {}
    flag = None
    flag_write = {"asrs", "lsrs", "adds", "subs", "cmp"}
    for ins in insns:
        op = ins.mnemonic.removesuffix(".w")
        if flag is not None and op in flag_write:
            raise ValueError(f"Unpaired carry or borrow at {ins.address:#x}")
        args = ins.op_str.split(", ")
        dest = args[0]
        if op in ("ldr", "ldrd", "str"):
            m = ins.operands[-1].mem
            name = ins.reg_name(m.base)
            p = m.disp
            if name == "sp":
                if op == "str":
                    slots[p] = regs[dest]
                else:
                    regs[dest] = slots[p]
                    if op == "ldrd":
                        regs[args[1]] = slots[p + 4]
            elif name == base:
                if op == "str":
                    value = regs[dest]
                    if p not in shifted:
                        shifted[p] = value
                    out[p] = value
                else:
                    regs[dest] = out[p]
            else:
                need(op == "ldr", "only read coefficients and sign")
                key = regs[name]
                if key == "context":
                    need(p == 4, "state flag")
                    regs[dest] = "flag"
                elif key in ("single", "triple"):
                    j = 1 if key == "single" else 3
                    need(p in (-j * word, 4 - j * word), "twiddle component")
                    regs[dest] = f"w{j}" + ("r" if p == -j * word else "i")
                else:
                    need(
                        key in ("double-r", "double-i")
                        and ins.reg_name(m.index) == tw
                        and ins.op_str.endswith(", lsl #1]"),
                        "doubled index",
                    )
                    regs[dest] = "w2" + key[-1]
        elif op == "mov":
            regs[dest] = regs[args[1]]
        elif op == "cmp":
            need(regs[dest] == "flag" and args[1] == "#0", "zero flag test")
        elif op in ("asr", "asrs"):
            need(args[2] == "#2", "quarter scale")
            regs[dest] = ("asr2", regs[args[1]])
        elif op in ("smull", "smlal"):
            a, b, c, d = args
            term = product(regs[c], regs[d])
            if op == "smlal":
                need(regs[a][0] == "lo" and regs[b] == ("hi", regs[a][1]), "MAC pair")
                term = plus(regs[a][1], term)
            regs[a], regs[b] = ("lo", term), ("hi", term)
        elif op in ("adds", "subs", "add", "sub"):
            a, b = regs[args[-2]], args[-1]
            if b == "#0x40000000":
                need(op == "adds" and a[0] == "lo", "combined bias")
                flag = ("bias", a[1])
                regs[dest] = ("biased-lo", a[1])
            elif a[0] == "lo":
                need(op == "subs" and regs[b][0] == "lo", "low subtraction")
                flag = ("borrow", a[1], regs[b][1])
                regs[dest] = ("lo", minus(a[1], regs[b][1]))
            else:
                regs[dest] = (plus if op.startswith("add") else minus)(a, regs[b])
        elif op == "sbc":
            a, b = (regs[r] for r in args[1:])
            need(a[0] == b[0] == "hi" and flag == ("borrow", a[1], b[1]), "high subtraction")
            regs[dest] = ("hi", minus(a[1], b[1]))
            flag = None
        elif op == "adc":
            a = regs[args[1]]
            need(args[2] == "#0" and a[0] == "hi" and flag == ("bias", a[1]), "bias carry")
            regs[dest] = ("biased-hi", a[1])
            flag = None
        elif op in ("lsr", "lsrs"):
            a = regs[args[1]]
            need(args[2] == "#0x1f" and a[0] == "biased-lo", "low bit 31")
            regs[dest] = ("bit", a[1])
        elif op == "orr":
            a, b = regs[args[1]], regs[args[2]]
            need(args[3] == "lsl #1" and a[0] == "bit" and b == ("biased-hi", a[1]), "Q31 high")
            regs[dest] = ("q31", a[1])
        else:
            raise ValueError(f"Unexpected arithmetic at {ins.address:#x}")
    need(flag is None, "no unresolved carry or borrow")
    need(
        shifted == {k: ("asr2", f"x{j // 2}{'ri'[j % 2]}") for j, k in enumerate(indices)},
        "temporary stores",
    )
    need(tuple(out[k] for k in indices) == expect(swapped), "all eight final expressions")


def stage(work, n, stride, tw):
    for base in range(0, len(work), 4 * n):
        for k in range(n):
            pos = [base + k + j * n for j in range(4)]
            w = [tw[k * j * stride] for j in (1, 2, 3)]
            y = r4.butterfly([work[p] for p in pos], w, 0)
            for p, pair in zip(pos, y, strict=True):
                work[p] = pair


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def segment(a, b):
        off = a + 0x200000
        block = list(md.disasm(data[off - VIEW : off - VIEW + b - a], off))
        need(sum(i.size for i in block) == b - a, "whole instructions")
        return block

    for line in OPS.strip().splitlines():
        anchor, text = line.split(" ", 1)
        pc = int(anchor, 16)
        i = next(md.disasm(data[pc - VIEW : pc - VIEW + 4], pc, count=1))
        need(f"{i.mnemonic} {i.op_str}" == text, line)
    for size, n, stride, init, alt, step, first, last, *slots in BLOCKS:
        block = segment(first, last)
        branches = [j for j, i in enumerate(block) if i.mnemonic.startswith("b")]
        need(len(branches) == 1, "one sign branch")
        j = branches[0]
        need(
            block[j].mnemonic == "bne.w" and block[j].op_str == f"#0x{alt + 0x200000:x}",
            "alternate stores",
        )
        expressions(block[:j] + block[j + 1 :], n, stride, *slots, False)
        expressions(block[:j] + segment(alt, step), n, stride, *slots, True)
        seen = []
        for g in range(size // (4 * n)):
            # The saved work pointer starts 80 B before B; each next gather adds 40.
            p = -80 + 40 * ((g + 1) * 4 * n // 5 - 1)
            cur = p - (0x340 if n == 30 else 0xE80)
            end = p - (0x250 if n == 30 else 0xAC0)
            need(end - cur == 8 * n, "merge extent")
            for k, ptr in enumerate(range(cur, end, 8)):
                seen.extend(ptr - 8 + 8 * j * n for j in range(4))
                need(3 * stride * k < size, "rotation index")
        need(sorted(seen) == list(range(0, 8 * size, 8)), "all output pairs")
        tw, _ = factory.roots(data, size)
        need(factory.signature(tw) == factory.CHECKS[size][1], "reconstructed table")
        inp = [((k * k + 6) % 79 - 52, (5 * k + 10) % 29 - 18) for k in range(size)]
        out = inp.copy()
        stage(out, n, stride, tw)
        print(f"R={size}, L={n}, step={stride}: all eight expression trees match both signs")
        expected = {
            (120, 30): ((-18, -2), (6, 3), (-8, -2), (-24, -5)),
            (480, 30): ((-18, -2), (6, 3), (-8, -2), (-9, 0)),
            (480, 120): ((-30, -9), (-6, 9), (-14, 5), (-28, -1)),
        }
        need((out[0], out[n - 1], out[2 * n], out[-1]) == expected[size, n], "host vectors")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
