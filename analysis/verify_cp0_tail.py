#!/usr/bin/env python3
"""Verify the known image's CP0 tail, offline; nothing in it is executed."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from re import fullmatch
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone import CS_GRP_INT, CS_GRP_JUMP, CS_GRP_RET
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT, CP, XIP = 0x01DCA8, 0x00200B80, 0x0C018000
TAIL = (0x026806, 0x02B1D8)
# Each row: (CP root, XIP veneer, corresponding caller).
ENTRIES = (
    (0x002096E8, 0x0C1B58E0, 0x0C100350),
    (0x002097E0, 0x0C1B59D0, 0x0C100482),
    (0x00209838, 0x0C1B5BF0, 0x0C100500),
    (0x002098F0, 0x0C1B5770, 0x0C100530),
    (0x00209A90, 0x0C1B5F30, 0x0C100E18),
    (0x00209AAC, 0x0C1B6180, 0x0C100E70),
    (0x00209AC8, 0x0C1B6300, 0x0C100F34),
    (0x00209C40, 0x0C1B63E0, 0x0C0E114A),
    (0x0020D49C, 0x0C1B59F0, 0x0C0E120C),
    (0x0020DE44, 0x0C1B5CB0, 0x0C0E11CE),
)
WALK_ROOTS = tuple(a for a, _, _ in ENTRIES)
FATAL_CALLS = (
    0x002098D2, 0x002098DA, 0x0020994A, 0x00209A7C, 0x00209A82,
    0x0020BC90, 0x0020BC98, 0x0020C74A, 0x0020C752, 0x0020C75A,
    0x0020CC86, 0x0020CC8E, 0x0020CC96,
)

# Each row: (start, end, optional NOP address, (file offset, PC load VA, literal word)...).
ISLANDS = (
    (0x026806, 0x026810, 0x002096de, (
        (0x026808, 0x00209688, 0x00209461),
        (0x02680c, 0x002096d2, 0x2c1ba96c),
    )),
    (0x026a06, 0x026a18, 0x002098de, (
        (0x026a08, 0x002098cc, 0x2c1b6ba0),
        (0x026a0c, 0x002098ce, 0x2c1bfaa4),
        (0x026a10, 0x002098d6, 0x2c1c563c),
        (0x026a14, 0x002098d8, 0x2c1bfad8),
    )),
    (0x026a76, 0x026a80, 0x0020994e, (
        (0x026a78, 0x00209946, 0x2c1b6b80),
        (0x026a7c, 0x00209948, 0x2c1bfafc),
    )),
    (0x026ac6, 0x026ac8, 0x0020999e, (
    )),
    (0x026bae, 0x026bb8, 0x00209a86, (
        (0x026bb0, 0x00209a7a, 0x2c1bfa78),
        (0x026bb4, 0x00209a80, 0x2c1bfa90),
    )),
    (0x026bca, 0x026bd4, 0x00209aa2, (
        (0x026bcc, 0x00209a92, 0x200c8130),
        (0x026bd0, 0x00209a9c, 0x200c8100),
    )),
    (0x026bea, 0x026bf0, 0x00209ac2, (
        (0x026bec, 0x00209ab8, 0x200c8130),
    )),
    (0x026c06, 0x026c0c, 0x00209ade, (
        (0x026c08, 0x00209ad4, 0x200c8100),
    )),
    (0x026d66, 0x026d68, 0x00209c3e, (
    )),
    (0x02710c, 0x027110, None, (
        (0x02710c, 0x00209fba, 0xffff8000),
    )),
    (0x0274b4, 0x0274bc, None, (
        (0x0274b4, 0x0020a014, 0x2001eb70),
        (0x0274b8, 0x0020a03c, 0x2001eb68),
    )),
    (0x027b0c, 0x027b14, None, (
        (0x027b0c, 0x0020a672, 0x2001eb70),
        (0x027b10, 0x0020a698, 0x2001eb68),
    )),
    (0x027e86, 0x027e8c, 0x0020ad5e, (
        (0x027e88, 0x0020aa00, 0x2001eb68),
    )),
    (0x02817e, 0x028188, 0x0020b056, (
        (0x028180, 0x0020adfc, 0xffff8000),
        (0x028184, 0x0020aee2, 0xffff0000),
    )),
    (0x0284cc, 0x0284d4, None, (
        (0x0284cc, 0x0020b0c4, 0x2001e5e4),
        (0x0284d0, 0x0020b38e, 0xffff8000),
    )),
    (0x02862a, 0x028634, 0x0020b502, (
        (0x02862c, 0x0020b3e2, 0x2001e6bc),
        (0x028630, 0x0020b402, 0xffff0000),
    )),
    (0x028744, 0x028748, None, (
        (0x028744, 0x0020b54a, 0x1fff8000),
    )),
    (0x028c7c, 0x028c84, None, (
        (0x028c7c, 0x0020b826, 0x1fff8000),
        (0x028c80, 0x0020b952, 0x7fee0000),
    )),
    (0x028dc4, 0x028dd0, None, (
        (0x028dc4, 0x0020bc8c, 0x2c1c565c),
        (0x028dc8, 0x0020bc8e, 0x2c1bfb3c),
        (0x028dcc, 0x0020bc96, 0x2c1bfb20),
    )),
    (0x028ee8, 0x028eec, None, (
        (0x028ee8, 0x0020bce2, 0x2001e600),
    )),
    (0x0296a2, 0x0296a8, 0x0020c57a, (
        (0x0296a4, 0x0020c26a, 0x02220000),
    )),
    (0x029886, 0x0298a0, 0x0020c75e, (
        (0x029888, 0x0020c640, 0xffff0000),
        (0x02988c, 0x0020c68a, 0xffffc000),
        (0x029890, 0x0020c746, 0x2c1c565c),
        (0x029894, 0x0020c748, 0x2c1bfb3c),
        (0x029898, 0x0020c750, 0x2c1bfb20),
        (0x02989c, 0x0020c758, 0x2c1bfb5c),
    )),
    (0x029dc2, 0x029ddc, 0x0020cc9a, (
        (0x029dc4, 0x0020cc82, 0x2c1c565c),
        (0x029dc8, 0x0020cc84, 0x2c1bfb3c),
        (0x029dcc, 0x0020cc8c, 0x2c1bfb5c),
        (0x029dd0, 0x0020cc94, 0x2c1bfb20),
        (0x029dd4, 0x0020c87e, 0x2001e934),
        (0x029dd8, 0x0020c888, 0xffff0000),
    )),
    (0x02a0be, 0x02a0c4, 0x0020cf96, (
        (0x02a0c0, 0x0020ce32, 0x2001e5ec),
    )),
    (0x02a448, 0x02a45c, None, (
        (0x02a448, 0x0020cfa0, 0x2001e978),
        (0x02a44c, 0x0020cfcc, 0x200dea9c),
        (0x02a450, 0x0020d0ce, 0x2001e914),
        (0x02a454, 0x0020d0dc, 0x2001e924),
        (0x02a458, 0x0020d306, 0x2001e678),
    )),
    (0x02a5c2, 0x02a5c4, 0x0020d49a, (
    )),
    (0x02aab4, 0x02aac8, None, (
        (0x02aab4, 0x0020d71e, 0x2001e6b4),
        (0x02aab8, 0x0020d78e, 0x2001ea68),
        (0x02aabc, 0x0020d574, 0x7fff0000),
        (0x02aac0, 0x0020d570, 0x06660000),
        (0x02aac4, 0x0020d578, 0xffff0000),
    )),
    (0x02af66, 0x02af6c, 0x0020de3e, (
        (0x02af68, 0x0020dca0, 0x2001e68c),
    )),
    (0x02b1c4, 0x02b1d8, None, (
        (0x02b1c4, 0x0020de9c, 0x7fff0000),
        (0x02b1c8, 0x0020deac, 0x2001e6c4),
        (0x02b1cc, 0x0020deb6, 0x2001e7ec),
        (0x02b1d0, 0x0020e00e, 0x2001e7dc),
        (0x02b1d4, 0x0020e010, 0x2001e904),
    )),
)


def need(value, what):
    if not value:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def off(a):
        if CP <= a < CP + 0x2B3B8 - TEXT:
            return TEXT + a - CP
        if 0x002B0200 <= a < 0x002B96F8:
            return 0x20B0 + a - 0x002B0200
        if 0x0035C000 <= a < 0x0035C000 + (0x1D0C8 - 0x19B88):
            return 0x19B88 + a - 0x0035C000
        if XIP <= a < XIP + len(image):
            return a - XIP
        raise ValueError(f"Unmapped address {a:#x}")

    def ins(a, m=None, args=None):
        f = off(a)
        i = next(md.disasm(image[f:f + 4], a, count=1), None)
        need(i is not None, f"Thumb instruction at {a:#x}")
        if m is not None:
            need(i.mnemonic.split(".")[0] == m, f"{a:#x} {m}")
        if args is not None:
            need(i.op_str == args, f"{a:#x} operands: {args}")
        return i

    def imm(a, m, value):
        op = ins(a, m).operands[-1]
        need(op.type == ARM_OP_IMM and op.imm == value, f"{a:#x} target/immediate {value:#x}")

    def word(f):
        return unpack_from("<I", image, f)[0]

    def literal(a, value, f=None):
        op = ins(a, "ldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"{a:#x} PC-relative LDR")
        p = off((a & ~3) + 4 + op.mem.disp)
        need(word(p) == value and (f is None or f == p), f"{a:#x} literal {value:#x}")

    table = unpack_from("<52I", image, 0x1C1414)
    need((table[26], table[39]) == (0x2C035CA8, 0x2C0433B8), "CP text overlay 0")
    for a, v, call in ENTRIES:
        need(TAIL[0] <= off(a) < TAIL[1], f"{a:#x} lies in tail")
        imm(call, "b" if call in (0x0C0E120C, 0x0C0E11CE) else "bl", v)
        ins(v, "push", "{r0}")
        literal(v + 2, a | 1, off(v + 12))
        ins(v + 4, "mov", "ip, r0")
        ins(v + 6, "pop", "{r0}")
        ins(v + 8, "bx", "ip")

    # Four frame-resize roots and their buffer/callback mechanics.
    imm(0x002096F2, "movs", 0x48)
    ins(0x0020976A, "str", "sb, [r4, #0x40]")
    ins(0x002097AE, "str", "sl, [r4, #0x44]")
    imm(0x00209866, "bl", 0x002099B4)
    imm(0x0020989A, "bl", 0x002099B4)
    imm(0x0020990A, "bl", 0x002099B4)
    imm(0x0020993A, "bl", 0x002099B4)
    ins(0x002098B8, "blx", "r3")
    ins(0x0020991C, "blx", "r3")
    for addr, value in ((0x00209A30, 1), (0x00209A3C, 0), (0x00209A70, 2)):
        imm(addr, "movs", value)
    for a, name in ((0x2C1B6BA0, b"frame_resize_process_capture"),
                    (0x2C1B6B80, b"frame_resize_process_playback")):
        p = a - 0x2C018000
        need(image[p:p + len(name) + 1] == name + b"\0", "resize function diagnostic")

    # CVSD encoder/decoder wrappers target different ROM veneers and state.
    imm(0x00209A94, "bl", 0x0035C068)
    imm(0x00209A9E, "b", 0x0035C070)
    imm(0x00209ABE, "b", 0x0035C078)
    imm(0x00209ADA, "b", 0x0035C080)
    for a, value in zip(range(0x0035C068, 0x0035C088, 8),
                        (0x000336F1, 0x00033711, 0x00033731, 0x00033C51)):
        literal(a, value)

    # EQ or external decoder internals are not inferred from these call edges.
    for a, v in ((0x0C100910, 0x0C0E1130), (0x0C100E1E, 0x0C0E1130),
                 (0x0C100C96, 0x0C0E11B8), (0x0C100F3E, 0x0C0E11B8),
                 (0x0C100D0C, 0x0C0E11F8), (0x0C100F18, 0x0C0E11F8),
                 (0x0C0E11E4, 0x0C1B5CB0), (0x0C0E1228, 0x0C1B59F0)):
        imm(a, "bl", v)
    for a in (0x0C0E113C, 0x0C0E11BE, 0x0C0E11FE):
        imm(a, "cmp", 8000)
    for a, n in ((0x0C0E11D2, 60), (0x0C0E1218, 60), (0x0C0E11EE, 120),
                 (0x0C0E1232, 120), (0x0020DEAE, 120), (0x0020E00C, 8)):
        imm(a, "movs", n)
    imm(0x00209C44, "add", 0x708)
    ins(0x0020D4C0, "ldrh", "r2, [r0, #0x6f0]")
    ins(0x0020D4C8, "adds", "r2, #1")
    ins(0x0020D4D8, "strh", "r2, [r0, #0x6f0]")
    ins(0x0020DE6E, "ldrsh", "r3, [r0, #0x6f0]")
    ins(0x0020DE88, "strh", "r4, [r0, #0x6f0]")
    ins(0x0020DEDE, "smulbb", "r3, r3, sl")
    ins(0x0020DEEE, "smulbb", "ip, ip, sl")
    ins(0x0020DF06, "asrs", "r3, r3, #0x10")

    for a, b, count in ((0x50544, 0x5066C, 120), (0x5065C, 0x50784, 8)):
        decay = unpack_from(f"<{count}h", image, a)
        attack = unpack_from(f"<{count}h", image, b)
        need(all(x > y for x, y in zip(decay, decay[1:])), "falling Q15 window")
        need(all(x < y for x, y in zip(attack, attack[1:])), "rising Q15 window")
        need({x + y for x, y in zip(decay, attack)} == ({32767, 32768} if count == 120 else {32768}),
             "complementary Q15 windows")

    # The fatal helper saves registers then calls an inner diagnostic. Model
    # every call in the inner body as returning, so only explicit control
    # flow can explain why it never falls through to the CP caller.
    for a in FATAL_CALLS:
        imm(a, "bl", 0x002B4A48)
    imm(0x002B4A96, "bl", 0x002B547C)
    todo, seen, loops = [(0x002B547C, 0)], set(), set()
    while todo:
        a, it = todo.pop()
        if (a, it) in seen:
            continue
        seen.add((a, it))
        need(0x002B547C <= a < 0x002B567C, f"fatal CFG address {a:#x}")
        i = ins(a)
        m = i.mnemonic.split(".")[0]
        nxt, next_it = a + i.size, max(0, it - 1)
        if fullmatch(r"it[te]{0,3}", m):
            todo.append((nxt, len(m) - 1))
        elif m in ("bl", "blx"):
            todo.append((nxt, next_it))
        elif m in ("cbz", "cbnz") or i.group(CS_GRP_JUMP):
            dest = i.operands[-1]
            need(dest.type == ARM_OP_IMM, f"fatal CFG indirect jump {a:#x}")
            if dest.imm == a and m == "b" and not it:
                loops.add(a)
            else:
                todo.append((dest.imm, 0))
            if it or m != "b":
                todo.append((nxt, next_it))
        else:
            need(not i.group(CS_GRP_RET) and not i.group(CS_GRP_INT)
                 and ARM_REG_PC not in i.regs_access()[1], f"fatal CFG exit {a:#x}")
            todo.append((nxt, next_it))
    need(loops == {0x002B55C8} and len(seen) == 184, "unique terminal self-loop")

    prev, words, nops = TAIL[0], 0, 0
    for start, end, pad, refs in ISLANDS:
        need(prev <= start < end <= TAIL[1], "ordered disjoint file islands")
        p = start
        if pad is not None:
            need(off(pad) == p and p % 4 == 2, "NOP word alignment")
            ins(pad, "nop")
            p += 2
            nops += 1
        for f, source, value in refs:
            need(p == f and f % 4 == 0, "contiguous aligned literal words")
            literal(source, value, f)
            p += 4
            words += 1
        need(p == end, "island ends at last covered byte")
        prev = end
    need((words, nops, len(ISLANDS)) == (63, 18, 29), "island totals")
    return words, nops


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        words, nops = verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
    print(f"OK: {len(ENTRIES)} CP0 tail roots, {len(FATAL_CALLS)} fatal callsites, "
          f"{words} referenced literal words and {nops} alignment NOPs")
