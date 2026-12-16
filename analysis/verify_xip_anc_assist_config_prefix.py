#!/usr/bin/env python3
"""Verify selected AncAssistConfig control words and their ordinary MCU consumers."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FILE, VA = 0x241C50, 0x200CBCCC
PROMOTED = ((0x14, 0x40), (0x4C, 0x50), (0x54, 0x5C), (0x60, 0x64), (0x68, 0x74))
SETUP = {
    # First-table method words, already mapped as part of the registration.
    0x20589C: (0x0C0F6F61, {0x14: 1, 0x18: 1, 0x28: 1}),
    0x2058C8: (0x0C0F727D, {0x4C: 1}),
    0x2058F4: (0x0C0F7AE1, {0x5C: 1}),
    0x205920: (0x0C0F7BAD, {0x20: 1}),
    0x20592C: (0x0C0F7C05, {0x2C: 1}),
    0x205978: (0x0C0F7CF9, {0x40: 1}),
    0x2059A4: (0x0C0F7D71, {0x30: 1}),
    0x2059D0: (0x0C0F7DBD, {0x2C: 1}),
}
OPS = """
0c0f55e6 blx r3
0c0f6f62 bl #0xc0e25b4
0c0f6f66 movw r3, #0x5ec
0c0f6f6a cmp r0, r3
0c0f6f6e movs r2, #0
0c0f6f70 movs r1, #1
0c0f6f76 strd r2, r2, [r3, #0x1c]
0c0f6f7a strd r2, r2, [r3, #0x2c]
0c0f6f7e strd r2, r2, [r3, #0x40]
0c0f6f82 strd r2, r2, [r3, #0x48]
0c0f6f86 strd r2, r2, [r3, #0x58]
0c0f6f8a strd r2, r2, [r3, #0x38]
0c0f6f8e strd r1, r1, [r3, #0x14]
0c0f6f92 str r2, [r3, #0x24]
0c0f6f94 str r2, [r3, #0x54]
0c0f6f96 str r2, [r3, #0x34]
0c0f6f9a str r2, [r3, #0x6c]
0c0f6f9e str r1, [r3, #0x28]
0c0f70ea bl #0xc0e25b4
0c0f70ee movw r3, #0x5ec
0c0f727e bl #0xc0f70e8
0c0f7282 movs r2, #1
0c0f7288 str r2, [r3, #0x4c]
0c0f7ae2 bl #0xc0f70e8
0c0f7ae6 movs r3, #1
0c0f7ae8 str r3, [r0, #0x5c]
0c0f7bae bl #0xc0f70e8
0c0f7bb2 movs r3, #1
0c0f7bb4 str r3, [r0, #0x20]
0c0f7c06 bl #0xc0f70e8
0c0f7c0a movs r1, #1
0c0f7c10 str r1, [r3, #0x2c]
0c0f7cfa bl #0xc0f70e8
0c0f7cfe movs r2, #1
0c0f7d02 str r2, [r3, #0x40]
0c0f7d72 bl #0xc0f70e8
0c0f7d76 movs r2, #1
0c0f7d7a str r2, [r3, #0x30]
0c0f7dbe bl #0xc0f70e8
0c0f7dc2 movs r2, #1
0c0f7dc8 str r2, [r3, #0x2c]
0c0f5826 bl #0xc0f55c4
0c0f582c bl #0xc0f7110
0c0f5848 str.w r3, [sb]
0c0f5904 ldr r3, [r3]
0c0f5906 str.w r3, [sb]
0c0f7112 ldr r0, [r3, #0x4c]
0c0f7114 cmp r0, #1
0c0f7116 beq #0xc0f7130
0c0f7118 ldr r0, [r3, #0x58]
0c0f711a cmp r0, #1
0c0f711c beq #0xc0f7130
0c0f711e ldr r0, [r3, #0x30]
0c0f7120 cmp r0, #1
0c0f7122 beq #0xc0f7130
0c0f7124 ldr r0, [r3, #0x68]
0c0f7126 sub.w r0, r0, #1
0c0f712a clz r0, r0
0c0f712e lsrs r0, r0, #5
0c0f7130 bx lr
0c1b49e4 str.w sb, [r0, #0x5f8]
0c1b49f4 str.w sl, [r0, #0x5f4]
0c1b4c3c movw r2, #0x5ec
0c1b4c4a bl #0xc1b5710
0c1b4c54 bl #0xc0e2064
0c0e2066 ldr r4, [r0, #0x30]
0c0e2068 cmp r4, #0
0c0e206a beq #0xc0e20d6
0c0e206c movs r1, #1
0c0e2078 str r1, [r0, #0x20]
0c0e207a ldr r1, [r0, #0x24]
0c0e207c cmp r1, #0
0c0e207e ldr r1, [r0, #0x28]
0c0e2084 cbz r1, #0xc0e208a
0c0e2086 movs r3, #1
0c0e2088 mov r1, r3
0c0e208a ldr r5, [r0, #0x54]
0c0e2092 cbz r4, #0xc0e2098
0c0e2094 movs r2, #1
0c0e2096 mov r3, r2
0c0e2098 ldr r4, [r0, #0x2c]
0c0e209a cbz r4, #0xc0e20a2
0c0e209c ldr.w r4, [r0, #0x260]
0c0e20a0 cbnz r4, #0xc0e20f0
0c0e20a2 ldr r4, [r0, #0x6c]
0c0e20a6 ldr r4, [r0, #0x60]
0c0e20ae ldr r4, [r0, #0x34]
0c0e20b4 cbz r4, #0xc0e20ba
0c0e20b6 movs r2, #1
0c0e20b8 mov r3, r2
0c0e20ba ldr r4, [r0, #0x38]
0c0e20bc cbz r4, #0xc0e20c2
0c0e20be movs r3, #1
0c0e20c0 mov r4, r3
0c0e20c2 str.w r4, [r0, #0x70c]
0c0e20c6 str.w r3, [r0, #0x700]
0c0e20ca str.w r2, [r0, #0x704]
0c0e20ce str.w r1, [r0, #0x708]
0c0e20d6 ldrd r3, r2, [r0, #0x14]
0c0e20da ldr r1, [r0, #0x20]
0c0e20f0 movs r1, #1
0c0e20f2 mov r2, r1
0c0e20f4 mov r3, r1
0c0e21d2 ldr r2, [r0, #0x14]
0c0e21d4 ldr r3, [r1, #0x14]
0c0e21dc beq #0xc0e21ec
0c0e21de add.w ip, r0, #0x74
0c0e21e6 ldm r3, {r0, r1, r2, r3}
0c0e21e8 stm.w ip, {r0, r1, r2, r3}
0c0e21ec ldr r2, [r4, #0x18]
0c0e21ee ldr r3, [r5, #0x18]
0c0e21f2 beq #0xc0e2202
0c0e21f4 add.w ip, r4, #0x84
0c0e21fc ldm r3, {r0, r1, r2, r3}
0c0e21fe stm.w ip, {r0, r1, r2, r3}
0c0e2202 ldr r2, [r4, #0x20]
0c0e2204 ldr r3, [r5, #0x20]
0c0e2208 bne #0xc0e22a4
0c0e220a ldr r2, [r4, #0x1c]
0c0e220c ldr r3, [r5, #0x1c]
0c0e2210 beq #0xc0e2220
0c0e2212 movs r2, #0x50
0c0e2214 add.w r1, r5, #0x94
0c0e2218 add.w r0, r4, #0x94
0c0e221c bl #0xc1b5710
0c0e2220 ldr r2, [r4, #0x28]
0c0e2222 ldr r3, [r5, #0x28]
0c0e2240 ldr r2, [r4, #0x2c]
0c0e2242 ldr r3, [r5, #0x2c]
0c0e2280 movw r2, #0x5ec
0c0e2288 bl #0xc1b5710
0c0e228e bl #0xc0e2064
0c0e233a ldr.w r3, [r4, #0x700]
0c0e2378 ldr.w r3, [r4, #0x704]
0c0e23ae ldr r3, [r4, #0x20]
0c0e23d2 bl #0xc0e2708
0c0e23f6 ldr r3, [r4, #0x2c]
0c0e2430 bl #0xc0e3584
0c0f6de2 b.w #0xc0e2544
0c0e2546 ldr.w r3, [r0, #0x700]
0c0e254c mov.w ip, #4
0c0e2550 ldr.w r1, [r0, #0x704]
0c0e2554 ldr.w r2, [r0, #0x708]
0c0e2560 adds r3, #4
0c0e2562 ldr r2, [r0, #0x14]
0c0e2566 ldr r2, [r0, #0x18]
0c0e256a adds r3, #1
0c0e256c ldr r2, [r0, #0x20]
0c0e256e cbz r2, #0xc0e2576
0c0e2570 ldr r2, [r0, #0x24]
0c0e2572 cbnz r2, #0xc0e25ae
0c0e2574 adds r3, #1
0c0e2576 ldr r2, [r0, #0x28]
0c0e257a adds r3, #1
0c0e257c ldr r2, [r0, #0x2c]
0c0e2580 adds r3, #4
0c0e2582 ldr r2, [r0, #0x58]
0c0e2586 adds r3, #0x34
0c0e2588 ldr r2, [r0, #0x38]
0c0e258a cbz r2, #0xc0e2592
0c0e258c ldr r2, [r0, #0x3c]
0c0e258e cbnz r2, #0xc0e25aa
0c0e2590 adds r3, #0xa
0c0e2592 ldr r2, [r0, #0x6c]
0c0e2596 adds r3, #1
0c0e2598 ldr r2, [r0, #0x70]
0c0e259c adds r3, #6
0c0e25a2 mov.w ip, #8
0c0e25a6 movs r3, #4
0c0e25aa adds r3, #0x1d
0c0e25ae adds r3, #3
"""
REFS = {
    0x0C0F6F72: (0x0DEFAC, VA),
    0x0C0F70F6: (0x0DF104, VA),
    0x0C0F7110: (0x0DF134, VA),
    0x0C0F5840: (0x0DD988, 0x200CA858),
    0x0C0F5900: (0x0DD970, 0x200CA850),
}


def require(check, message):
    if not check:
        raise ValueError(f"Evidence mismatch: {message}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    require(0x23E104 + VA - 0x200C8180 == FILE, "initialized data mapping")
    require(sum(end - start for start, end in PROMOTED) == 72, "promoted byte total")
    for start, end in PROMOTED:
        require(image[FILE + start : FILE + end] == bytes(end - start), f"stored words +{start:#x}")
    for off, (target, _) in SETUP.items():
        require(unpack_from("<I", image, off)[0] == target, f"known first-table slot {off:#x}")

    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(addr):
        off = addr - XIP
        return next(md.disasm(image[off : off + 4], addr, count=1), None)

    for addr, (off, value) in REFS.items():
        i = insn(addr)
        require(i and i.mnemonic.startswith("ldr"), f"literal load at {addr:#x}")
        mem = i.operands[1]
        require(
            mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC
            and ((addr + 4) & ~3) + mem.mem.disp - XIP == off
            and unpack_from("<I", image, off)[0] == value,
            f"literal at {addr:#x}",
        )
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = insn(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else "undecodable"
        require(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    for anchor, expected in {
        0x0C0F5830: ["cmp r0, #0", "ite ne", "movne.w r3, #0x7d00", "moveq.w r3, #0x3e80"],
        0x0C0E207C: ["cmp r1, #0", "ldr r1, [r0, #0x28]", "it ne", "movne r3, #1"],
        0x0C0E20DE: ["it ne", "movne r3, #1", "subs r2, #0", "it ne", "movne r2, #1"],
        0x0C0E208C: ["cmp r5, #0", "it ne", "movne r3, #1"],
        0x0C0E20A4: ["cmp r4, #0", "ldr r4, [r0, #0x60]", "it ne", "movne r3, #1"],
        0x0C0E20AC: ["cmp r4, #0", "ldr r4, [r0, #0x34]", "it ne", "movne r3, #1"],
    }.items():
        off = anchor - XIP
        dis = list(md.disasm(image[off : off + 20], anchor, count=len(expected)))
        require([f"{i.mnemonic} {i.op_str}" for i in dis] == expected, f"guard at {anchor:#x}")


def select_rate(source):
    return 32000 if any(source.get(off, 0) == 1 for off in (0x4C, 0x58, 0x30, 0x68)) else 16000


def derive(source):
    c = dict(source)
    pnc = bool(c.get(0x30, 0))
    if pnc:
        c[0x20] = 1

    def flag(off):
        return bool(c.get(off, 0))

    extend_both = flag(0x34)
    extend_all = flag(0x2C) and flag(0x260)
    left = pnc or extend_both or extend_all or any(
        flag(off) for off in (0x14, 0x20, 0x24, 0x28, 0x38, 0x54, 0x60, 0x6C)
    )
    right = pnc or extend_both or extend_all or flag(0x18)
    return c, (left, right, flag(0x28) or extend_all, flag(0x38))


def estimate(c, stages):
    def flag(off):
        return bool(c.get(off, 0))

    return (
        4 * sum(stages[:3]) + (flag(0x14) or flag(0x18))
        + (3 if flag(0x24) else 1) * flag(0x20)
        + flag(0x28) + 4 * flag(0x2C) + 52 * flag(0x58)
        + (29 if flag(0x3C) else 10) * flag(0x38) + flag(0x6C) + 6 * flag(0x70)
    )


def check_examples():
    source = dict(SETUP[0x20589C][1])
    c, stages = derive(source)
    require(stages == (1, 1, 1, 0) and estimate(c, stages) == 14, "core-only staged estimate")
    require(select_rate(source) == 16000 and select_rate({0x4C: 1}) == 32000, "initial rates")
    require(select_rate({0x4C: 2}) == 16000, "strict exact-one rate predicate")
    source.update(SETUP[0x2059A4][1])
    c, stages = derive(source)
    require(0x20 not in source and c[0x20] == 1, "runtime context noise override")
    require(stages == (1, 1, 1, 0) and estimate(c, stages) == 15, "core plus PNC example")
    require(derive({0x2C: 1, 0x260: 1})[1] == (1, 1, 1, 0), "dependent gate join")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        check_examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: eight local setup methods, configuration consumers and 72 promoted bytes.")


if __name__ == "__main__":
    main()
