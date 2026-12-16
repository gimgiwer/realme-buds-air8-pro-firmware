#!/usr/bin/env python3
"""Verify ordinary CP8 radix-5 gather and staged Q31 arithmetic."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x039888, 0x042168, 0x00200B80
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
COEF = 0x19999999
LITERALS = (
    (0x00202662, 0x03B660),
    (0x00201A06, 0x03AA04),
    (0x0020313A, 0x03C138),
)
OPS = """
00201940 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
00201944 ldr r3, [r0]
00201948 cmp r3, #0xf0
0020194e beq #0x201964
00201950 cmp.w r3, #0x1e0
00201954 beq.w #0x203084
00201958 cmp r3, #0x78
0020195a beq.w #0x2025b6
0020199a ldr r3, [sp, #0x30]
0020199e ldrb r1, [r3, #1]!
002019aa add.w r1, r2, r1, lsl #3
002019b4 add.w r8, r1, #0x180
002019bc add.w lr, r1, #0x300
002019c0 add.w ip, r1, #0x480
002019c4 add.w r7, r1, #0x600
002019c8 ldm r1, {r0, r1}
002019ca stm.w r6, {r0, r1}
002019d2 ldm.w r8, {r0, r1}
002019d6 stm.w r5, {r0, r1}
002019de ldm.w lr, {r0, r1}
002019e2 stm.w r4, {r0, r1}
002019ea ldm.w ip, {r0, r1}
002019ee stm.w r2, {r0, r1}
002019f6 ldm.w r7, {r0, r1}
002019fa mov.w r4, #0x40000000
002019fe stm.w r3, {r0, r1}
00201a02 movs r0, #0
00201a08 ldr.w r1, [r5, #0x570]
00201a0e smlal r4, r0, r1, r6
00201a12 lsrs r1, r4, #0x1f
00201a14 orr.w r0, r1, r0, lsl #1
00201a1c ldr.w r7, [r2, #0x108]
00201a2c smlal r1, sl, r2, r6
00201a34 smlal lr, r2, r3, r6
00201a60 str.w r0, [r5, #0x570]
00201a64 str.w fp, [r5, #0x578]
00201a68 str.w r2, [r5, #0x574]
00201a94 smlal lr, ip, r6, r3
00201ab2 smlal lr, ip, r5, r3
00201ad8 smlal lr, ip, r4, r3
00201afc smlal r8, lr, r0, r3
00201b26 smlal lr, r8, r1, r3
00201b2a smlal sb, r6, r2, r3
00201b5e smlal r6, sb, r1, r3
00201b68 str.w r6, [r0, #0x594]
00201b6c ldrd r3, r2, [r7]
00201b70 asrs r0, r3, #0x1f
00201b72 mul r7, fp, r0
00201b78 mla r6, r3, r4, r7
00201b7c asrs r1, r2, #0x1f
00201b7e mul r7, sl, r1
00201b8a mla r7, r2, r6, r7
00201b98 mla r7, r2, r4, r7
00201ba0 mla r6, r3, r4, r6
00201c48 umull r0, r1, fp, r3
00201c4e umull r1, r4, fp, r2
00201c58 umull r4, r5, sl, r2
00201c5c subs r0, r0, r4
00201c62 sbc.w r5, ip, r5
00201c66 adds.w r0, r0, #0x40000000
00201c6e umull r0, r4, sl, r3
00201c72 adc r5, r5, #0
00201c76 adds r1, r1, r0
00201c7a orr.w fp, fp, r5, lsl #1
00201c82 adc.w r7, r7, sl
00201c86 adds.w r1, r1, #0x40000000
00201c8a adc r7, r7, #0
00201c90 orr.w r5, r1, r7, lsl #1
00201c94 str r5, [sp, #0x2c]
00201c9a umull r0, r7, r5, r3
00201c9e umull r1, r5, r5, r2
00201ca8 umull r6, ip, r6, r2
00201cae subs r0, r0, r6
00201cb4 sbc.w ip, r7, r6
00201cba adds.w r0, r0, #0x40000000
00201cbe adc ip, ip, #0
00201cc4 orr.w r0, r0, ip, lsl #1
00201cc8 umull r6, ip, r6, r3
00201ccc adds r1, r1, r6
00201cd4 adc.w r5, r5, ip
00201cd8 adds.w r1, r1, #0x40000000
00201ce2 orr.w r7, r7, r5, lsl #1
00201cea umull sl, ip, r5, r3
00201cee umull r1, r5, r5, r2
00201cf4 b #0x201d00
00201d06 umull r6, r5, lr, r2
00201d0a subs.w r6, sl, r6
00201d10 sbc.w r5, ip, r5
00201d14 adds.w r6, r6, #0x40000000
00201d18 adc r5, r5, #0
00201d1e orr.w r6, r6, r5, lsl #1
00201d22 umull r5, ip, lr, r3
00201d28 adds r1, r1, r5
00201d2e adc.w lr, r4, r5
00201d32 adds.w r1, r1, #0x40000000
00201d3e orr.w r1, r1, lr, lsl #1
00201d46 adds r4, r0, r6
00201d4c adds r6, r7, r1
00201d4e umull r0, r7, r5, r3
00201d52 umull ip, r1, r5, r2
00201d5a umull r2, lr, r5, r2
00201d60 subs r2, r0, r2
00201d6a umull sb, r3, r5, r3
00201d72 sbc.w lr, r7, r0
00201d76 adds.w r2, r2, #0x40000000
00201d7a adc lr, lr, #0
00201d80 adds.w ip, ip, sb
00201d84 adc.w r3, r1, r3
00201d8a adds.w ip, ip, #0x40000000
00201d8e orr.w r2, r2, lr, lsl #1
00201da0 adc r3, r3, #0
00201da8 orr.w r7, r7, r3, lsl #1
00201dac add.w r3, fp, r2
00201db0 ldr r2, [sp, #8]
00201db2 adds r1, r5, r7
00201db6 ldr r5, [sp, #0x38]
00201dba adds r2, r3, r2
00201dbc add r2, r5
00201dc0 str.w r2, [r7, #0x570]
00201dc4 adds r2, r1, r6
00201dc6 add r2, r5
00201dc8 str.w r2, [r7, #0x574]
00202606 ldrb r1, [r2, #1]!
00202614 add.w r1, r2, r1, lsl #3
0020261a add.w r8, r1, #0xc0
0020261e add.w lr, r1, #0x180
00202622 add.w ip, r1, #0x240
00202626 add.w r7, r1, #0x300
0020262a ldm r1, {r0, r1}
0020262c stm.w r6, {r0, r1}
00202632 ldm.w r8, {r0, r1}
00202636 stm.w r5, {r0, r1}
0020263e ldm.w lr, {r0, r1}
00202642 stm.w r4, {r0, r1}
00202648 ldm.w ip, {r0, r1}
0020264c stm.w r2, {r0, r1}
00202652 ldm.w r7, {r0, r1}
00202656 mov.w r4, #0x40000000
0020265a stm.w r3, {r0, r1}
0020265e movs r0, #0
00202664 ldrd r1, r3, [r5, #0x50]
00202668 smlal r4, r0, r1, r6
0020266c lsrs r1, r4, #0x1f
0020266e orr.w r0, r1, r0, lsl #1
0020267e smlal r1, fp, r2, r6
00202690 smlal r1, r2, r3, r6
002026bc strd r1, sb, [r5, #0x54]
002026c0 str r0, [r5, #0x50]
002026d8 smlal lr, ip, r6, r2
002026f4 smlal lr, ip, r5, r2
00202714 smlal lr, ip, r4, r2
00202730 smlal r8, lr, r0, r2
00202750 smlal r0, r8, r1, r2
0020276c smlal r1, r4, r6, r2
00202788 smlal r6, r3, r2, r0
00202792 str r6, [r1, #0x74]
00202798 ldrd r3, r2, [r7]
002030de ldrb r1, [r2, #1]!
002030ec add.w r1, r2, r1, lsl #3
002030f2 add.w r8, r1, #0x300
002030f6 add.w lr, r1, #0x600
002030fa add.w ip, r1, #0x900
002030fe add.w r7, r1, #0xc00
00203102 ldm r1, {r0, r1}
00203104 stm.w r6, {r0, r1}
0020310c ldm.w r8, {r0, r1}
00203110 stm.w r5, {r0, r1}
00203116 ldm.w lr, {r0, r1}
0020311a stm.w r4, {r0, r1}
00203120 ldm.w ip, {r0, r1}
00203124 stm.w r2, {r0, r1}
0020312a ldm.w r7, {r0, r1}
0020312e mov.w lr, #0x40000000
00203132 stm.w r3, {r0, r1}
00203136 movs r0, #0
0020313c ldrd r1, r3, [r4, #0x50]
00203140 smlal lr, r0, r1, r5
00203144 lsr.w r1, lr, #0x1f
00203148 orr.w r0, r1, r0, lsl #1
00203158 smlal r1, r7, r2, r5
00203164 smlal ip, r1, r3, r5
0020319e strd r1, sb, [r4, #0x54]
002031a2 str r0, [r4, #0x50]
002031b8 smlal lr, ip, r6, r2
002031d4 smlal lr, ip, r5, r2
002031fe smlal lr, ip, r4, r2
00203210 smlal r8, lr, r0, r2
0020323e smlal lr, r8, r1, r4
0020325e smlal lr, fp, r2, r4
00203280 smlal lr, fp, r2, r0
00203292 str.w lr, [r1, #0x74]
0020329a ldrd r3, r2, [r7]
00203d50 movs r3, #1
00203d52 b.w #0x201940
00207610 bl #0x203d50
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def s32(x):
    return ((x & MASK32) ^ (1 << 31)) - (1 << 31)


def h(x):
    return s32(((x + 0x40000000) & MASK64) >> 31)


def scale(pair):
    return tuple(h(word * COEF) for word in pair)


def multiply(a, t):
    real, imag = a
    c, s = t
    return h(real * c - imag * s), h(real * s + imag * c)


def synthetic(data):
    for r, p0 in ((120, 0x05A6C0), (240, 0x05A6D8), (480, 0x05A708)):
        m = r // 5
        perm = tuple(data[p0:p0+m])
        require(sorted(perm) == list(range(m)), f"existing {r}-pair permutation")
        gathered = [p + j * m for p in perm for j in range(5)]
        require(len(gathered) == r and sorted(gathered) == list(range(r)), f"{r}-pair gather geometry")
    require(scale((2, -2)) == (0, 0) and scale((3, -3)) == (1, -1), "ordinary signed bias")
    large = 1073741823
    require(h(large * COEF) == 214748364 and (large + 2) // 5 == 214748365,
            "not nearest exact one fifth")
    inputs = ((5, 0), (5, 5), (0, 0), (0, 0), (0, 0))
    a = [scale(pair) for pair in inputs]
    require(a[:2] == [(1, 0), (1, 1)], "first two scaled pairs")
    twiddle = (0x40000000, 0x40000000)
    v = [a[0], *(multiply(pair, twiddle) for pair in a[1:])]
    require(v[1] == (0, 1) and 2 * h(twiddle[0]) == 2, "one bias after product sum, not two")
    require(tuple(s32(sum(v[j][part] for j in range(5))) for part in (0, 1)) == (1, 1),
            "local zero-index butterfly output")
    require(h(-0x40000000) == 0 and h(-0x40000001) == -1, "half-bias signed boundary")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def off(addr):
        p = addr - EXEC + FILE_START
        require(FILE_START <= p < FILE_END, f"CP8 overlay address {addr:#x}")
        return p

    def ins(a):
        p = off(a)
        return next(cs.disasm(data[p:p+4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")
    for addr, expected_off in LITERALS:
        i = ins(addr)
        require(i is not None and i.mnemonic.startswith("ldr"), f"literal load at {addr:#x}")
        src = i.operands[1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        p = off(((addr + 4) & ~3) + src.mem.disp)
        require(p == expected_off and unpack_from("<I", data, p)[0] == COEF,
                f"literal location and value at {addr:#x}")
    for first, last in ((0x2019FA, 0x201B6C), (0x202656, 0x202798), (0x20312E, 0x20329A)):
        block = list(cs.disasm(data[off(first):off(last)], first))
        require(sum(i.mnemonic == "smlal" for i in block) == 10, "ten signed radix-5 scaling products")
    synthetic(data)
    print("CP8 radix-5: three gathers, rounded Q31 scale and 240-point local butterfly sum verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
