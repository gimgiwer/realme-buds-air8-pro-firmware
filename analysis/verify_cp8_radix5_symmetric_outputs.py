#!/usr/bin/env python3
"""Verify the ordinary CP8 radix-5 symmetric outputs for R=240."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FILE_START, FILE_END, EXEC = 0x039888, 0x042168, 0x00200B80
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
OPS = """
00201a1c ldr.w r7, [r2, #0x108]
00201a20 ldr.w r3, [r5, #0x574]
00201a24 ldr.w r2, [r5, #0x578]
00201a28 mov.w lr, #0x40000000
00201a2c smlal r1, sl, r2, r6
00201a30 movs r2, #0
00201a32 mov ip, r5
00201a34 smlal lr, r2, r3, r6
00201a38 lsr.w fp, r1, #0x1f
00201a3c lsr.w r1, lr, #0x1f
00201a40 orr.w r2, r1, r2, lsl #1
00201a44 asr.w r4, sl, #0x1f
00201a48 ldr.w r1, [r7, #0x180]
00201a4c orr.w fp, fp, sl, lsl #1
00201a50 str r4, [sp, #0x44]
00201a52 ldr.w r4, [r7, #0x184]
00201a56 ldr.w r3, [r7, #0x300]
00201a5a str r1, [sp, #0x10]
00201a5c ldr.w r1, [r7, #0x304]
00201a60 str.w r0, [r5, #0x570]
00201a64 str.w fp, [r5, #0x578]
00201a68 str.w r2, [r5, #0x574]
00201a6c str r4, [sp, #0x14]
00201a6e str r0, [sp, #0x38]
00201a70 ldr.w r4, [ip, #0x584]
00201a74 add.w r0, ip, #0x588
00201a78 mov.w lr, #0x40000000
00201a7c mov.w ip, #0
00201a80 ldr.w r6, [r5, #0x57c]
00201a84 str r3, [sp, #0x40]
00201a86 str r1, [sp, #4]
00201d42 sub.w sl, r7, r1
00201d46 adds r4, r0, r6
00201d48 sub.w r8, r0, r6
00201d4c adds r6, r7, r1
00201d4e umull r0, r7, r5, r3
00201d52 umull ip, r1, r5, r2
00201d56 ldr r5, [sp, #0x24]
00201d58 str r4, [sp, #8]
00201d5a umull r2, lr, r5, r2
00201d5e ldr r4, [sp, #0x68]
00201d60 subs r2, r0, r2
00201d62 add r7, r4
00201d64 add.w r0, sb, lr
00201d68 ldr r4, [sp, #0x34]
00201d6a umull sb, r3, r5, r3
00201d6e add r1, r4
00201d70 ldr r4, [sp, #0x6c]
00201d72 sbc.w lr, r7, r0
00201d76 adds.w r2, r2, #0x40000000
00201d7a adc lr, lr, #0
00201d7e add r3, r4
00201d80 adds.w ip, ip, sb
00201d84 adc.w r3, r1, r3
00201d88 lsrs r2, r2, #0x1f
00201d8a adds.w ip, ip, #0x40000000
00201d8e orr.w r2, r2, lr, lsl #1
00201d92 lsr.w r7, ip, #0x1f
00201d96 mov.w lr, #0
00201d9a mov.w ip, #0x40000000
00201d9e ldr r5, [sp, #0x2c]
00201da0 adc r3, r3, #0
00201da4 sub.w r0, fp, r2
00201da8 orr.w r7, r7, r3, lsl #1
00201dac add.w r3, fp, r2
00201db0 ldr r2, [sp, #8]
00201db2 adds r1, r5, r7
00201db4 subs r4, r5, r7
00201db6 ldr r5, [sp, #0x38]
00201db8 ldr r7, [sp]
00201dba adds r2, r3, r2
00201dbc add r2, r5
00201dbe ldr r5, [sp, #0x3c]
00201dc0 str.w r2, [r7, #0x570]
00201dc4 adds r2, r1, r6
00201dc6 add r2, r5
00201dc8 str.w r2, [r7, #0x574]
00201dcc ldr r2, [sp, #0x10]
00201dce mov.w sb, #0x40000000
00201dd2 smlal ip, lr, r3, r2
00201dd6 mov r2, ip
00201dd8 mov.w ip, #0
00201ddc ldr r5, [sp, #0x38]
00201dde lsrs r2, r2, #0x1f
00201de0 orr.w r2, r2, lr, lsl #1
00201de4 add r2, r5
00201de6 str r2, [sp, #0x18]
00201de8 ldr r2, [sp, #0x40]
00201dea mov.w lr, #0
00201dee smlal sb, ip, r3, r2
00201df2 lsr.w sb, sb, #0x1f
00201df6 orr.w sb, sb, ip, lsl #1
00201dfa mov.w ip, #0x40000000
00201dfe ldr r3, [sp, #0x10]
00201e00 mov.w fp, #0
00201e04 smlal ip, lr, r3, r1
00201e08 mov r3, ip
00201e0a lsrs r3, r3, #0x1f
00201e0c orr.w r3, r3, lr, lsl #1
00201e10 mov.w ip, #0
00201e14 mov.w lr, #0x40000000
00201e18 smlal lr, ip, r2, r1
00201e1c lsr.w lr, lr, #0x1f
00201e20 orr.w lr, lr, ip, lsl #1
00201e24 mov.w ip, #0x40000000
00201e28 add sb, r5
00201e2a ldr r5, [sp, #0x3c]
00201e2c ldr r1, [sp, #4]
00201e2e add r3, r5
00201e30 add lr, r5
00201e32 ldr r5, [sp, #0x14]
00201e34 smlal ip, fp, r5, r0
00201e38 lsr.w ip, ip, #0x1f
00201e3c orr.w ip, ip, fp, lsl #1
00201e40 movs r5, #0
00201e42 mov.w fp, #0x40000000
00201e46 smlal fp, r5, r1, r0
00201e4a mov r7, fp
00201e4c lsrs r7, r7, #0x1f
00201e4e orr.w r7, r7, r5, lsl #1
00201e52 mov.w fp, #0x40000000
00201e56 mov r5, r2
00201e58 movs r1, #0
00201e5a ldr r2, [sp, #8]
00201e5c rsb.w ip, ip, #0
00201e60 smlal fp, r1, r2, r5
00201e64 mov r0, r1
00201e66 mov r1, fp
00201e68 ldr r2, [sp, #0x18]
00201e6a lsrs r1, r1, #0x1f
00201e6c orr.w r1, r1, r0, lsl #1
00201e70 add r2, r1
00201e72 mov.w fp, #0x40000000
00201e76 movs r1, #0
00201e78 smlal fp, r1, r5, r6
00201e7c mov r0, r1
00201e7e mov r1, fp
00201e80 mov.w r5, #0x40000000
00201e84 mov.w fp, #0
00201e88 lsrs r1, r1, #0x1f
00201e8a orr.w r1, r1, r0, lsl #1
00201e8e add r3, r1
00201e90 ldr r0, [sp, #8]
00201e92 ldr r1, [sp, #0x10]
00201e94 str r2, [sp, #0x18]
00201e96 smlal r5, fp, r1, r0
00201e9a mov.w r2, #0x40000000
00201e9e mov r0, r5
00201ea0 movs r5, #0
00201ea2 smlal r2, r5, r1, r6
00201ea6 lsrs r0, r0, #0x1f
00201ea8 orr.w r0, r0, fp, lsl #1
00201eac lsrs r1, r2, #0x1f
00201eae mov.w fp, #0
00201eb2 mov.w r2, #0x40000000
00201eb6 ldr r6, [sp, #0x14]
00201eb8 add sb, r0
00201eba smlal r2, fp, r4, r6
00201ebe lsrs r6, r2, #0x1f
00201ec0 orr.w r6, r6, fp, lsl #1
00201ec4 mov.w r2, #0x40000000
00201ec8 mov.w fp, #0
00201ecc ldr r0, [sp, #4]
00201ece orr.w r1, r1, r5, lsl #1
00201ed2 smlal r2, fp, r4, r0
00201ed6 lsrs r5, r2, #0x1f
00201ed8 orr.w r5, r5, fp, lsl #1
00201edc mov.w r2, #0x40000000
00201ee0 mov.w fp, #0
00201ee4 smlal r2, fp, sl, r0
00201ee8 add lr, r1
00201eea lsrs r1, r2, #0x1f
00201eec orr.w r1, r1, fp, lsl #1
00201ef0 mov.w r2, #0x40000000
00201ef4 mov.w fp, #0
00201ef8 adds r0, r6, r1
00201efa ldr r1, [sp, #4]
00201efc movs r6, #0
00201efe smlal r2, fp, r1, r8
00201f02 lsrs r1, r2, #0x1f
00201f04 mov.w r2, #0x40000000
00201f08 ldr r4, [sp, #0x14]
00201f0a orr.w r1, r1, fp, lsl #1
00201f0e smlal r2, r6, r4, sl
00201f12 sub.w ip, ip, r1
00201f16 mov.w sl, #0
00201f1a mov r1, r2
00201f1c mov.w r2, #0x40000000
00201f20 smlal r2, sl, r4, r8
00201f24 lsrs r4, r2, #0x1f
00201f26 lsrs r1, r1, #0x1f
00201f28 ldr r2, [sp, #0x18]
00201f2a orr.w r4, r4, sl, lsl #1
00201f2e subs r4, r7, r4
00201f30 orr.w r1, r1, r6, lsl #1
00201f34 ldr r7, [sp]
00201f36 subs r1, r1, r5
00201f38 subs r5, r2, r0
00201f3a add r2, r0
00201f3c str.w r2, [r7, #0x590]
00201f40 sub.w r2, r3, ip
00201f44 add r3, ip
00201f46 str.w r3, [r7, #0x594]
00201f4a add.w r3, sb, r1
00201f4e str.w r3, [r7, #0x580]
00201f52 sub.w r1, sb, r1
00201f56 add.w r3, lr, r4
00201f5a sub.w r4, lr, r4
00201f5e str.w r3, [r7, #0x584]
00201f62 str.w r5, [r7, #0x578]
00201f66 str.w r2, [r7, #0x57c]
00201f6a str.w r1, [r7, #0x588]
00201f6e str.w r4, [r7, #0x58c]
"""


SLOTS = {
    0x00201F62: 0x578, 0x00201F66: 0x57C,
    0x00201F4E: 0x580, 0x00201F5E: 0x584,
    0x00201F6A: 0x588, 0x00201F6E: 0x58C,
    0x00201F3C: 0x590, 0x00201F46: 0x594,
}


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def s32(x):
    return ((x & MASK32) ^ (1 << 31)) - (1 << 31)


def h(x):
    return s32(((x + 0x40000000) & MASK64) >> 31)


def add32(*pairs):
    return tuple(s32(sum(terms)) for terms in zip(*pairs, strict=True))


def sub32(a, b):
    return tuple(s32(x - y) for x, y in zip(a, b, strict=True))


def radix5(prepared, e1, e2):
    v0, v1, v2, v3, v4 = prepared
    a, b = add32(v1, v4), sub32(v1, v4)
    c, d = add32(v2, v3), sub32(v2, v3)
    r1, i1 = e1
    r2, i2 = e2

    def center(f, g):
        return tuple(s32(z + h(x*f) + h(y*g)) for z, x, y in zip(v0, a, c, strict=True))

    f, g = center(r1, r2), center(r2, r1)
    p = s32(-h(b[1]*i1) - h(d[1]*i2)), s32(h(b[0]*i1) + h(d[0]*i2))
    q = s32(h(d[1]*i1) - h(b[1]*i2)), s32(h(b[0]*i2) - h(d[0]*i1))
    outputs = add32(v0, a, c), add32(f, p), add32(g, q), sub32(g, q), sub32(f, p)
    return (f, g), (p, q), outputs


def synthetic():
    prepared = ((2, -1), (5, 3), (-2, 6), (0, 2), (1, -4))
    e1, e2 = (0x40000000, -0x40000000), (0x20000000, -0x20000000)
    centers, skews, outputs = radix5(prepared, e1, e2)
    require(centers == ((5, 1), (3, 3)), "swapped real coefficients")
    require(skews == ((4, -1), (0, -2)), "imaginary cross-term signs and separate rounding")
    require(outputs == ((6, 6), (9, 0), (3, 1), (3, 5), (1, 2)), "five natural local slots")
    require(-h(7*e1[1]) == 3 and h(-7*e1[1]) == 4, "negation after extraction")
    require((h(1 << 30), h(-(1 << 30))) == (1, 0), "signed half-tie")
    require(add32((0x7FFFFFFF, -0x80000000), (1, -1)) == (-0x80000000, 0x7FFFFFFF),
            "signed pair additions wrap")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def off(addr):
        p = addr - EXEC + FILE_START
        require(FILE_START <= p < FILE_END, "CP8 overlay address")
        return p

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        addr = int(anchor, 16)
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else ""
        require(actual == expected, f"instruction {anchor}: {actual!r}")

    block = cs.disasm(data[off(0x201DD2):off(0x201F72)], 0x201DD2)
    instructions = {i.address: (i.mnemonic, i.op_str) for i in block}
    require(sum(mnemonic == "smlal" for mnemonic, _ in instructions.values()) == 16,
            "eight center and eight skew signed scalar products")
    for addr, offset in SLOTS.items():
        mnemonic, operands = instructions[addr]
        require(mnemonic == "str.w" and operands.endswith(f"[r7, #{offset:#x}]"),
                f"separate local pair store {addr:#x}")
    synthetic()
    print("CP8 radix-5 symmetric outputs: pair coefficients, sixteen products, eight stores and host arithmetic verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{exc}\n")
