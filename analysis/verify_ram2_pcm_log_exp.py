#!/usr/bin/env python3
"""Verify ordinary local float log/exp workers and their PCM gain callers."""
from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, RAM2, RAM2_FILE = 0x0C018000, 0x002B9B20, 0x00B5A8
EXPECT_LOG = [0xBFB17218, 0x00000000, 0x3E647FBE, 0x3EAE8DEE, 0x3F317218, 0x3F8C9F54]
EXPECT_EXP = [0x3E0A9555, 0x3EBC5AB2, 0x3F800000, 0x3F800000, 0x3FA45AF2, 0x402DF854, 0x40EC7326]
DATA = {
    0x00B8A4: (0x004AFB20, 0x007FFFF0, 0x00000000),
    0x00B8B8: (
        0x3E178897, 0x3E3A3325, 0x3E924925, 0x3E1CD04F, 0x3E638E29, 0x3F2AAAAB,
        0x3ECCCCCD, 0xFFCF5C30, 0x0035C288, 0x3EAAAAAB, 0x3717F7D1, 0x3F317180,
    ),
    0x00BB0C: (
        0x3EB17218, 0x3F851591, 0x200C6624, 0x200C662C, 0x3331BB4C, 0xB5DDEA0E,
        0x388AB355, 0xBB360B61, 0x3E2AAAAB, 0x7149F2CA,
    ),
    0x00BB38: (0x200C661C, 0x3FB8AA3B, 0x3F317180, 0x3717F7D1),
    0x0180A4: (0x3F000000, 0xBF000000, 0x3F317180, 0xBF317180, 0x3717F7D1, 0xB717F7D1),
}
# PC-relative operands of every newly typed word, plus the old veneer words.
REFS = {
    0x002B9C84: 0x00B8A4,
    0x002B9CA2: 0x00B8A8,
    0x002B9CC4: 0x00B8AC,
    0x002B9D06: 0x00B8B8,
    0x002B9D0E: 0x00B8BC,
    0x002B9D16: 0x00B8C0,
    0x002B9D1A: 0x00B8C4,
    0x002B9D1E: 0x00B8C8,
    0x002B9D26: 0x00B8CC,
    0x002B9D2A: 0x00B8D0,
    0x002B9D2E: 0x00B8D4,
    0x002B9D30: 0x00B8D8,
    0x002B9D82: 0x00B8DC,
    0x002B9D9A: 0x00B8E0,
    0x002B9D9E: 0x00B8E4,
    0x002B9DC0: 0x00B8E0,
    0x002B9DC8: 0x00B8E4,
    0x002B9DE6: 0x00B8E0,
    0x002B9DEA: 0x00B8E4,
    0x002B9DFC: 0x00B8E0,
    0x002B9E04: 0x00B8E4,
    0x002B9F06: 0x00BB0C,
    0x002B9F0C: 0x00BB10,
    0x002B9F14: 0x00BB14,
    0x002B9F1A: 0x00BB18,
    0x002B9F36: 0x00BB1C,
    0x002B9F3A: 0x00BB20,
    0x002B9F3E: 0x00BB24,
    0x002B9F46: 0x00BB28,
    0x002B9F4A: 0x00BB2C,
    0x002B9FB4: 0x00BB30,
    0x002BA03C: 0x00BB38,
    0x002BA042: 0x00BB3C,
    0x002BA04A: 0x00BB40,
    0x002BA04E: 0x00BB44,
    0x0C1B5882: 0x19D88C,
    0x0C1B6152: 0x19E15C,
}
OPS = """
0c0de3ee bl #0xc1b5880
0c0de402 bl #0xc1b5880
0c0e0a62 vmaxnm.f32 s0, s0, s17
0c0e0a66 bl #0xc1b6150
0c0e0a72 vmaxnm.f32 s0, s15, s17
0c0e0a76 bl #0xc1b6150
0c0e0a8a vsub.f32 s0, s0, s16
0c0e0a8e vdiv.f32 s13, s14, s15
0c0e0a92 vfma.f32 s16, s13, s0
0c0e0a9a bl #0xc1b5880
0c1b5888 bx ip
0c1b6158 bx ip
002ba846 bl #0x2b9c60
002b9e6a bl #0x2b9edc
002b9c80 ubfx r1, r3, #0, #0x17
002b9c86 asrs r3, r3, #0x17
002b9c8c add r0, r1
002b9c8e add.w ip, r1, #0xf
002b9c92 subs r3, #0x7f
002b9c94 and r2, r0, #0x800000
002b9c9a eor r2, r2, #0x3f800000
002b9c9e add.w r3, r3, r0, lsr #23
002b9ca4 orrs r2, r1
002b9ca6 and.w r0, ip, r0
002b9cae vsub.f32 s0, s0, s15
002b9cb2 cbnz r0, #0x2b9cfe
002b9cbc bne #0x2b9d7e
002b9cc0 bne.w #0x2b9de2
002b9d12 vadd.f32 s14, s0, s14
002b9d22 vdiv.f32 s8, s0, s14
002b9d32 add r0, r1
002b9d34 subs r2, r2, r1
002b9d36 orrs r2, r0
002b9d38 cmp r2, #0
002b9d3a vmul.f32 s12, s8, s8
002b9d3e vmul.f32 s14, s12, s12
002b9d42 vfma.f32 s9, s14, s6
002b9d46 vfma.f32 s10, s14, s7
002b9d4a vfma.f32 s11, s9, s14
002b9d4e vfma.f32 s13, s10, s14
002b9d52 vfma.f32 s15, s11, s14
002b9d56 vmul.f32 s15, s15, s12
002b9d5a vfma.f32 s15, s13, s14
002b9d5e ble #0x2b9db4
002b9d64 vmul.f32 s14, s0, s14
002b9d68 vmul.f32 s14, s14, s0
002b9d6c cbnz r3, #0x2b9dc0
002b9d6e vadd.f32 s15, s15, s14
002b9d72 vfms.f32 s14, s15, s8
002b9d76 vsub.f32 s0, s0, s14
002b9d86 vmul.f32 s14, s0, s0
002b9d8a vfms.f32 s15, s0, s13
002b9d8e vmul.f32 s14, s14, s15
002b9d94 beq #0x2b9d76
002b9da6 vfms.f32 s14, s15, s12
002b9daa vsub.f32 s0, s14, s0
002b9dae vfnms.f32 s0, s15, s13
002b9db4 cbnz r3, #0x2b9dfc
002b9db6 vsub.f32 s15, s0, s15
002b9dba vfms.f32 s0, s15, s8
002b9dc4 vadd.f32 s15, s15, s14
002b9dcc vmul.f32 s13, s5, s13
002b9dd0 vfma.f32 s13, s15, s8
002b9dd4 vsub.f32 s14, s14, s13
002b9dd8 vsub.f32 s0, s14, s0
002b9ddc vfnms.f32 s0, s5, s12
002b9df2 vmul.f32 s0, s15, s0
002b9df6 vfma.f32 s0, s15, s14
002b9e00 vsub.f32 s15, s0, s15
002b9e08 vnmul.f32 s14, s14, s5
002b9e0c vfma.f32 s14, s15, s8
002b9e10 vsub.f32 s0, s14, s0
002b9e14 vfnms.f32 s0, s5, s13
002b9eea lsr.w r1, r3, #0x1f
002b9f08 cmp r2, r3
002b9f0a bls #0x2b9fae
002b9f0e cmp r2, r3
002b9f10 bhi.w #0x2ba03c
002b9f16 rsb.w r3, r1, #1
002b9f1c add.w r0, r0, r1, lsl #2
002b9f20 add.w r2, r2, r1, lsl #2
002b9f24 subs r1, r3, r1
002b9f26 vldr s8, [r0]
002b9f2a vldr s14, [r2]
002b9f2e vsub.f32 s8, s0, s8
002b9f32 vsub.f32 s0, s8, s14
002b9f42 vmul.f32 s13, s0, s0
002b9f4e vfma.f32 s9, s13, s15
002b9f52 vfma.f32 s10, s9, s13
002b9f56 vfma.f32 s12, s10, s13
002b9f5a vfma.f32 s11, s12, s13
002b9f62 vfms.f32 s12, s11, s13
002b9f72 vmul.f32 s11, s0, s12
002b9f7a vsub.f32 s12, s13, s12
002b9f7e vdiv.f32 s0, s11, s12
002b9f82 vsub.f32 s0, s14, s0
002b9f86 vsub.f32 s0, s0, s8
002b9f8a vsub.f32 s0, s15, s0
002b9f94 add.w r3, r3, r1, lsl #23
002b9fae cmp.w r2, #0x31800000
002b9fb2 bhs #0x2b9fca
002b9fc8 bgt #0x2ba070
002b9fda vfma.f32 s11, s15, s10
002b9fe6 vfma.f32 s12, s15, s11
002b9fea vfma.f32 s13, s15, s12
002b9ff2 vfma.f32 s14, s15, s13
002b9ff6 vfms.f32 s12, s15, s14
002b9ffe vmul.f32 s13, s0, s12
002ba006 vsub.f32 s12, s12, s15
002ba00a vdiv.f32 s15, s13, s12
002ba00e vsub.f32 s0, s15, s0
002ba012 vsub.f32 s0, s14, s0
002ba046 add.w r1, r3, r1, lsl #2
002ba052 vldr s15, [r1]
002ba056 vfma.f32 s15, s0, s14
002ba05a vcvt.s32.f32 s15, s15
002ba05e vcvt.f32.s32 s14, s15
002ba062 vmov r1, s15
002ba066 vfms.f32 s8, s14, s12
002ba06a vmul.f32 s14, s14, s13
002ba06e b #0x2b9f32
002ba070 vadd.f32 s0, s0, s14
"""


def require(check, message):
    if not check:
        raise ValueError(f"Evidence mismatch: {message}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def offset(addr):
        return addr - XIP if addr >= XIP else RAM2_FILE + addr - RAM2

    def insn(addr):
        off = offset(addr)
        return next(md.disasm(image[off : off + 4], addr, count=1), None)

    for off, words in DATA.items():
        require(unpack_from(f"<{len(words)}I", image, off) == words, f"data at {off:#x}")
    for addr, off in REFS.items():
        i = insn(addr)
        require(i and i.mnemonic.startswith(("ldr", "vldr")), f"literal load at {addr:#x}")
        mem = i.operands[1]
        va = ((addr + 4) & ~3) + mem.mem.disp
        require(
            mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC and offset(va) == off,
            f"literal at {addr:#x}",
        )
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = insn(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else "undecodable"
        require(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    for off, value in [(0x19D88C, 0x002B9E61), (0x19E15C, 0x002BA83D)]:
        require(unpack_from("<I", image, off)[0] == value, f"known veneer pointer {off:#x}")
    require(offset(0x200C661C - 0x1FE00000) == 0x0180A4, "sign-pair load-view alias")
    require(sum(len(row) * 4 for row in DATA.values()) == 140, "typed byte total")


def from_bits(bits):
    return Q(unpack("<f", pack("<I", bits))[0])


def bits_of(value):
    return unpack("<I", pack("<f", float(value)))[0]


def f32(value):
    """Round the ordinary finite model by exact distance to nearby words."""
    q = Q(value)
    seed = bits_of(q)
    valid = (w for w in range(max(seed - 1, 0), seed + 2) if (w & 0x7F800000) != 0x7F800000)
    at = min(valid, key=lambda w: (abs(from_bits(w) - q), w & 1))
    return from_bits(at)


def fma(a, b, c):
    return f32(a * b + c)


def log_model(x):
    raw = bits_of(x)
    words = DATA[0x00B8B8]
    l7, l5, l3, l6, l4, l1, l2 = map(from_bits, words[:7])
    third, low, high = map(from_bits, words[9:])
    u = raw & 0x007FFFFF
    carry = (u + 0x004AFB20) >> 23
    k = (raw >> 23) - 127 + carry
    f = f32(from_bits((0x3F800000 ^ (carry << 23)) | u) - 1)
    if ((u + 15) & 0x007FFFF0) == 0:
        if not f:
            return fma(k, high, f32(k * low))
        rr = f32(f32(f * f) * fma(-f, third, Q(1, 2)))
        return fma(k, high, -f32(fma(-k, low, rr) - f)) if k else f32(f - rr)

    s = f32(f / f32(f + 2))
    z = f32(s * s)
    w = f32(z * z)
    odd = fma(w, fma(w, fma(w, l7, l5), l3), l1)
    even = fma(w, fma(w, l6, l4), l2)
    rr = fma(w, even, f32(z * odd))
    if 0x30A3D0 <= u <= 0x35C288:
        h = f32(f32(f / 2) * f)
        t = f32(h - fma(f32(h + rr), s, f32(k * low)))
        return fma(k, high, -f32(t - f)) if k else f32(f - t)

    fr = f32(f - rr)
    t = fma(fr, s, -f32(k * low))
    return fma(k, high, -f32(t - f)) if k else fma(-fr, s, f)


def exp_model(x):
    words = DATA[0x00BB0C]
    c5, c4, c3, c2, c1 = map(from_bits, words[4:9])
    abs_x = abs(x)
    k = 0
    hi, lo, r = x, Q(0), x
    if abs_x < from_bits(0x31800000):
        return f32(1 + x)
    if abs_x > from_bits(words[0]):
        sign = int(x < 0)
        pairs = DATA[0x0180A4]
        if abs_x <= from_bits(words[1]):
            k = 1 - 2 * sign
            hi = f32(x - from_bits(pairs[2 + sign]))
            lo = from_bits(pairs[4 + sign])
        else:
            _, i_ln2, h_ln2, l_ln2 = DATA[0x00BB38]
            k = int(fma(x, from_bits(i_ln2), from_bits(pairs[sign])))
            hi = fma(-k, from_bits(h_ln2), x)
            lo = f32(k * from_bits(l_ln2))
        r = f32(hi - lo)

    z = f32(r * r)
    poly = fma(z, fma(z, fma(z, fma(z, c5, c4), c3), c2), c1)
    c = fma(-z, poly, r)
    rc = f32(r * c)
    if not k:
        return f32(1 - f32(f32(rc / f32(c - 2)) - r))
    reduced = f32(1 - f32(f32(lo - f32(rc / f32(2 - c))) - hi))
    return from_bits(bits_of(reduced) + (k << 23))


def examples():
    gains = (Q(1, 4), Q(1), Q(5, 4), Q(45, 32), Q(2), Q(3))
    exps = (Q(-2), Q(-1), Q(0), Q(1, 2**29), Q(1, 4), Q(1), Q(2))
    lv = [bits_of(log_model(x)) for x in gains]
    ev = [bits_of(exp_model(x)) for x in exps]
    # Reconstruction of the caller: rounds the log difference, then one FMA.
    a, b = log_model(Q(1, 4)), log_model(Q(1))
    mid = bits_of(exp_model(fma(Q(1, 2), f32(b - a), a)))
    return lv, ev, mid


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        lv, ev, mid = examples()
        require(lv == EXPECT_LOG and ev == EXPECT_EXP and mid == 0x3F000000, "finite arithmetic examples")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: two local binary32 log/exp cores, 140 typed bytes and nominal PCM gain math.")


if __name__ == "__main__":
    main()
