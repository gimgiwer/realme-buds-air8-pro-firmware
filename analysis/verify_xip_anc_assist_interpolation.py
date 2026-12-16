#!/usr/bin/env python3
"""Verify the ordinary local ANC-assist interpolation arithmetic and its history."""
from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
EXPECTED_WARM = {
    2: [0x3E5AA0D3, 0x3EA58586],
    6: [0x3E8ADEB7, 0x3EE4C32E, 0x3F187245, 0x3F383272, 0x3F5233F9, 0x3F670719],
    12: [
        0x3E8ADEB7, 0x3EE4C32E, 0x3F187245, 0x3F383272, 0x3F5233F9, 0x3F670719,
        0x3F773878, 0x3F81A7C4, 0x3F85E6A6, 0x3F8895B5, 0x3F89EDBF, 0x3F8A2358,
    ],
}
EXPECTED_COLD = {
    1: (0x3F800000, 0x3F800000),
    2: (0x3CF56350, 0x3E08A091),
    6: (0x3B8052DA, 0x3E3AC5B6),
    12: (0x3B8052E1, 0x3F07FC76),
}
DATA = {
    0x0CBF9C: (0x10624DD3,),
    0x0CBFD8: (0x200DEAD0,),
    0x0CBFE0: (0x200DEAD4, 0x200DEAD8, 0x200DEADC),
    0x0CBFB4: (0x3B8052E1, 0x3C0052D6, 0xBFE85D19, 0x3F54BCC8),
    0x0CC000: (0x3C407C46,),
    0x0CC008: (
        0x3CF56350, 0x3F12F5B9, 0x3D756350, 0xBFBA24A7, 0x3DB80A7C, 0x3B8052DA,
        0x3C407C47, 0x3C0052DA,
    ),
}
INIT_WITNESSES = {
    0x0CBC44: (0x200DEAD8,),
    0x0CBC4C: (0x200DEAD0, 0x200DEADC, 0x200DEAD4),
}
REFS = {
    0x0C0E3BF0: 0x0CBC44,
    0x0C0E3BF6: 0x0CBC4C,
    0x0C0E3BFC: 0x0CBC50,
    0x0C0E3BFE: 0x0CBC54,
    0x0C0E3CBC: 0x0CBFB4,
    0x0C0E3CC0: 0x0CBFB8,
    0x0C0E3CC4: 0x0CBFBC,
    0x0C0E3CC8: 0x0CBFC0,
    0x0C0E3E04: 0x0CC000,
    0x0C0E40B6: 0x0CC008,
    0x0C0E40BA: 0x0CC00C,
    0x0C0E40C2: 0x0CC010,
    0x0C0E40C6: 0x0CC014,
    0x0C0E40DA: 0x0CC018,
    0x0C0E411A: 0x0CC01C,
    0x0C0E4122: 0x0CC020,
    0x0C0E412E: 0x0CC024,
    0x0C0E3C6C: 0x0CBF9C,
    0x0C0E3CF8: 0x0CBFD8,
    0x0C0E3D00: 0x0CBFE0,
    0x0C0E3D08: 0x0CBFE4,
    0x0C0E3D10: 0x0CBFE8,
    0x0C0E3F36: 0x0CBFD8,
    0x0C0E3F3C: 0x0CBFE0,
    0x0C0E3F42: 0x0CBFE4,
    0x0C0E3F48: 0x0CBFE8,
}
OPS = """
0c0e3bb2 movs r2, #0
0c0e3bf4 str r2, [r3]
0c0e3bfa str r2, [r3]
0c0e3c00 str r2, [r1]
0c0e3c02 str r2, [r3]
0c0e3568 ldr.w r2, [r0, #0xb5c]
0c0e356c mov r0, r1
0c0e356e mov r1, r3
0c0e3570 bl #0xc0e3c6c
0c0e3c72 umull r3, r2, r3, r2
0c0e3c76 lsr.w ip, r2, #9
0c0e3c7a udiv lr, r1, ip
0c0e3c82 mls r2, ip, lr, r1
0c0e3c88 cmp r2, #0
0c0e3cd4 mov fp, r2
0c0e3cfc vldr s9, [r3]
0c0e3d04 vldr s8, [r3]
0c0e3d0c vldr s14, [r3]
0c0e3d14 vldr s20, [r3]
0c0e3d3a lsl.w r7, ip, #2
0c0e3dd0 vmul.f32 s11, s6, s10
0c0e3dd4 cmp.w ip, #1
0c0e3dd8 vmul.f32 s15, s11, s15
0c0e3ddc beq.w #0xc0e3f78
0c0e3de0 cmp.w ip, #2
0c0e3de4 beq.w #0xc0e40b6
0c0e3de8 cmp.w ip, #6
0c0e3dec beq.w #0xc0e411a
0c0e3df0 cmp.w ip, #0xc
0c0e3df8 vnmul.f32 s19, s13, s14
0c0e3dfc vmul.f32 s11, s8, s7
0c0e3e00 vfma.f32 s19, s9, s7
0c0e3e08 vfma.f32 s11, s9, s1
0c0e3e10 vmul.f32 s19, s15, s21
0c0e3e14 vfms.f32 s11, s14, s12
0c0e3e1c vfms.f32 s11, s20, s13
0c0e3e20 vfma.f32 s14, s15, s7
0c0e3e24 vadd.f32 s19, s19, s22
0c0e3e28 vfma.f32 s11, s15, s7
0c0e3e30 vmov.f32 s8, s15
0c0e3e34 vmov.f32 s9, s15
0c0e3e3c vfms.f32 s20, s11, s13
0c0e3e40 vfms.f32 s15, s11, s12
0c0e3e44 vstr s11, [r0]
0c0e3e50 vfms.f32 s20, s15, s12
0c0e3e58 vstr s15, [r0, #4]
0c0e3e74 vstr s15, [r0, #0xc]
0c0e3e84 vstr s19, [r0, #0x10]
0c0e3e94 vstr s11, [r0, #0x14]
0c0e3ea4 vstr s15, [r0, #0x18]
0c0e3eb0 vstr s20, [r0, #8]
0c0e3ecc vfms.f32 s14, s20, s12
0c0e3ed0 mov.w fp, #1
0c0e3ed4 vstr s19, [r0, #0x1c]
0c0e3ed8 vstr s11, [r0, #0x20]
0c0e3edc vstr s15, [r0, #0x24]
0c0e3ee0 vstr s20, [r0, #0x28]
0c0e3ee4 vstr s14, [r0, #0x2c]
0c0e3ee8 adds r2, #1
0c0e3eea cmp lr, r2
0c0e3eec add r0, r7
0c0e3eee bhi.w #0xc0e3d3e
0c0e3f30 cmp.w fp, #0
0c0e3f34 beq #0xc0e3f4e
0c0e3f38 vstr s9, [r3]
0c0e3f3e vstr s8, [r3]
0c0e3f44 vstr s14, [r3]
0c0e3f4a vstr s20, [r3]
0c0e3f78 vstr s15, [r0]
0c0e3f7c b #0xc0e3ee8
0c0e40be vmul.f32 s11, s8, s21
0c0e40ca vnmul.f32 s19, s23, s14
0c0e40ce vfma.f32 s11, s9, s25
0c0e40d2 vfma.f32 s19, s9, s21
0c0e40d6 vfms.f32 s11, s14, s22
0c0e40de vfms.f32 s11, s20, s23
0c0e40e6 vfma.f32 s11, s15, s21
0c0e40ea vfma.f32 s14, s15, s24
0c0e40ee vfms.f32 s14, s11, s22
0c0e40f2 mov.w fp, #1
0c0e40f6 vmov.f32 s8, s15
0c0e40fa vmov.f32 s9, s15
0c0e40fe vmov.f32 s20, s11
0c0e4102 vstr s11, [r0]
0c0e4106 vstr s14, [r0, #4]
0c0e410a b #0xc0e3ee8
0c0e411e vnmul.f32 s19, s13, s14
0c0e4126 vfma.f32 s19, s9, s22
0c0e412a vmul.f32 s11, s8, s22
0c0e4136 vfma.f32 s11, s9, s24
0c0e413a vmul.f32 s19, s15, s21
0c0e413e vfms.f32 s11, s14, s12
0c0e4146 vfms.f32 s11, s20, s13
0c0e414a vfma.f32 s21, s15, s22
0c0e414e vadd.f32 s19, s19, s23
0c0e4152 vfma.f32 s11, s15, s22
0c0e4156 vmov.f32 s8, s15
0c0e415a vmov.f32 s9, s15
0c0e4166 vfms.f32 s15, s11, s12
0c0e416a vfms.f32 s19, s11, s13
0c0e4172 vstr s11, [r0]
0c0e4176 vfms.f32 s14, s15, s13
0c0e417e vstr s15, [r0, #4]
0c0e4182 vfms.f32 s11, s15, s12
0c0e4192 vfms.f32 s15, s11, s12
0c0e41a2 vfms.f32 s14, s20, s12
0c0e41a6 mov.w fp, #1
0c0e41aa vstr s11, [r0, #8]
0c0e41ae vstr s15, [r0, #0xc]
0c0e41b2 vstr s20, [r0, #0x10]
0c0e41b6 vstr s14, [r0, #0x14]
0c0e41ba b #0xc0e3ee8
"""


def require(check, message):
    if not check:
        raise ValueError(f"Evidence mismatch: {message}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(addr):
        off = addr - XIP
        return next(md.disasm(image[off : off + 4], addr, count=1), None)

    for off, words in (DATA | INIT_WITNESSES).items():
        require(unpack_from(f"<{len(words)}I", image, off) == words, f"data at {off:#x}")
    for addr, off in REFS.items():
        i = insn(addr)
        require(i and i.mnemonic.startswith(("ldr", "vldr")), f"literal load at {addr:#x}")
        mem = i.operands[1]
        va = ((addr + 4) & ~3) + mem.mem.disp
        require(
            mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC and va - XIP == off,
            f"literal at {addr:#x}",
        )
    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = insn(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}".rstrip() if i else "undecodable"
        require(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    require(sum(len(row) * 4 for row in DATA.values()) == 72, "typed-byte total")


def from_bits(bits):
    return Q(unpack("<f", pack("<I", bits))[0])


def bits_of(value):
    return unpack("<I", pack("<f", float(value)))[0]


def f32(value):
    """Round these ordinary finite examples by exact distance to nearby words."""
    q = Q(value)
    seed = bits_of(q)
    valid = (w for w in range(max(seed - 1, 0), seed + 2) if (w & 0x7F800000) != 0x7F800000)
    at = min(valid, key=lambda w: (abs(from_bits(w) - q), w & 1))
    return from_bits(at)


def fma(a, b, c):
    return f32(a * b + c)


def coefficients(group_size):
    words = DATA[0x0CC008]
    if group_size == 2:
        b0, a2, b1, a1, edge = map(from_bits, words[:5])
    elif group_size == 6:
        b0, edge, b1 = map(from_bits, words[5:])
        a1, a2 = map(from_bits, DATA[0x0CBFB4][2:])
    else:
        require(group_size == 12, "model group size")
        b0, b1, a1, a2 = map(from_bits, DATA[0x0CBFB4])
        edge = from_bits(DATA[0x0CC000][0])
    return b0, b1, edge, a1, a2


def model(x, state, group_size):
    if group_size == 1:
        return [x], state
    x1, x2, y1, y2 = state
    b0, b1, edge, a1, a2 = coefficients(group_size)
    first = f32(b0 * x2)
    first = fma(b1, x1, first)
    first = fma(-a1, y1, first)
    first = fma(-a2, y2, first)
    first = fma(b0, x, first)
    v = fma(b0, x1, f32(-a2 * y1))
    edge_part = f32(edge * x)
    second = fma(edge, x, v) if group_size == 2 else f32(edge_part + v)
    second = fma(-a1, first, second)
    values = [first, second]
    held = fma(b0, x, edge_part)
    while len(values) < group_size:
        values.append(fma(-a1, values[-1], fma(-a2, values[-2], held)))
    return values, (x, x, values[-1], values[-2])


def check_examples():
    z = (Q(-1, 4), Q(3, 8), Q(1, 16), Q(-3, 16))
    x = Q(5, 8)
    group_sizes = tuple(rate * DATA[0x0CBF9C][0] >> 41 for rate in (8000, 16000, 48000, 96000))
    require(group_sizes == (1, 2, 6, 12), "group size arithmetic")
    require(tuple(divmod(24, k) for k in group_sizes) == ((24, 0), (12, 0), (4, 0), (2, 0)),
            "complete 24-word grouping")
    for group_size in group_sizes:
        cold, _ = model(Q(1), (Q(0),) * 4, group_size)
        require(tuple(map(bits_of, (cold[0], cold[-1]))) == EXPECTED_COLD[group_size], "cold examples")
        y, state = model(x, z, group_size)
        require(len(y) == group_size, "local output length")
        if group_size == 1:
            require(y == [x] and state == z, "direct path preserves histories")
        else:
            require(state == (x, x, y[-1], y[-2]), "four-word update")
            require([bits_of(a) for a in y] == EXPECTED_WARM[group_size], "finite output words")
            b0, b1, edge, *_ = coefficients(group_size)
            require(f32(b0 + b1) == edge, "stored edge coefficient")
            require((f32(2 * b0) == b1) == (group_size != 12), "distinct 12-element numerator")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
        check_examples()
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: ordinary 1/2/6/12-element paths, 72 typed bytes and persistent histories.")


if __name__ == "__main__":
    main()
