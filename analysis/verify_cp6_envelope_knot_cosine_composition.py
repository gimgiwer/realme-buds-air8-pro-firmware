#!/usr/bin/env python3
"""Check all 16 ordinary CP6 knot stores as a staged inverse cosine operation."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from math import cos, pi, sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC, ARM_REG_R6, ARM_REG_SP
from verify_cp6_envelope_trig_basis import (
    DIGEST,
    POOLS,
    VIEW,
    basis,
    f32,
    require,
    word,
)

# Only the VFP pieces enter the arithmetic proof. The nonnumerical register
# inputs are not followed. The unconditional branch bypasses the literal pool.
NUMERIC = (
    (0x2072C2, 0x20795A),
    (0x20796A, 0x20796E),
    (0x207970, 0x2079E0),
    (0x207A88, 0x207C24),
)
STORES = (
    0x207B7C, 0x207B0C, 0x207ABC, 0x207AD0, 0x207B10, 0x207B14, 0x207AE8, 0x207AC0,
    0x207C18, 0x207AEC, 0x207AD4, 0x207C08, 0x207B38, 0x207AB4, 0x207C1C, 0x207C20,
)
INPUT_REGISTERS = (
    "s31", "s16", "s30", "s29", "s28", "s27", "s26", "s25",
    "s24", "s23", "s22", "s21", "s20", None, "s18",
)


def fword(bits):
    return unpack("<f", pack("<I", bits))[0]


def cword(n, k, transposed=False):
    """Cosine word reduced to the independently checked signed sine grid."""
    phase = (2 * k + 1) * n if transposed else (2 * n + 1) * k
    j = (16 - phase) % 64
    if j > 32:
        j -= 64
    if j > 16:
        j = 32 - j
    if j < -16:
        j = -32 - j
    if abs(j) == 16:
        return word(1.0 if j > 0 else -1.0)
    return word(basis(j))


def verify_dataflow(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def decode(a, b):
        return list(md.disasm(data[a - VIEW:b - VIEW], a))

    branch = decode(0x2079E0, 0x2079E2)
    require(len(branch) == 1 and (branch[0].mnemonic, branch[0].op_str) == ("b", "#0x207a88"),
            "branch over pool")
    keep = decode(0x2072BE, 0x2072C2)
    require(len(keep) == 1 and (keep[0].mnemonic, keep[0].op_str) == ("vstr", "s13, [sp, #4]"),
            "fourteenth term local stack word")
    permitted = {start + 4 * i for start, r in POOLS for i in range(len(r))}
    st = {reg: ("u", j) for j, reg in enumerate(INPUT_REGISTERS, 1) if reg}
    st["s14"], st["s15"] = "dividend", "divisor"
    stack = {4: ("u", 14)}
    knot = {n: ("old", n) for n in range(16)}
    stores = {}
    witness_count = 0

    for a, b in NUMERIC:
        seq = decode(a, b)
        require(seq and all(z.size == 4 for z in seq) and seq[-1].address + 4 == b,
                f"continuous VFP piece {a:#x}")
        for z in seq:
            witness_count += 1
            r = z.reg_name(z.operands[0].reg)
            op = z.mnemonic
            if op in ("vldr", "vstr"):
                m = z.operands[1].mem
                if m.base == ARM_REG_PC:
                    require(op == "vldr", f"PC literal {z.address:#x}")
                    off = ((z.address + 4) & ~3) + m.disp - VIEW
                    require(off in permitted, f"literal in established pools {z.address:#x}")
                    st[r] = unpack_from("<I", data, off)[0]
                    continue
                require(m.base in (ARM_REG_R6, ARM_REG_SP), f"local memory base {z.address:#x}")
                if m.base == ARM_REG_SP:
                    space, slot = stack, m.disp
                else:
                    require(0 <= m.disp < 64 and not m.disp % 4, f"knot offset {z.address:#x}")
                    space, slot = knot, m.disp // 4
                if op == "vldr":
                    st[r] = space.get(slot, ("temporary", m.base, slot))
                else:
                    space[slot] = st[r]
                    if space is knot:
                        require(slot not in stores, f"single knot store {slot}")
                        stores[slot] = z.address
            elif op == "vmov":
                require(z.address == 0x207978 and z.op_str == "s16, r3", "local gain input")
                st[r] = "gain"
            elif op == "vmov.f32":
                st[r] = st[z.reg_name(z.operands[1].reg)]
            else:
                require(op in ("vfma.f32", "vmul.f32", "vdiv.f32"), f"VFP operation {z.address:#x}")
                x, y = (st[z.reg_name(v.reg)] for v in z.operands[1:3])
                st[r] = (op, st[r], x, y) if op == "vfma.f32" else (op, x, y)

    require(witness_count == 554 and tuple(stores[n] for n in range(16)) == STORES,
            "VFP census and natural knot addresses")
    full, half = word(basis(8)), word(basis(16))
    seed = ("vfma.f32", 0, ("vdiv.f32", "dividend", "divisor"), full)
    for n in range(16):
        row = seed
        for k in range(1, 16):
            row = ("vfma.f32", row, ("u", k), cword(n, k))
        expected = ("vfma.f32", ("old", n), "gain", ("vmul.f32", row, half))
        require(knot[n] == expected, f"ordered expression for knot {n}")


def run_fixture():
    def q(num, denom=1):
        return Fraction(f32(Fraction(num, denom)))

    def rnd(v):
        return Fraction(f32(v))

    u = [rnd(q(13, 10) / q(3, 2))] + [q((i * 37 + 5) % 31 - 15, 17) for i in range(1, 16)]
    old = [q(2 * ((i * 19 + 3) % 23) - 23, 7) for i in range(16)]
    g = q(-11, 8)
    seed = rnd(u[0] * Fraction(basis(8)))
    half = Fraction(basis(16))
    require(word(float(u[0])) == 0x3F5DDDDD and word(float(seed)) == 0x3F1CE227,
            "division and common seed")

    def accumulate(n, t=False):
        a = seed
        for k in range(1, 16):
            a = rnd(a + u[k] * Fraction(fword(cword(n, k, t))))
        return a

    out = []
    part = []
    collapse = []
    no_old = []
    transpose = []
    ideal = []
    for n in range(16):
        a = accumulate(n)
        p = rnd(a * half)
        part.append(p)
        out.append(rnd(old[n] + g * p))
        collapse.append(rnd(old[n] + rnd(g * half) * a))
        no_old.append(rnd(g * p))
        transpose.append(rnd(old[n] + g * rnd(half * accumulate(n, t=True))))
        exact = float(u[0]) / sqrt(2)
        exact += sum(float(u[k]) * cos((2 * n + 1) * k * pi / 32) for k in range(1, 16))
        ideal.append(float(old[n]) + float(g) * exact / sqrt(8))
    for xs, tag, digest in (
        (part, "after half-scale", "27e9954482af0619542966103e25037c892b267d59b0276d09ad926b9686ff0f"),
        (out, "final knots", "f36c769a372df5b622f30835b43e6b88687f4f321c010e7db8da00d31fa19226"),
    ):
        require(sha256(pack("<16f", *map(float, xs))).hexdigest() == digest, tag)
    require([i for i in range(16) if out[i] != collapse[i]] == [7, 15], "collapsed scale control")
    require(all(out[i] != no_old[i] and out[i] != transpose[i] for i in range(16)),
            "no-baseline and transposed-cosine controls")
    e = max(abs(float(a) - b) for a, b in zip(out, ideal, strict=True))
    require(1.405e-7 < e < 1.406e-7, "direct double-precision ideal reference")
    print(f"Verified 16 exact staged CP6 knots, 240 signed coefficients, ideal error {e:.10g}.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify_dataflow(args.unpacked.read_bytes())
        run_fixture()
    except (OSError, ValueError, KeyError) as err:
        parser.exit(2, f"{err}\n")


if __name__ == "__main__":
    main()
