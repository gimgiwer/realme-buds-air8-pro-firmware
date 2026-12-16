#!/usr/bin/env python3
"""Replay ordinary CP6 generated binary32 rotations and check ideal DCT-IV geometry."""

from argparse import ArgumentParser
from decimal import Decimal as D
from decimal import localcontext
from hashlib import sha256
from math import cos, fsum, pi, sqrt
from pathlib import Path
from struct import pack, unpack_from

import verify_cp6_numeric_tables as setup
import verify_cp6_r110_joined_transform as core110
import verify_cp6_r120_joined_transform as core120
import verify_cp6_r120_rotation_wrapper as wrap
import verify_xip_f32_eq_trig_kernels as trig
import verify_xip_f32_medium_angle_reduction as reduction
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

rn, word, f = trig.rn, trig.bits, trig.f
PI_WORD = 0xC0490FDB
EXPECTED = {
    220: (
        (0x4127CF36, 0x3DC344E6, ((55, 55, 0), (55, 55, 0)), 47, (19, 20)),
        "ace19a351f9a7f317e109e68d3eb070157d67c325a953732fe1aa8be7a7d6b46",
        "7f8935af0237176c77b70e2531e0fbec065bcf81a8f2c63767e01a02d3afa9e2",
        (1.3348928473e-8, 2.2481000599e-6, 0.07419680268),
    ),
    240: (
        (0x412F456F, 0x3DBAF4BA, ((60, 60, 0), (60, 60, 0)), 32, (23, 26)),
        "65059ab05547fddf2ef8b1be33dccc8599dd75078c49d3d929e83eb849107b92",
        "fe455643fd2ed56010561c339d01e2984b5873e6343a5916c11e7f0192c5e826",
        (1.1233254191e-8, 3.4734437353e-6, 0.06380777747),
    ),
}
KEEP = {
    0x00208294: "vmov.f32 s20, #2.500000e-01",
    0x00208298: "vcvt.f32.s32 s16, s15",
    0x002082A4: "vcvt.f32.s32 s15, s15",
    0x002082A8: "vadd.f32 s14, s15, s20",
    0x002082AC: "vmul.f32 s14, s14, s19",
    0x002082B0: "vdiv.f32 s18, s14, s16",
    0x002082B4: "vmul.f32 s15, s15, s19",
    0x002082BC: "vdiv.f32 s17, s15, s16",
    0x00203A84: "cmp r1, #0xdc",
    0x00203A86: "beq #0x203b1e",
    0x00203A88: "cmp r1, #0xf0",
    0x00203A8A: "beq.w #0x204ee6",
}


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def load_trig(d):
    # Existing, independently pinned finite wrapper and reducer groups.
    lim0, lim1, p1, near, t1, lim2 = unpack_from("<6I", d, 0x19B270)
    p2, t2, inv, _, p3, t3 = unpack_from("<6I", d, 0x19B290)
    const = lim0, lim1, f(p1), near, f(t1), lim2, f(p2), f(t2), f(inv), f(p3), f(t3)
    table = unpack_from("<32I", d, 0x0180BC)
    cc, cs = unpack_from("<6f", d, 0x19BBD4), unpack_from("<7f", d, 0x19C2E4)
    clo, chi = unpack_from("<2I", d, 0x19BBEC)
    return const, table, cc, cs, clo, chi


def rotation(a, lookup):
    const, table, cc, cs, clo, chi = lookup
    n, x, y, passes = reduction.reduce_finite(a, const, table)
    need(n in (-1, 0) and passes in (0, 1, 2), "ordinary direct/near phase only")
    c = trig.cosine_kernel(x, y, cc, clo, chi)
    s = trig.sine_kernel(x, y, int(passes != 0), cs)
    return ((c, s) if not n else (s, -c)), passes


def reference_pair(a):
    # Independent high-precision Taylor reference on |a| < pi/2. Keep the
    # input's signed zero, which a series alone need not preserve.
    if not a:
        return 1.0, a
    with localcontext() as ctx:
        ctx.prec = 70
        t = D(a)
        z = -(t * t)
        s, c = t, D(1)
        sine_term, cosine_term = s, c
        for j in range(1, 50):
            sine_term *= z / ((2 * j) * (2 * j + 1))
            cosine_term *= z / ((2 * j - 1) * (2 * j))
            s += sine_term
            c += cosine_term

    def nearer(value):
        dst = word(float(value))
        return f(min(
            (dst - 1, dst, dst + 1),
            key=lambda k: (abs(D(f(k)) - value), k & 1),
        ))

    with localcontext() as ctx:
        ctx.prec = 70
        return nearer(c), nearer(s)


def coefficients(d, n, offset, divide_first=False):
    k = unpack_from("<f", d, 0x0348EC)[0]
    lookup = load_trig(d)
    row, path, angles = [], [], []
    for i in range(n // 2):
        numerator = rn(rn(i) + offset)
        a = rn(rn(k / rn(n)) * numerator) if divide_first else rn(rn(numerator * k) / rn(n))
        col, passes = rotation(a, lookup)
        row.append(col)
        path.append(passes)
        angles.append(a)
    return row, path, angles


def replay(x, d, pre, post):
    n = len(x)
    r = n // 2
    sim = core110 if n == 220 else core120
    need(r in (110, 120), "nominal transform size")
    paired = [wrap.rotate((x[2 * i], x[n - 1 - 2 * i]), pre[i]) for i in range(r)]
    transformed = sim.join(paired, d)
    scale = rn(1 / rn(sqrt(r)))
    result = [None] * n
    for i, val in enumerate(transformed):
        re, im = wrap.rotate(val, post[i])
        result[2 * i], result[n - 1 - 2 * i] = rn(re * scale), -rn(im * scale)
    return result


def direct_dct4(x):
    n = len(x)
    c = [cos(pi * j / (4 * n)) for j in range(8 * n)]
    return [
        sqrt(2 / n) * fsum(v * c[(2 * j + 1) * (2 * k + 1) % (8 * n)] for j, v in enumerate(x))
        for k in range(n)
    ]


def wordsig(rows):
    flat = [x for row in rows for x in row]
    return sha256(pack(f"<{len(flat)}f", *flat)).hexdigest()


def peak(a, b):
    return max(abs(x - y) for x, y in zip(a, b, strict=True))


def count_changes(a, b):
    return sum(word(x) != word(y) for x, y in zip(a, b, strict=True))


def collect(d, n):
    pre, pre_paths, pre_angles = coefficients(d, n, 0.25)
    post, post_paths, post_angles = coefficients(d, n, 0.0)
    wrong_round, _, incorrect_angles = coefficients(d, n, 0.25, divide_first=True)
    if n == 220:
        need((word(pre_angles[4]), word(incorrect_angles[4]), word(pre[4][1]),
              word(wrong_round[4][1])) == (0xBD7895EF, 0xBD7895EE, 0xBD786EE0, 0xBD786EDF),
             "divide-first sine word differs at pre index 4")
    comparisons = []
    for cols, angles in ((pre, pre_angles), (post, post_angles)):
        diffs = [abs(word(a) - word(b))
                 for col, angle in zip(cols, angles, strict=True)
                 for a, b in zip(col, reference_pair(angle), strict=True)]
        need(max(diffs) == 1, "stock kernel replay differs by at most one representable step")
        comparisons.append(sum(v != 0 for v in diffs))
    need(tuple(map(word, post[0])) == (0x3F800000, 0x80000000), "cosine 1 and negative-zero sine")
    r = n // 2
    impulse = [1.0 if i == n - 1 else 0.0 for i in range(n)]
    mixed = [rn(((63 * i * i + 13 * i + 9) % 137 - 68) / 8) for i in range(n)]
    y0 = replay(impulse, d, pre, post)
    y1 = replay(mixed, d, pre, post)
    ideal0, ideal1 = direct_dct4(impulse), direct_dct4(mixed)
    need(peak(direct_dct4(ideal1), mixed) < 3e-13, "ideal orthonormal DCT-IV involution")
    errors = peak(y0, ideal0), peak(y1, ideal1), peak(replay(mixed, d, post, post), ideal1)
    sizes = tuple(tuple(p.count(j) for j in range(3)) for p in (pre_paths, post_paths))
    changes = sum(count_changes(x, y) for x, y in zip(pre, wrong_round, strict=True))
    changed = (word(rn(sqrt(r))), word(rn(1 / rn(sqrt(r)))), sizes, changes, tuple(comparisons))
    links = wordsig([*pre, *post]), wordsig([y0, y1])
    return changed, links, errors


def verify(d):
    need(sha256(d).hexdigest() == setup.DIGEST, "unpacked image SHA-256")
    need(unpack_from("<I", d, 0x0348EC)[0] == PI_WORD, "binary32 negative pi")
    setup.verify(d)
    trig.verify(d)
    reduction.verify(d)
    wrap.verify(d)
    core110.verify(d)
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    for addr, expected in KEEP.items():
        off = addr - wrap.VIEW
        op = next(dis.disasm(d[off : off + 4], addr, count=1), None)
        need(op is not None and f"{op.mnemonic} {op.op_str}" == expected, f"at {addr:#x}")
    for n in (220, 240):
        counts, links, errors = collect(d, n)
        summary, coeff_digest, replay_digest, target_errors = EXPECTED[n]
        need(counts == summary, f"N={n}: scale, branches and reference comparisons")
        need(links == (coeff_digest, replay_digest), f"N={n}: coefficient and replay fingerprints")
        need(all(abs(x - y) < 1e-10 for x, y in zip(errors, target_errors, strict=True)),
             f"N={n}: ideal DCT-IV reference and omitted-offset control")
        print(f"N={n}: {counts[3]} changed pre words if divided first, "
              f"max DCT-IV differences {errors[0]:.10g}, {errors[1]:.10g}; "
              f"no-quarter control {errors[2]:.10g}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
