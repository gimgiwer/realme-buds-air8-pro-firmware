#!/usr/bin/env python3
"""Replay two synthetic CP8 blocks, compare the ordinary overlap with a direct inverse transform."""

from argparse import ArgumentParser
from hashlib import sha256
from math import cos, fsum, pi, sin
from pathlib import Path
from struct import pack, unpack_from

import verify_cp8_overlap_reconstruction as overlap
import verify_cp8_r240_twiddle_replay as factory
import verify_cp8_real_synthesis_dct as real
import verify_cp8_synthesis_rotations as turns
import verify_cp8_window_coefficient_quantization as win
import verify_ram2_f64_medium_angle_reduction as reduction
import verify_ram2_f64_trig_kernels as kernels


def window(d, width):
    const = (*unpack_from("<5d", d, 0x12738), *unpack_from("<2d", d, 0x1294C))
    table = unpack_from("<32I", d, 0x17F1C)
    sc, cc = kernels.load_kernel_constants(d)
    f = win.f32
    k = unpack_from("<f", d, 0x400A4)[0]
    h = unpack_from("<d", d, 0x40090)[0]

    def sine(x):
        n, a, b, passes = reduction.reduce_finite(x, const, table)
        result = (
            kernels.trig_direct(x, sc, cc) if not passes else kernels.trig_reduced(n, a, b, sc, cc)
        )
        return result[0]

    words = []
    for i in range(width):
        a = f(f(f(i + 0.5) * k) / width)
        s = sine(a)
        y = win.quantize(f(sine((s * h) * s)))
        need(y == win.quantize(f(sin((sin(a) * h) * sin(a)))), "window: host sine comparison")
        words.append(y)
    return words


def full(x):
    p = len(x)
    c = [cos(pi / (4 * p) * j) for j in range(8 * p)]
    return [
        fsum(x[i] * c[((2 * i + 1) * (2 * j + p + 1)) % (8 * p)] for i in range(p))
        for j in range(2 * p)
    ]


def splice(t, h, weights):
    p, w = len(t) // 2, len(weights)
    start = (p - w) // 2
    new = t[start : start + p]
    for j in range(w):
        new[j] = turns.q31(h[j] * weights[w - 1 - j] + t[start + j] * weights[j])
    return new, t[start + p : start + p + w]


need = real.need
# Absolute squared-norm residual in integer units, followed by peaks for A, B and B without history.
EXPECTED = {
    120: (
        1170797641728,
        167.23804396,
        391.79126337,
        4179622.35094394,
        "52bd2be90ad8e88d2a98261708b2971f49ed16075b75c53f5bc5e16c7b14649f",
        "c9597d36a2ab8651c91959010cf54baebe773bfd2cd0b9692b8ccd97bea131d4",
    ),
    240: (
        1017308135424,
        339.77381374,
        885.13888363,
        4192285.72646526,
        "83f4588c476682aedd1cfc8c1b544302703f6d1c6636351516f3eb88d27813bd",
        "1488e17e20fb7971e36f24d7818171f2e295b78cb080549198de05cf36987caf",
    ),
    480: (
        1156393746432,
        727.38300633,
        1966.68645950,
        4193464.29755056,
        "c3f894e950b684c661505866a3cceeff82b751a081963ea3536f10dba19a5be2",
        "b3a1b7d47407c831d0ee83d0fd86b3019fbf512b518333f041b38f343716d521",
    ),
}


def peak(a, b):
    return max(abs(x - y) for x, y in zip(a, b, strict=True))


def verify(d):
    need(sha256(d).hexdigest() == real.DIGEST, "unpacked image SHA-256")
    real.verify(d)
    win.verify(d)
    overlap.verify(d)
    ratio = unpack_from("<I", d, 0x3D768)[0]
    for size, off in ((120, 0x5A6C0), (240, 0x5A6D8), (480, 0x5A708)):
        expected = EXPECTED[size]
        p, n, w = win.setup(400 * size, 50, ratio)
        need((p, n, w) == (2 * size, 4 * size, 4 * size // 5), "constructor")
        start = n // 4 - w // 2
        table = window(d, w)
        norm = [abs(table[j] ** 2 + table[-1 - j] ** 2 - (1 << 62)) for j in range(w)]
        need(min(norm) > 0 and max(norm) == expected[0], "window squared-norm differences")
        print(f"R={size}: P={p}, W={w}, L={start}, worst norm residual={max(norm) / (1 << 62):.9g}")
        pre = real.coefficients(d, size, 0.25)
        post = real.coefficients(d, size, 0)
        tw = factory.roots(d, size)[0]
        tables = (pre, post, tw)
        perm = d[off : off + size // 5]
        imp = [0] * p
        imp[17] = 1 << 22
        mixed = [(7919 * i * i + 23 * i + 17) % 2000003 - 1000001 for i in range(p)]
        hist = [0] * w
        old = [0.0] * w
        win64 = [sin(pi / 2 * sin(pi / 2 * (i + 0.5) / w) ** 2) for i in range(w)]
        for block, x in enumerate((imp, mixed)):
            u = real.synth(x, tables, perm)
            t = turns.expand(u)
            direct = full(x)
            need(
                abs(peak(t, direct) - real.ERRORS[size][block]) < 1e-4, "expanded 2P inverse cosine"
            )
            y, hist = splice(t, hist, table)
            need(
                len(y) == p and len(hist) == w and y[w:] == t[start + w : start + p],
                "unmixed suffix",
            )
            need(
                sha256(pack(f"<{p + w}i", *y, *hist)).hexdigest() == expected[4 + block],
                "signed output followed by history",
            )
            ref = direct[start : start + p]
            for i in range(w):
                ref[i] = ref[i] * win64[i] + old[i] * win64[w - 1 - i]
            old = direct[start + p : start + p + w]
            err = peak(y, ref)
            need(abs(err - expected[1 + block]) < 1e-4, "windowed direct reference")
            print(
                f"  block {block}: peak={err:.5f}; first output={y[0]}, first saved word={hist[0]}"
            )
            if block:
                wrong, _ = splice(t, [0] * w, table)
                ctrl = peak(wrong, ref)
                need(abs(ctrl - expected[3]) < 1e-4 and wrong[w:] == y[w:], "zero prior history")
                print(f"  no prior history: peak={ctrl:.5f}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
