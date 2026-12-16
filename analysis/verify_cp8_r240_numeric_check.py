#!/usr/bin/env python3
"""Compare the joined CP8 R=240 stage arithmetic to a normalized DFT on synthetic vectors."""

from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from math import cos, pi, sin
from pathlib import Path

import verify_cp8_radix3_combination as r3
import verify_cp8_radix4_final_combination as r4
import verify_cp8_radix5_input_normalization as prep
import verify_cp8_radix5_symmetric_outputs as r5

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
N = 240


def require(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def roots():
    # Deliberately idealized signed Q31 roots, NOT reconstructed firmware
    # trigonometric output. This isolates indexing, signs and stage scaling.
    def q(x):
        return max(-(1 << 31), min((1 << 31) - 1, round(x * (1 << 31))))
    return [(q(cos(-2*pi*j/N)), q(sin(-2*pi*j/N))) for j in range(N)]


def joined(x, order, tw):
    work = []
    for p in order:
        rows = [prep.scale(x[p + 48*j]) for j in range(5)]
        rotated = [rows[0], *(prep.multiply(z, tw[0]) for z in rows[1:])]
        _, _, output = r5.radix5(rotated, tw[48], tw[96])
        work.extend(output)

    # Disjoint groups permit a stage-at-a-time replay of the nested schedule.
    for block in range(0, N, 15):
        for k in range(5):
            ix = [block + k + 5*j for j in range(3)]
            y = r3.butterfly(*(work[t] for t in ix), tw[16*k], tw[32*k], tw[80][1])
            for t, pair in zip(ix, y, strict=True):
                work[t] = pair
    for stride, step in ((15, 4), (60, 1)):
        for block in range(0, N, 4*stride):
            for k in range(stride):
                ix = [block + k + stride*j for j in range(4)]
                w = [tw[step*k*j] for j in (1, 2, 3)]
                y = r4.butterfly([work[t] for t in ix], w, 0)
                for t, pair in zip(ix, y, strict=True):
                    work[t] = pair
    return work


def dft(x):
    # Independent host double-precision reference, no stage functions or permutation.
    w = [exp(-2j*pi*j/N) for j in range(N)]
    return [sum(complex(*p) * w[(n*k) % N] for n, p in enumerate(x)) / N for k in range(N)]


def vectors():
    impulse = [(0, 0)] * N
    impulse[17] = (1 << 23, -(1 << 22))
    yield "shifted impulse", impulse
    yield "constant", [(1 << 20, -(1 << 19))] * N
    yield "quarter cycle", [(1 << 20, 0), (0, 1 << 20), (-(1 << 20), 0), (0, -(1 << 20))] * 60
    yield "mixed", [((7919*n*n + 23*n + 17) % 2000003 - 1000001,
                     (1607*n*n + 333*n + 101) % 1999999 - 999999) for n in range(N)]


def distance(actual, reference):
    return max(max(abs(p[0]-q.real), abs(p[1]-q.imag))
               for p, q in zip(actual, reference, strict=True))


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    for step in (prep, r5, r3, r4):
        step.verify(d)
    order = d[0x05A6D8:0x05A708]
    require(list(order) == [i+j+16*k for i in range(4) for j in range(0, 16, 4)
                            for k in range(3)], "240-case gather order")
    require(sorted(p+48*j for p in order for j in range(5)) == list(range(N)), "gather census")
    tw = roots()
    for name, x in vectors():
        y = joined(x, order, tw)
        reference = dft(x)
        delta = distance(y, reference)
        print(f"{name}: max absolute component difference {delta:.5f} integer units")
        require(delta < 5, f"joined stage comparison: {name}")
        if name == "constant":
            require(y[0] == (1048572, -524292), "constant-vector DC")
        if name == "quarter cycle":
            require(y[60] == (1048574, 0), "positive quarter-cycle bin")
            require(max(range(N), key=lambda k: abs(complex(*y[k]))) == 60, "positive frequency sign")
        if name == "mixed":
            wrong = joined(x, list(range(48)), tw)
            control = distance(wrong, reference)
            print(f"mixed, identity-order control: {control:.5f} integer units")
            require(control > 10000, "identity-order control differs from reference")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
