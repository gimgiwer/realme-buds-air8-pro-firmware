#!/usr/bin/env python3
"""Replay finite CP8 twiddle arithmetic and compare synthetic transforms, without a device."""

from argparse import ArgumentParser
from collections import Counter
from decimal import ROUND_FLOOR, Decimal, localcontext
from hashlib import sha256
from math import cos, floor, sin
from pathlib import Path
from struct import pack, unpack, unpack_from

import verify_cp8_generated_twiddles as factory
import verify_cp8_r240_numeric_check as stages
import verify_ram2_f64_medium_angle_reduction as reduction
import verify_ram2_f64_trig_kernels as kernels

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"


# SHA-256 of host-generated little-endian pairs, not bytes from the image.
CHECKS = {
    120: ((16, 101, 3), "d998249c75ff7e8270ce41f93dec8944582726da14f9877327094abd99cb207b"),
    240: ((31, 206, 3), "06ccee95b7f72e5f0c154cca3b5479317fec70b3e0235db4fb15d9a1756678a6"),
    480: ((61, 416, 3), "dc3136535d25c8fe5edf0a4b841b996dc88bb71599547dfc40f59e697793d8ef"),
}


def need(test, what):
    if not test:
        raise ValueError(f"Mismatch: {what}")


def decimal_reference(index, size):
    """Independent 48-term series using the exact rational phase for these three sizes."""
    with localcontext() as ctx:
        ctx.prec = 80
        x = -Decimal(13176795 * index) / ((1 << 21) * size)
        xx = -(x * x)
        c = t = Decimal(1)
        s = u = x
        for j in range(1, 48):
            t = t * xx / ((2*j-1) * (2*j))
            u = u * xx / ((2*j) * (2*j+1))
            c += t
            s += u
        return tuple(int((z * 2147483647 + Decimal("0.5")).to_integral_value(rounding=ROUND_FLOOR))
                     for z in (c, s))


def roots(d, size):
    # These are binary64 host operations on normal finite arguments, not a
    # firmware execution or a dump of a runtime workspace.
    const = (*unpack_from("<5d", d, 0x12738), *unpack_from("<2d", d, 0x1294C))
    table = unpack_from("<32I", d, 0x17F1C)
    sc, cc = kernels.load_kernel_constants(d)
    scale, phase = unpack_from("<dd", d, 0x03A630)
    bias = unpack("<d", pack("<II", 0, unpack_from("<I", d, 0x03A640)[0]))[0]
    tw = []
    counts = Counter()
    for j in range(size):
        x = (j * phase) / size
        n, a, b, passes = reduction.reduce_finite(x, const, table)
        if reduction.high(x) <= 0x3FE921FB:
            need(passes == 0, "direct kernel branch")
            sine, cosine = kernels.trig_direct(x, sc, cc)
        else:
            need(passes > 0, "reduced kernel branch")
            sine, cosine = kernels.trig_reduced(n, a, b, sc, cc)
        counts[passes] += 1
        tw.append((floor(cosine * scale + bias), floor(sine * scale + bias)))
    need(all(-2**31 <= word < 2**31 for pair in tw for word in pair), "twiddle word range")
    return tw, counts


def signature(tw):
    return sha256(b"".join(pack("<ii", *p) for p in tw)).hexdigest()


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    for module in (factory, reduction, kernels, stages):
        module.verify(d)
    scale, phase = unpack_from('<dd', d, 0x03A630)
    for size in (120, 480, 240):
        tw, counts = roots(d, size)
        visits, digest = CHECKS[size]
        need(counts == Counter(dict(enumerate(visits))), f"reduction counts for {size}")
        need(signature(tw) == digest, f"rounded pair sequence for {size}")
        # A separate libm comparison uses the *same* widened phase and scale.
        # It is not the ideal-root baseline used in the original stage check.
        for j, pair in enumerate(tw):
            x = phase * j / size
            reference = (floor(cos(x)*scale + 0.5), floor(sin(x)*scale + 0.5))
            need(pair == reference, f"host libm integer comparison: {size}/{j}")
            need(pair == decimal_reference(j, size), f"decimal series at {size}/{j}")
        print(f"R={size}: passes {sorted(counts.items())}; pair digest {signature(tw)}")
    # Only the 240-pair case has a complete joined transform check here.
    need(len(tw) == 240, "240-pair replay")
    ideal = stages.roots()
    for j in (0, 48, 60, 80, 96, 120, 180, 239):
        print(j, tw[j], ideal[j])
    differences = [abs(a-b) for p, q in zip(tw, ideal, strict=True) for a, b in zip(p, q, strict=True)]
    need(sum(bool(x) for x in differences) == 477 and max(differences) == 373,
         "scalar changes against ideal-angle reference")
    print("different scalar words", sum(x != 0 for x in differences), "largest change", max(differences))
    order = d[0x05A6D8:0x05A708]
    for name, vector in stages.vectors():
        y = stages.joined(vector, order, tw)
        baseline = stages.joined(vector, order, ideal)
        direct = stages.dft(vector)
        changed = sum(a != b for a, b in zip(y, baseline, strict=True))
        err = stages.distance(y, direct)
        peak = max(abs(a-b) for p, q in zip(y, baseline, strict=True)
                   for a, b in zip(p, q, strict=True))
        need((changed, peak) == ((28, 1) if name == "mixed" else (0, 0)), f"change count: {name}")
        need(err < 5, f"direct DFT agreement: {name}")
        print(f"{name}: {changed} pairs differ from ideal roots; max component vs DFT {err:.5f}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
