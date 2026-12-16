#!/usr/bin/env python3
"""Verify the composition of the finite spatial delay stages on synthetic blocks."""
from argparse import ArgumentParser
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from verify_xip_f32_eq_trig_kernels import bits, f, rn
from verify_xip_spatial_delay_pair_mix import pair
from verify_xip_spatial_delay_pair_mix import verify as verify_pairs
from verify_xip_spatial_delay_prefilter import advance, replay
from verify_xip_spatial_delay_prefilter import verify as verify_prefilter
from verify_xip_spatial_delay_rings import step
from verify_xip_spatial_delay_rings import verify as verify_rings

N = 128
DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
EXPECTED = (
    (
        (0xBCB1F5D3, 0x3C91C4A7, 0x3D6BA0C9, 0x3D377E85, 0x3DF90F2F, 0xBD28CD43),
        (272, 225, 87, 272, 2, 0),
        (0x3DC00000, 0xBDA00000, 0xBCB5854D, 0xBD1B48FF),
        "2ff5c7aa25ab725a2de7bad66717877af9c8b48e69c083bee72aed5f1aff37b2",
        "f4377ff3cd74753cd008e8b0ebbe8ac014eeb409df0e4d09d429ed7be25f2d6b",
        "b70877d15f0d15cffea01d918a8816d8e3abdb13315ec59034cc696074eeb1ea",
    ),
    (
        (0x3D88A816, 0xBD7EF852, 0xBCDAB707, 0xBDDF70CB, 0xBADAF0F0, 0x3E0BCEE6),
        (144, 97, 174, 144, 4, 0),
        (0x3E100000, 0xBD000000, 0x3D0C431B, 0x3BBD7F0E),
        "15258b7ae5028baba88960ce616860523de96370e7bb933a97aead5816d7dcc4",
        "c1a44e74bc9d9bb992261181e86def82996b2df0e2171266fdb17f2133541064",
        "4649d601f92ba1a3f128d1f77c43c9b7f724959dcec2f4d8b753dfde4effd875",
    ),
)


@dataclass
class Work:
    prefix: list
    cells: list
    cursor: list
    history: tuple


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def operands(image):
    prefix = unpack_from("<3i", image, 0x23DC34)
    lens = unpack_from("<6i", image, 0x23DC40)
    require(prefix == (115, 215, 215), "working prefix lengths")
    require(lens == (400, 353, 215, 400, 130, 400), "stock allocated ring lengths")
    k = unpack_from("<f", image, 0x0C724C)[0]
    gain = tuple(rn(k * v) for v in unpack_from("<5f", image, 0x23DC60))
    require(tuple(map(bits, gain)) == (0x3F000000, 0x3ECCCCCC, 0x3F000000, 0x3F028F5C, 0x3E999999),
            "five installed mix and drive scalars")
    return prefix, lens, gain, unpack_from("<5f", image, 0x0C86D4)


def setup(prefix, lens):
    return Work(
        [[((3 * i + 5 * j) % 13 - 6) / 128 for i in range(k)] for j, k in enumerate(prefix)],
        [[0.0] * n for n in lens],
        [0] * len(lens),
        (0.0,) * 4,
    )


def inputs(b):
    def lane(m, j, s, q, c, scale):
        return [((m * i + j + s * b) % q - c) / scale for i in range(N)]
    return (lane(7, 3, 5, 23, 11, 64), lane(11, 5, 3, 19, 9, 64),
            lane(5, 2, 7, 17, 8, 128))


def block(work, inp, prefix, gain, coef, *, appended_pairs=False):
    a, b, d = inp
    p1, p2, p3 = (p + x for p, x in zip(work.prefix, (a, a, b), strict=True))
    k3 = prefix[2]
    filtered, attenuated, saved, _ = replay(b, d, work.history, coef)
    p3[k3:] = map(f, filtered)
    work.history = tuple(map(f, saved))

    out = list(map(f, attenuated))
    l = work.cursor
    r = work.cells
    for i, v in enumerate(out):
        l[0], out[i] = step(r[0], 0, l[0], p1[i], p3[k3 + i], v, gain[0])

    for i, v in enumerate(out):
        for j, p in ((1, p2), (3, p3)):
            ka, kb = l[j] // 4, l[j+1] // 4
            x = p[prefix[(j+1)//2] + i] if appended_pairs else p[i]
            r[j][ka], r[j+1][kb], v = pair(r[j][ka], r[j+1][kb], x, gain[j], gain[j+1], v)
            l[j] = (l[j] - 4) % (4 * len(r[j]))
            l[j+1] = (l[j+1] - 4) % (4 * len(r[j+1]))
        out[i] = v

    work.prefix = [advance(p, N, k) for p, k in zip((p1, p2, p3), prefix, strict=True)]
    return out


def h(words):
    return sha256(b"".join(pack("<f", x) for x in words)).hexdigest()


def summary(work, out):
    return (
        tuple(bits(out[i]) for i in (0, 2, 87, 114, 115, 127)),
        tuple(p // 4 for p in work.cursor),
        tuple(bits(x) for x in work.history),
        h(out),
        h(x for p in work.prefix for x in p),
        h(x for r in work.cells for x in r),
    )


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    # These checks anchor append, join, both ring/copy loops and bounded stack usage.
    verify_prefilter(image)
    verify_rings(image)
    verify_pairs(image)
    prefix, lens, gain, coef = operands(image)
    work = setup(prefix, lens)
    first = block(work, inputs(0), prefix, gain, coef)
    first_summary = summary(work, first)
    require(work.prefix[0] == inputs(0)[0][13:], "first prefix keeps only the last 115 appended words")
    require(work.prefix[1][87:] == inputs(0)[0], "second prefix keeps 87 old words then the append")
    require(first_summary[1] == (272, 225, 87, 272, 2, 0), "first block cursors")
    second = block(work, inputs(1), prefix, gain, coef)
    second_summary = summary(work, second)
    require(second_summary[1] == (144, 97, 174, 144, 4, 0), "second block cursors")
    require(all(x == 0.0 for x in work.cells[5]), "sixth ring remains untouched in this stage")
    require((first_summary, second_summary) == EXPECTED, "two synthetic block snapshots")
    require((bits(work.cells[4][0]), bits(work.cells[2][0])) == (0xBCC3D70A, 0x3D533332),
            "second-visit cell-zero writes")

    def intervening(keep_prefix=True, appended_pairs=False):
        trial = setup(prefix, lens)
        block(trial, inputs(0), prefix, gain, coef)
        if not keep_prefix:
            trial.prefix = setup(prefix, lens).prefix
        return block(trial, inputs(1), prefix, gain, coef, appended_pairs=appended_pairs)

    require(bits(intervening(appended_pairs=True)[0]) == 0x3DA7A55F, "append-for-head counterexample")
    require(bits(intervening(keep_prefix=False)[0]) == 0x3CC1796D, "reset-only-prefix counterexample")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Spatial delay block replay verification failed: {error}\n")
    print("ok: two finite spatial delay blocks and exact retained state")


if __name__ == "__main__":
    main()
