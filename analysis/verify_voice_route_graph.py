#!/usr/bin/env python3
"""Join the two stock voice route tables by key, not by descriptor order."""

from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from map_firmware import DIGEST, FLASH


def need(ok, what):
    if not ok:
        raise ValueError(what)


def ports(data, address, count):
    # The per-table checks establish the 10-byte stride and halfword layout.
    return [unpack_from("<5H", data, address - FLASH + 10 * i) for i in range(count)]


def modules(data, start, count):
    result = {}
    for p in range(start, start + 24 * count, 24):
        _, module, _, address, n = unpack_from("<4IH", data, p)
        need(module not in result, "duplicate module ID")
        result[module] = ports(data, address, n)
    return result


def join(mods, expected, boundary, label):
    producers = {}
    inputs = []
    for module, rows in mods.items():
        for tag, stream, domain, fmt, _ in rows:
            key = stream, domain
            if tag == 0:
                inputs.append((module, key, fmt))
            else:
                need(tag == 1 and key not in producers, "ambiguous output key")
                producers[key] = (module, fmt)

    edges = Counter()
    consumed = set()
    external = set()
    for module, key, fmt in inputs:
        if key in producers:
            producer, output_fmt = producers[key]
            need(fmt == output_fmt, f"{label} format disagreement at {key}")
            consumed.add(key)
            edges[producer, module] += 1
        else:
            external.add(key)
            edges[None, module] += 1
    for key in producers.keys() - consumed:
        edges[producers[key][0], None] += 1
    need(edges == Counter(expected), f"{label} dependency counts")
    need((external, producers.keys() - consumed) == boundary, f"{label} boundary keys")
    return edges


def lane_order(data, xip):
    # A..E are local symbols from verify_ram1_voice_pcm_handoff, not microphone IDs.
    names = {0x200FE904: "A", 0x200FE704: "B", 0x200FEF04: "C",
             0x200FED04: "D", 0x200FF104: "E"}
    near = unpack_from("<4I", data, 0x2060A0)
    far = unpack_from("<I", data, 0x0E8280)
    caller = "".join(names[p] for p in near + far)
    header = unpack_from("<I", data, 0x024A44)[0] - FLASH
    addr, _, ni, no = unpack_from("<I3H", data, header)
    need((ni, no) == (5, 1), "voice boundary dimensions")
    boundary = ports(data, addr, ni + no)
    need([row[0] for row in boundary] == [0] * ni + [1], "voice boundary directions")
    need(boundary[-1][1:4] == (0x1400, 0, 0x403), "voice boundary result")
    by_key = {row[1:3]: symbol for row, symbol in zip(boundary[:ni], caller, strict=True)}
    need(len(by_key) == ni, "duplicate ingress key")
    result = {"caller": caller}
    for module, name in [(0x10C00, "scene"), (0x300, "conversion"), (0x10000, "STFT"), (0x20000, "LEC")]:
        rows = xip[module]
        inputs = [r[1:3] for r in rows if r[0] == 0]
        order = "".join(by_key[key] for key in inputs)
        result[name] = order
        # Both modules explicitly pair input i with output K+i; no such
        # inference about one-to-one pairing is made past the LEC inputs.
        if module in (0x300, 0x10000):
            outputs = [r[1:3] for r in rows if r[0] == 1]
            by_key = dict(zip(outputs, order, strict=True))
    need(tuple(result.values()) == ("ABCED", "C", "CABED", "CABED", "BCEAD"),
         "logical plane ordering across the voice graph")
    return result


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "wrong unpacked SHA-256")
    xip = modules(data, 0x206E48, 8)
    cp = modules(data, 0x206D0C, 2)
    address, n = unpack_from("<IH", data, 0x206DD4)
    interface = ports(data, address, n)
    need(n == 6 and [r[:4] for r in xip[0x100]] == [r[:4] for r in interface],
         "placeholder/interface port order")
    need(xip[0x100][-1][4] == 0 and interface[-1][4] == 4, "distinct group words")

    xip_edges = join(xip, {
        (None, 0x10C00): 1, (None, 0x300): 5, (0x300, 0x10000): 5,
        (0x10000, 0x20000): 5, (0x20000, 0x100): 5, (0x100, 0x10010): 1,
        (0x10010, 0x10B00): 1, (0x10B00, 0x10800): 1, (0x10800, None): 1,
    }, ({(s, 0) for s in (0, 1, 2, 0x101, 0x200)}, {(0x1400, 0)}), "XIP")
    cp_edges = join(cp, {
        (None, 0x31100): 3, (None, 0x42200): 5,
        (0x31100, 0x42200): 3, (0x42200, None): 1,
    }, tuple({r[1:3] for r in interface if r[0] == t} for t in (0, 1)), "CP0")
    # The LEC reads the analysis outputs in a different order.
    analysis = [r[1:3] for r in xip[0x10000] if r[0] == 1]
    lec = [r[1:3] for r in xip[0x20000] if r[0] == 0]
    need([analysis.index(k) for k in lec] == [2, 0, 3, 1, 4], "LEC port order")
    return {"XIP": xip_edges, "CP0": cp_edges}, lane_order(data, xip)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--lanes", action="store_true", help="list logical input-plane positions")
    mode.add_argument("--edges", action="store_true", help="print static port counts as TSV")
    args = parser.parse_args()
    try:
        results, lanes = verify(args.unpacked.read_bytes())
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")
    if args.lanes:
        print("stage\tlogical_planes")
        for stage, order in lanes.items():
            print(stage, " ".join(order), sep="\t")
        return
    if not args.edges:
        print("Verified XIP/CP0 voice dependencies, boundaries and LEC input permutation.")
        return
    print("view\tsource\ttarget\tports")
    for view, graph in results.items():
        for (src, dst), width in graph.items():
            left = "input" if src is None else f"{src:#08x}"
            right = "output" if dst is None else f"{dst:#08x}"
            print(view, left, right, width, sep="\t")


if __name__ == "__main__":
    main()
