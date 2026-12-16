#!/usr/bin/env python3
"""Verify segment 4 ANC, FFT, and noise dispatch data in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    views = []
    for a, b, name, addr in inventory(data):
        if name.startswith("Sensor segment "):
            views.append((a, b, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((a, b, addr - 0x1FE00000))

    def off(addr):
        for a, b, base in views:
            if base <= addr < base + b - a:
                return a + addr - base
        raise ValueError(f"Unmapped sensor address {addr:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"operand at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", data, off(((addr + 4) & ~3) + m.disp))[0]

    def mem(site, op, displacement):
        i = ins(site, op)
        check(i.operands[-1].mem.disp == displacement, f"displacement at {site:#x}")
        return i

    def calls(target, *sites):
        for site in sites:
            ins(site, "bl", target)

    def verify_ops(operations):
        for a, op, *arg in operations:
            ins(a, op, *arg)

    def verify_fields(fields):
        for a, op, disp in fields:
            mem(a, op, disp)

    def pc_reference(site, address, op="vldr"):
        m = ins(site, op).operands[1].mem
        check(m.base == ARM_REG_PC and ((site + 4) & ~3) + m.disp == address,
              f"PC-relative reference at {site:#x} to {address:#x}")

    def dispatch(site, op, file_off, entries, targets):
        i = ins(site, op)
        width = 1 if op == "tbb" else 2
        base = site + i.size
        check(i.operands[0].mem.base == ARM_REG_PC and off(base) == file_off,
              f"table base at {site:#x}")
        got = unpack_from("<" + ("B" if width == 1 else "H") * len(entries), data, file_off)
        check(got == tuple(entries), f"table bytes at {file_off:#x}")
        check(tuple(base + 2 * a for a in got) == tuple(targets),
              f"table destinations at {file_off:#x}")

    # Secondary block constructor, observed arguments, exact branch paths and dimensions.
    verify_ops(((0x4c3bdc, "mov", 32000), (0x4c3be0, "movs", 160),
                (0x4c6c64, "stm"), (0x4c6c68, "sub", 10), (0x4c6c6c, "cmp", 30),
                (0x4c6c70, "bhi", 0x4c6ca0), (0x4c6ca0, "cmp", 80),
                (0x4c6ca6, "cmp", 160), (0x4c6cac, "mov", 320),
                (0x4c6cb2, "movs", 160), (0x4c6ce6, "asrs", 1), (0x4c6ce8, "subs"),
                (0x4c6d68, "add")))
    verify_fields(((0x4c3bec, "str", 0x60), (0x4c6cb0, "str", 0x1c),
                   (0x4c6cea, "strd", 0x20), (0x4c6e42, "vstr", 0x74)))
    calls(0x4c6c2c, 0x4c3be8)
    calls(0x54f070, 0x4c6cba)
    calls(0x54f5a0, 0x4c6e1e)
    cases = {0: (17, 0x4c6c98), 10: (41, 0x4c6cc8),
             20: (45, 0x4c6cd0), 30: (49, 0x4c6cd8)}
    table = [cases.get(i, (33, 0x4c6cb8)) for i in range(31)]
    dispatch(0x4c6c72, "tbb", 0x1ee482, [a for a, _ in table], [b for _, b in table])
    check(off(0x4c6ef4) == 0x1ee700 and off(0x4c7320) == 0x1eeb2c, "ANC literals' file offsets")
    check(literal(0x4c6e06, "vldr") == 0xc019999a, "-2.4 literal")
    for site in (0x4c7052, 0x4c70ba):
        pc_reference(site, 0x4c7320)
        check(literal(site, "vldr") == 0x3f4ccccd, "0.8 literal")
    pc_reference(0x4c6e06, 0x4c6ef4)

    # Link the selected transform length to the forward and reverse plan consumers.
    verify_fields(((0x4c7170, "ldr", 0x1c), (0x4c7178, "str", 0xa0),
                   (0x557440, "str", 0), (0x557450, "str", 4), (0x557454, "str", 8),
                   (0x4c5862, "ldr", 0x60), (0x4c75f4, "ldr", 0xa0),
                   (0x4c83da, "ldrd", 0xa0), (0x4c9d34, "ldr", 4)))
    verify_ops(((0x55742a, "movs", 12), (0x557434, "movs", 0), (0x557444, "movs", 1),
                (0x4c9d36, "b", 0x4ca130)))
    calls(0x557424, 0x4c7174)
    calls(0x4c9d40, 0x55743c, 0x55744c)
    calls(0x4c75a0, 0x4c5872)
    calls(0x4c9cb0, 0x4c75fa)
    calls(0x4c9f0c, 0x4c9cba)
    calls(0x4c9d34, 0x4c83e2)

    # Factor layout, recursive worker and butterfly dispatch.
    calls(0x4ca380, 0x4c9d74, 0x4c9dc0)
    calls(0x4cb288, 0x4c9f36)
    calls(0x4ca5b8, 0x4cb2a0, 0x4ca68e)
    verify_ops(((0x4c9d64, "asrs", 1), (0x4ca38e, "mov", 0x108),
                (0x4ca392, "add"), (0x4ca4d4, "sdiv"), (0x4ca4d8, "mls"),
                (0x4ca588, "strd", 8), (0x4ca5e8, "cmp", 1),
                (0x4ca6a2, "subs", 2), (0x4ca6a4, "cmp", 3),
                (0x4ca6a6, "bhi", 0x4cab08), (0x4cab0a, "cmp", 17)))
    dispatch(0x4ca6ae, "tbh", 0x1f1ebe, (5, 71, 89, 273),
             (0x4ca6bc, 0x4ca740, 0x4ca764, 0x4ca8d4))
    check(off(0x4ca5a0) == 0x1f1dac, "FFT literal file offset")
    for i, site in enumerate((0x4ca3e6, 0x4ca404, 0x4ca3fa)):
        pc_reference(site, 0x4ca5a0 + i * 8)
    check(unpack_from("<3d", data, 0x1f1dac) == (1., 0., -6.283185307179586), "FFT double values")

    # Live noise parameters, score and delayed state commit.
    calls(0x4c87cc, 0x54a05a)
    calls(0x4cb778, 0x4c89e4)
    calls(0x4cb860, 0x4c9190)
    check(literal(0x54a050) == 0x2031b554, "live event parameters")
    verify_ops(((0x4c89e0, "add", 0x50), (0x4cb914, "cmp"), (0x4cb9c2, "bne", 0x4cc3da),
                (0x4cb9d6, "vdiv"), (0x4cb9da, "vdiv"), (0x4cb9e6, "cmp", 4),
                (0x4cba08, "bhi", 0x4cbf54)))
    verify_fields(((0x4c89e8, "str", 0xb8), (0x4cb912, "ldr", 0x28),
                   (0x4cb986, "vldr", 0x24), (0x4cb9be, "ldr", 0x2c),
                   (0x4cb9e4, "ldr", 0xc), (0x4cb9f0, "vldr", 0xa4),
                   (0x4cb9f4, "vldr", 0xa8), (0x4cba04, "vstr", 0x114),
                   (0x4cc380, "ldr", 0x10), (0x4cc384, "strb", 0x138),
                   (0x4cc388, "str", 0xc)))
    dispatch(0x4cba0c, "tbh", 0x1f321c, (50, 628, 646, 674, 694),
             (0x4cba74, 0x4cbef8, 0x4cbf1c, 0x4cbf54, 0x4cbf7c))
    for base, file_off, sites in (
            (0x4cba1c, 0x1f3228,
             (0x4cb880, 0x4cb92c, 0x4cb954, *range(0x4cba9c, 0x4cbae8, 4))),
            (0x4cbee8, 0x1f36f4, (0x4cbb10, 0x4cbb48, 0x4cbb54, 0x4cbb5c)),
            (0x4cc0f0, 0x1f38fc,
             (0x4cbe5a, 0x4cbe66, 0x4cbe72, 0x4cbea8, 0x4cbeb8, 0x4cbec0))):
        check(off(base) == file_off, f"literal pool file offset at {base:#x}")
        found = set()
        for site in sites:
            address = ((site + 4) & ~3) + ins(site, "vldr").operands[1].mem.disp
            pc_reference(site, address)
            found.add(address)
        check(found == set(range(base, base + 4 * len(sites), 4)), f"complete literal references at {base:#x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError, OSError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified 3 sensor segment 4 dispatch tables and 6 referenced literal ranges (209 data bytes).")


if __name__ == "__main__":
    main()
