#!/usr/bin/env python3
"""Verify sensor capture roots, jump tables, and trig data in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from decimal import Decimal, localcontext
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

    def string(addr):
        start = off(addr)
        return data[start:data.index(b"\0", start, start + 80)].decode("ascii")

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

    def literal_ref(addr, ref, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC and ((addr + 4) & ~3) + m.disp == ref,
              f"literal pool reference at {addr:#x}")

    def span(va, lo, hi):
        check(lo < hi and off(va) == lo and off(va + hi - lo - 1) == hi - 1,
              f"exact range at {va:#x}")
        return data[lo:hi]

    # The ordinary service's startup, registered handler and thread callback.
    calls(0x546D04, 0x54009A)
    calls(0x5572E8, 0x546D4C)
    calls(0x54797C, 0x5572F2)
    calls(0x54FE48, 0x557308)
    check(literal(0x5572F0) == 0x548955 and literal(0x54797C) == 0x2030BF3C
          and literal(0x547652) == 0x2030BF3C, "MCPP command callback registration and lookup")
    mem(0x54797E, "str", 0)
    ins(0x54765C, "blx")
    ins(0x548954, "push")
    ins(0x556D50, "push")
    check(string(literal(0x548966)) == "mcpp_srv_received_cmd_handler", "registered callback name")
    check(literal(0x557306) == 0x2030468C, "MCPP service thread descriptor pointer")
    check(unpack_from("<10I", span(0x2030468C, 0x1E51EC, 0x1E5214)) ==
          (0x556D51, 0x20304054, 0, 0, 0, 0x2030C618, 2048, 24, 1, 0),
          "MCPP service thread descriptor fields")
    check(string(0x20304054) == "mcpp_srv", "MCPP service thread name")
    check(ins(0x54FE4C, "ldr").op_str == "r0, [r2], #4", "thread creator extracts entry")
    ins(0x54FE50, "b", 0x551A4C)
    calls(0x547C70, 0x5489D6)
    calls(0x549188, 0x547D6E)
    print("Capture-derived roots: 0x00548954 registered callback, 0x00556d50 mcpp_srv thread")

    for va, operation, sub, cmp, upper, fallback, lo, hi, raw, targets in (
        (0x54897E, "tbb", 0x548976, 0x548978, 0x54897A, 0x548AEA,
         0x1D1822, 0x1D182E, (37, 46, 54, 63, 72, 81, 89, 98, 107, 116, 125, 6),
         (0x5489CC, 0x5489DE, 0x5489EE, 0x548A00, 0x548A12, 0x548A24,
          0x548A34, 0x548A46, 0x548A58, 0x548A6A, 0x548A7C, 0x54898E)),
        (0x54A1E8, "tbb", 0x54A1E2, 0x54A1E4, 0x54A1E6, 0x54A23A,
         0x1D308C, 0x1D3095, (5, 39, 39, 55, 63, 76, 29, 29, 31),
         (0x54A1F6, 0x54A23A, 0x54A23A, 0x54A25A, 0x54A26A, 0x54A284,
          0x54A226, 0x54A226, 0x54A22A)),
        (0x54B3D2, "tbh", 0x54B3C2, 0x54B3C4, 0x54B3C8, 0x54B460,
         0x1D4276, 0x1D4288, (9, 79, 141, 203, 261, 313, 363, 473, 615),
         (0x54B3E8, 0x54B474, 0x54B4F0, 0x54B56C, 0x54B5E0, 0x54B648,
          0x54B6AC, 0x54B788, 0x54B8A4)),
    ):
        ins(sub, "subs", 1 if va == 0x54897E else 2)
        ins(cmp, "cmp", len(raw) - 1)
        ins(upper, "bhi", fallback)
        check(ins(va, operation).size == 4, "four-byte dispatch instruction")
        d = span(va + 4, lo, hi)
        vals = tuple(d) if operation == "tbb" else unpack_from(f"<{len(raw)}H", d)
        check(vals == raw and tuple(va + 4 + 2 * x for x in vals) == targets,
              f"bounded dispatch targets at {va:#x}")
    calls(0x54B3BC, 0x4C6A08, 0x54ACBA)
    ins(0x54ACB8, "movs", 0)
    print("Bounded dispatch data: 12-byte TBB, 9-byte TBB, and nine-halfword TBH")

    calls(0x54F5A4, 0x54B408, 0x54B494)
    calls(0x54F5A8, 0x54B418, 0x54B4A4)
    for a, b in ((0x54F5A4, 0x552878), (0x54F5A8, 0x5527F0),
                 (0x5528C6, 0x5547EC), (0x55283A, 0x55406C)):
        ins(a, "b", b)
    calls(0x5531AC, 0x552810, 0x552898)
    calls(0x554170, 0x55326E)
    verify_ops((
        (0x552814, "and", 3), (0x55289C, "and", 3),
        (0x54B424, "vsub"), (0x54B4B0, "vadd"), (0x54B4C4, "vneg"),
        (0x54B45C, "b", 0x54B9BE), (0x54B4EC, "b", 0x54B9BE),
        (0x5532E4, "cmp", 31), (0x5532F2, "bgt", 0x553332),
        (0x5532F8, "bic", 0xFF),
        (0x5541D0, "ldr"), (0x55459E, "vldmia"), (0x5545AA, "vfma"),
    ))
    verify_fields((
        (0x54B44C, "vstr", 8), (0x54B450, "vstr", 16),
        (0x54B454, "vstr", 12), (0x54B458, "vstr", 0), (0x54B9C0, "vstr", 4),
        (0x54B4DC, "vstr", 8), (0x54B4E0, "vstr", 16),
        (0x54B4E4, "vstr", 12), (0x54B4E8, "vstr", 0),
    ))
    for va, lo, hi, codes, vfp in (
        (0x54B5DC, 0x1D447C, 0x1D4480, (0x54B3EC,), {0}),
        (0x54B9D4, 0x1D4874, 0x1D4894,
         (0x54B6B0, 0x54B6D0, 0x54B6DC, 0x54B6D4, 0x54B71A, 0x54B706, 0x54B6FE, 0x54B71E),
         set(range(8))),
        (0x5533E0, 0x1DC280, 0x1DC2B8,
         (0x5531B0, 0x5531C0, 0x5531CC, 0x5531D4, 0x5531E2, 0x553200, 0x55320E,
          0x553262, 0x5532B0, 0x5532B6, 0x5532C8, 0x5532F4, 0x55338C, 0x553390),
         {2, 4, 6, 8, 9, 10, 12, 13}),
        (0x554150, 0x1DCFF0, 0x1DD010,
         (0x55408A, 0x55408E, 0x554092, 0x55409A, 0x55409E, 0x5540A2, 0x5540F4, 0x55410E),
         set(range(6))),
        (0x55440C, 0x1DD2AC, 0x1DD2BC,
         (0x554184, 0x5541BE, 0x55423C, 0x554234), {1, 2, 3}),
        (0x5547E0, 0x1DD680, 0x1DD68C, (0x554580, 0x55458E, 0x554592), {0, 2}),
        (0x554860, 0x1DD700, 0x1DD71C,
         (0x554808, 0x55480C, 0x554810, 0x554818, 0x55481C, 0x554832, 0x554844),
         set(range(7))),
    ):
        check(len(span(va, lo, hi)) == 4 * len(codes), "one reference per pool word")
        for i, site in enumerate(codes):
            literal_ref(site, va + 4 * i, "vldr" if i in vfp else "ldr")
    check(literal(0x5532F4) == 0x203064F4 and literal(0x553262) == 0x20306574
          and literal(0x55458E) == 0x203068E4, "three separate reduction tables")
    check(literal(0x54B3EC, "vldr") == literal(0x54B6B0, "vldr") == 0x40C90FDB,
          "binary32 2*pi in both pools")
    check(unpack_from("<4I", data, off(0x55440C)) ==
          (0x2030690C, 0x00000000, 0x43800000, 0x3B800000), "radix-256 local constants")

    # Derive pi independently with the Gauss-Legendre iteration. Compare all
    # stored digits, not just the initial A2 F9 83 6E signature.
    from struct import pack
    with localcontext() as ctx:
        ctx.prec = 580
        one = Decimal(1)
        a, b, t, p = one, one / Decimal(2).sqrt(), one / 4, one
        for _ in range(11):
            avg = (a + b) / 2
            b = (a * b).sqrt()
            t -= p * (a - avg) ** 2
            a = avg
            p *= 2
        pi = (a + b) ** 2 / (4 * t)
        expected = tuple(int((2 / pi) * 256**198).to_bytes(198, "big"))
        check(unpack_from("<198I", span(0x20306574, 0x1E70D4, 0x1E73EC)) == expected,
              "all stored base-256 digits of 2/pi")
        multiples = tuple(unpack_from("<I", pack("<f", float(i * pi / 2)))[0] & ~255
                          for i in range(1, 33))
        check(unpack_from("<32I", span(0x203064F4, 0x1E7054, 0x1E70D4)) == multiples,
              "all masked binary32 pi/2 multiples")
        split = unpack_from("<10f", span(0x203068E4, 0x1E7444, 0x1E746C))
        lead, ptr, zero = unpack_from("<fII", data, off(0x5547E0))
        check((lead, ptr, zero) == (1.5703125, 0x203068E4, 0), "pi/2 lead and tail pointer")
        check(abs(Decimal(lead) + sum(map(Decimal, split)) - pi / 2) < Decimal("1e-20"),
              "pi/2 decomposition of local lead plus ten tail terms")
    print("Trig data: seven literal pools plus 32 masked multiples, 198 digits and 10 split tail terms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
