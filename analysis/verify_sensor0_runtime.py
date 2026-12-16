#!/usr/bin/env python3
"""Verify sensor audio callbacks, transfer FIR, and runtime roots in unpacked 1.1.0.90."""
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

    def span(va, lo, hi):
        check(lo < hi and off(va) == lo and off(va + hi - lo - 1) == hi - 1,
              f"exact range at {va:#x}")
        return data[lo:hi]

    def words(va, lo, hi, values):
        check(unpack_from(f"<{len(values)}I", span(va, lo, hi)) == values,
              f"table at {va:#x}")
        check(hi - lo == 4 * len(values), f"table width at {va:#x}")

    def referenced_pool(lo, hi, first, sites):
        check(len(span(first, lo, hi)) == 4 * len(sites), "one reference per pool word")
        for i, (site, op) in enumerate(sites):
            m = ins(site, op).operands[1].mem
            check(m.base == ARM_REG_PC and ((site + 4) & ~3) + m.disp == first + 4 * i,
                  f"literal pool reference at {site:#x}")

    # Three ordinary stream registration tables, preserving Thumb bits.
    for va, lo, hi, addrs, diagnostic, label_site in (
        (0x2030499C, 0x1E54FC, 0x1E5510, (0x548D1D, 0x548E81, 0x548FB5, 0x548FCD, 0x548EC9),
         "CALL_TX", 0x548D80),
        (0x203049B0, 0x1E5510, 0x1E5524, (0x548DD5, 0x548EA5, 0x548FE5, 0x548FFD, 0x548F41),
         "CALL_RX", 0x548E30),
        (0x20304A5C, 0x1E55BC, 0x1E55D0, (0x549015, 0x5490C1, 0x549159, 0x549171, 0x5490E5),
         "AUDIO_RX", 0x549070),
    ):
        words(va, lo, hi, addrs)
        check(string(literal(label_site)) == diagnostic, f"stream name {diagnostic}")
    ins(0x549198, "cmp", 4)
    ins(0x54919A, "bhi", 0x5491B6)
    ins(0x54919C, "tbb")
    entries = span(0x5491A0, 0x1D2040, 0x1D2045)
    check([0x5491A0 + 2 * x for x in entries] ==
          [0x5491A6, 0x5491AE, 0x5491AA, 0x5491A6, 0x5491A6], "capture selector targets")
    verify_ops((
        (0x5491E8, "cmp", 1), (0x5491EA, "beq", 0x549202),
        (0x5491EC, "bgt", 0x5491F4), (0x5491EE, "cbnz", 0x5491FA),
        (0x5491F4, "subs", 3), (0x5491F6, "cmp", 1), (0x5491F8, "bls", 0x5491F0),
    ))
    for site, value in ((0x5491A6, 0x2030499C), (0x5491AA, 0x2030484C),
                        (0x5491F0, 0x203049B0), (0x549202, 0x20304A5C),
                        (0x548D1E, 0x20313238), (0x548DD6, 0x20313258), (0x549016, 0x20313278)):
        check(literal(site) == value, f"selector literal at {site:#x}")
    referenced_pool(0x1D2060, 0x1D2078, 0x5491C0,
                    tuple((a, "ldr") for a in (0x54918C, 0x549190, 0x5491A6,
                                               0x5491AA, 0x5491B0, 0x5491B8)))
    referenced_pool(0x1D20A8, 0x1D20BC, 0x549208,
                    tuple((a, "ldr") for a in (0x5491DC, 0x5491E2, 0x5491F0, 0x5491FC, 0x549202)))
    verify_fields(((0x548ED8, "ldr", 4), (0x548F52, "ldr", 4), (0x5490F6, "ldr", 4)))
    verify_ops((
        (0x548EDA, "cmp", 2), (0x548EDE, "cmp", 4), (0x548EF8, "ldr"),
        (0x548EFE, "asrs", 1), (0x548F02, "str"), (0x548F1E, "ldrsh"),
        (0x548F26, "strh"), (0x548F70, "ldr"), (0x548F78, "str"),
        (0x548F92, "ldrsh"), (0x548F9A, "strh"),
        (0x549114, "ldr"), (0x54911C, "str"),
        (0x549136, "ldrsh"), (0x54913E, "strh"),
    ))
    print("Audio dispatch: 15 verified callback pointers, CALL_TX-only shift for 4-byte samples")

    # Transfer-estimator selector and its block FIR dataflow.
    ins(0x4C18E0, "cmp", 4)
    ins(0x4C18E4, "bhi", 0x4C1900)
    ins(0x4C18E6, "tbb")
    entries = span(0x4C18EA, 0x1E90F6, 0x1E90FB)
    check([0x4C18EA + 2 * x for x in entries] ==
          [0x4C18F0, 0x4C191C, 0x4C18F0, 0x4C1944, 0x4C18F0], "transfer estimator table")
    calls(0x541B98, 0x4C1960)
    calls(0x5422A4, 0x4C196C)
    calls(0x542218, 0x4C197E, 0x4C198C)
    calls(0x54D120, 0x4C1998)
    calls(0x541FA8, 0x4C1784)
    calls(0x554CD6, 0x541FC4)
    check(literal(0x4C1970, "vldr") == 0x3D000000, "residual gain 1/32")
    words(0x541FA4, 0x1CAE44, 0x1CAE48, (0,))
    check(literal(0x541C1A, "vldr") == literal(0x541ED6, "vldr") == 0,
          "FIR accumulator literal")
    verify_ops((
        (0x4C1652, "cmp", 32000), (0x4C1658, "cmp", 240),
        (0x4C1768, "mov", -1), (0x4C176E, "add"), (0x4C1774, "blx"),
        (0x5422C0, "vsub"), (0x541FB0, "add", -1), (0x541FC0, "lsl", 2),
        (0x541EE6, "vfma"), (0x541EEA, "bne", 0x541EDC),
        (0x541EFC, "subs", 1), (0x541F36, "bne", 0x541F0E),
    ))
    verify_fields(((0x541FAE, "str", 8), (0x541FB8, "strh", 0),
                   (0x541FC8, "str", 4), (0x541E5C, "vstr", -32),
                   (0x541E78, "vstr", -4)))
    print("Transfer estimation: five-entry TBB unlocks the selector-3 block FIR and residual")

    # Nominal profiler, RTOS bridge roots, and CP start.
    for site in (0x548D76, 0x548E26, 0x549066):
        check(literal(site, "vldr") == 0x453B8000, f"reporting duration at {site:#x}")
    calls(0x5492EC, 0x548D82, 0x548E32, 0x549072)
    verify_ops((
        (0x549326, "cmp", 5), (0x549380, "vdiv"), (0x549384, "vmul"),
        (0x54938A, "vcvt"), (0x54938E, "vcvt"), (0x5495E0, "udiv"),
        (0x54FA0E, "mul"), (0x54FA12, "umull"), (0x54FA16, "lsrs", 6),
    ))
    verify_fields(((0x5493A0, "vstr", 24), (0x5493A4, "vstr", 4)))
    referenced_pool(0x1D229C, 0x1D22BC, 0x5493FC,
                    ((0x5492FA, "ldr"), (0x54933A, "ldr"), (0x54933C, "ldr"), (0x549374, "ldr"),
                     (0x54937C, "vldr"), (0x549348, "ldr"), (0x5493E6, "ldr"), (0x5493F4, "ldr")))
    referenced_pool(0x1D24E4, 0x1D2508, 0x549644,
                    tuple((a, "ldr") for a in (0x5494FC, 0x54951A, 0x54951C, 0x549552, 0x5495BE,
                                               0x5495FC, 0x54961C, 0x549636, 0x54963E)))
    words(0x54F754, 0x1D85F4, 0x1D8608, (0x54F5BD, 0x20300000, 0x557331, 0x4C0AD1, 0x557361))
    referenced_pool(0x1D85F4, 0x1D8608, 0x54F754,
                    tuple((a, "ldr") for a in (0x54F6F4, 0x54F6F6, 0x54F700, 0x54F704, 0x54F70C)))
    calls(0x542970, 0x54F6FA)
    check(ins(0x542990, "str").op_str == "r1, [r6]", "CP runtime entry storage")
    words(0x54FA84, 0x1D8924, 0x1D8928, (0x10624DD3,))
    check(literal(0x54FA00) == 0x10624DD3 and literal(0x551A14) == 0x54F9DD,
          "idle entry reference and reciprocal-division literal")
    calls(0x551798, 0x551A16)
    calls(0x556D30, 0x54FA02)
    for va, entry in ((0x20303654, 0x545791), (0x2030367C, 0x545695), (0x203039E4, 0x546E11)):
        check(unpack_from("<I", data, off(va))[0] == entry, f"RTOS callback record at {va:#x}")
    print("Runtime roots: verified stream-profiler literals, CP startup, timer, idle and bridge entries")

    # These direct calls terminate; do not follow their return sites into pools.
    calls(0x543298, 0x5491B2, 0x5491BA, 0x5493F6, 0x549638, 0x549640)
    calls(0x54382C, 0x5432E6)
    ins(0x543940, "b", 0x543940)
    # Check the handler's local successor graph. Called routines are conservatively
    # treated as returning; a local return/escape would invalidate this claim.
    covered = set()
    queue = [0x54382C]
    while queue:
        va = queue.pop()
        if va in covered:
            continue
        check(0x54382C <= va < 0x543986, f"terminal handler local boundary at {va:#x}")
        covered.add(va)
        p = off(va)
        i = next(cs.disasm(data[p:p+4], va, count=1), None)
        check(i is not None, f"terminal handler decode at {va:#x}")
        op = i.mnemonic.split(".")[0]
        check(op != "bx" and not (op == "pop" and "pc" in i.op_str),
              f"unexpected return at {va:#x}")
        if op == "b":
            queue.append(i.operands[-1].imm)
            continue
        if op in ("cbz", "cbnz") or (op.startswith("b") and op not in
                                     ("bl", "blx", "bic", "bics", "bfi", "bfc", "bkpt")):
            check(i.operands[-1].type == ARM_OP_IMM, f"branch operand at {va:#x}")
            queue.append(i.operands[-1].imm)
        queue.append(va + i.size)
    check(0x543940 in covered, "terminal self-loop reachable")
    print("Five audited no-fallthrough sites preceding literal pools")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
