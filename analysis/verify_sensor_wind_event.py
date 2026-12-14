#!/usr/bin/env python3
"""Check event/wind call sites, tables and selected operands in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from math import pi, sin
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
    for start, end, name, addr in inventory(data):
        if name.startswith("Sensor segment "):
            views.append((start, end, addr))
            if name in ("Sensor segment 0", "Sensor segment 4"):
                views.append((start, end, addr - 0x1FE00000))

    def off(addr):
        for start, end, base in views:
            if base <= addr < base + end - start:
                return start + addr - base
        raise ValueError(f"Unmapped sensor address {addr:#x}")

    def string(addr):
        start = off(addr)
        return data[start:data.index(b"\0", start, start + 100)].decode("ascii")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        at = off(addr)
        i = next(cs.disasm(data[at:at+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{addr:#x} {op}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"{addr:#x} immediate {imm:#x}")
        return i

    def mov_pair(start, end):
        lo, hi = ins(start, "movw"), ins(end, "movt")
        check(lo.operands[0].reg == hi.operands[0].reg, "MOVW/MOVT register")
        return lo.operands[1].imm | hi.operands[1].imm << 16

    def adr(addr):
        return ((addr + 4) & ~3) + ins(addr, "adr").operands[1].imm

    def table(addr, count):
        ins(addr, "tbb")
        base = addr + 4
        return [base + 2 * x for x in data[off(base):off(base)+count]]

    def literal_bits(addr):
        load = ins(addr, "vldr").operands[1].mem
        check(load.base == ARM_REG_PC, "PC-relative float")
        return unpack_from("<I", data, off(((addr + 4) & ~3) + load.disp))[0]

    for target, sites in (
        (0x4C87CC, (0x54A05A,)), (0x4CCE4C, (0x4C8FE0,)),
        (0x54F070, (0x4C881E,)), (0x4D1D2C, (0x4C8916,)),
        (0x557780, (0x4C886C, 0x4C8894, 0x4C88BC, 0x4C88E4)),
        (0x5575AC, (0x4C887A, 0x4C88A2, 0x4C88CA, 0x4C88F2)),
        (0x4D2B44, (0x4C98A0, 0x4C98D4, 0x4C9908)),
        (0x4C8CAC, (0x4C9980,)), (0x4CB61C, (0x4C9AFE,)),
        (0x54EB04, (0x4C8D16, 0x4C8D96, 0x4C8E16)),
        (0x54F26C, (0x4C8D38, 0x4C8DB8, 0x4C8E38)),
        (0x4CDA28, (0x54EDDE,)),
        (0x4CCFE0, (0x4C8FFE,)), (0x554AD6, (0x4CD6FA,)),
    ):
        for site in sites:
            ins(site, "bl", target)
        print(f"BL {', '.join(hex(s) for s in sites)} -> {target:#010x} (file {off(target):#x})")

    ins(0x4C87CC, "push")
    ins(0x4CCE4C, "push")
    check(string(adr(0x4C87E8)) == "event_detection_create", "event create")
    check(string(mov_pair(0x4CCE52, 0x4CCE60)) == "wind_identify_reset", "wind reset")
    ins(0x54A054, "mov", 32000)
    ins(0x54A04E, "movs", 240)
    ins(0x4C880C, "mov", 16000)
    ins(0x4C8808, "movs", 120)
    ins(0x4C8814, "movs", 120)
    ins(0x4C8822, "lsls", 1)
    ins(0x4C8828, "adds", 1)
    ins(0x4C991E, "cmp", 69)
    ins(0x4C9920, "bgt", 0x4C9976)
    ins(0x4C9974, "ble", 0x4C9922)
    ins(0x4D2B5A, "blx")
    check(ins(0x4CB61C, "vldr").operands[1].mem.disp == 0x24, "float getter")
    ins(0x4CB620, "bx")
    check(string(adr(0x5577CA)) == "iir_resample_choose_mode", "ratio selector")
    mode = data[off(adr(0x55779A))]
    check(mode == 4 and table(0x5575E8, 8)[mode] == 0x557664, "downsample mode")
    check(mov_pair(0x55767C, 0x557682) == 0x4D27F9, "Thumb callback")
    ins(0x557680, "movs", 2)
    print("32000/240 -> 16000/120; mode 4; callback 0x004d27f8")

    ins(0x4D1D38, "cmp", 256)
    ins(0x4D1D3C, "beq", 0x4D1D80)
    ins(0x4D1D86, "cmp", 120)
    ins(0x4D1D8A, "beq", 0x4D1E10)
    window = mov_pair(0x4D1E10, 0x4D1E14)
    check(window == 0x202E1044 and off(window) == 0x1FB270, "window address")
    values = unpack_from("<129h", data, off(window))
    model = tuple(min(32767, round(32768 * sin(pi * min(104, max(0, i - 16)) / 208)))
                  for i in range(129))
    check(values == model, "all 129 signed window coefficients")
    print("Window (256,120): 129/129 coefficients match the clipped sine model")

    names = mov_pair(0x4C9018, 0x4C901C)
    check(names == 0x20306AA0 and off(names) == 0x1E7600, "status table")
    labels = [string(p) for p in unpack_from("<8I", data, off(names))]
    suffixes = ("INVALID", "NONE", "SMALL_TO_NONE", "SMALL", "NORMAL_TO_SMALL",
                "NORMAL", "STRONG_TO_NORMAL", "STRONG")
    check(labels == ["WIND_STATUS_" + x for x in suffixes], "wind labels")
    print(" ".join(f"{n}:{label}" for n, label in enumerate(labels)))
    ins(0x4C9046, "cmp", 6)
    ins(0x4C9048, "bhi", 0x4C90D0)
    cases = table(0x4C904A, 7)
    check(cases == [0x4C9058, 0x4C9084, 0x4C9090, 0x4C909C, 0x4C90A8,
                    0x4C90B4, 0x4C90C0], "reported status table")
    for n, case in enumerate(cases):
        ins(case + 8, "adds", 0x20 + 4*n)
    for site, value in ((0x4CD32E, 0x33D6BF95), (0x4CD5AE, 0x3C23D700),
                        (0x4CD5D2, 0x3F7D70A4), (0x4CD610, 0xBD0F5C29),
                        (0x4CD65E, 0x3D0F5C29)):
        check(literal_bits(site) == value, f"float at load {site:#x}")

    ins(0x4CD6F8, "movs", 99)
    ins(0x4CD77A, "add", 10)
    ins(0x4CD7E6, "cmp", 100)
    ins(0x4CD7EA, "bne", 0x4CD710)
    start, end = off(0x4CD710), off(0x4CD7E0)
    loop = list(cs.disasm(data[start:end], 0x4CD710))
    checks = [i.operands[1].imm for i in loop if i.mnemonic == "cmp"]
    check(checks == [7, 5, 3] * 10, "ten vote triplets")
    ins(0x4CD800, "cmp", 34)
    ins(0x4CD802, "blt", 0x4CD840)
    ins(0x4CD930, "tst", 0x2A)
    ins(0x4CD95A, "tst", 0xA8)
    print("Window: 99 shifted bytes + 1 current; 10 x 10 votes; threshold >= 34")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
