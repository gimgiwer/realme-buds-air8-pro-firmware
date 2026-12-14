#!/usr/bin/env python3
"""Verify the sensor-hub FIR-LMS stage and coefficient path in unpacked 1.1.0.90."""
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

    def pair(a, b):
        lo, hi = ins(a, "movw"), ins(b, "movt")
        check(lo.operands[0].reg == hi.operands[0].reg, "MOVW/MOVT register")
        return lo.operands[1].imm | hi.operands[1].imm << 16

    def adr(addr):
        return ((addr + 4) & ~3) + ins(addr, "adr").operands[1].imm

    def table(addr, expected):
        ins(addr, "tbb")
        base = addr + 4
        targets = [base + x*2 for x in data[off(base):off(base)+len(expected)]]
        check(targets == expected, f"TBB at {addr:#x}")

    for name, entry, site, label in (
        ("voice_assist_anc_ff_fir_lms_process", 0x4C07B8, 0x4C0A3E, literal(0x4C0876)),
        ("voice_assist_fir_lms_update_cfg", 0x4C06E8, 0x4C07D4, literal(0x4C06F0)),
        ("detect_fir_convergence", 0x4C656C, 0x4C58BE, adr(0x4C659A)),
        ("backtracking_fir_coeff", 0x4C600C, 0x4C495C, pair(0x4C6026, 0x4C6036)),
        ("anc_ff_fir_lms_reset_ff_FIR", 0x4C662C, 0x4C0766, adr(0x4C6676)),
        ("dsp_set_anc_fir_cfg", 0x4C05D8, 0x4C5E80, literal(0x4C0642)),
        ("anc_fir_coeff_config_init", 0x4C0E78, 0x4C0936, literal(0x4C0E84)),
        ("anc_fir_set_coeff_q23", 0x4C0F84, 0x4C063C, literal(0x4C0FEC)),
        ("anc_fir_set_coeff_ch_q23", 0x4C0D7C, 0x4C0FB8, literal(0x4C0E4C)),
    ):
        ins(site, "bl", entry)
        check(string(label) == name, f"diagnostic {name}")
        print(f"{name}: {site:#010x} -> {entry:#010x} file={off(entry):#x} name={label:#x}")

    stages = literal(0x4C0874)
    names = [string(p) for p in unpack_from("<10I", data, off(stages))]
    check(names == ["IDLE", "SKIP", "PNC", "WAITING ANC ON", "ANC",
                    "WAITING ADAPTIVE ANC ON", "ADAPTIVE IIR", "ADAPTIVE ANC",
                    "NORMAL ANC", "WAITING ANC OFF"], "stage names")
    print(" | ".join(f"{n}: {name}" for n, name in enumerate(names)))
    check(literal(0x54A09C) == literal(0x4C0810) == 0x20306A18, "stage block")
    table(0x4C071C, [0x4C0784, 0x4C0774, 0x4C0794, 0x4C0760,
                     0x4C0756, 0x4C0794, 0x4C0748, 0x4C0728])
    table(0x4C4744, [0x4C478C, 0x4C47B4, 0x4C47E4, 0x4C480C,
                     0x4C4750, 0x4C4818, 0x4C4750, 0x4C4750])
    for a, op, value in (
        (0x54A098, "movs", 133), (0x54A09A, "movs", 80), (0x54A0A8, "movs", 6),
        (0x54A0A6, "movs", 1), (0x4C0808, "movs", 1), (0x4C0824, "bl", 0x4C4560),
        (0x4C2FA8, "movs", 160), (0x4C58B4, "bl", 0x4C8404),
        (0x4C6584, "ble", 0x4C65A8), (0x4C658C, "cmp", 30),
        (0x4C6594, "movw", 0x101), (0x4C58C6, "lsls", 30),
        (0x4C5922, "bgt", 0x4C5A98), (0x4C5932, "blt", 0x4C5A98),
        (0x4C5BAA, "bl", 0x4C65EC), (0x4C497E, "movs", 3), (0x4C4980, "adds", 25),
        (0x4C5E70, "blo", 0x4C58CA), (0x4C6354, "bl", 0x4C05D8),
        (0x4C6652, "bl", 0x4C05D8), (0x4C0FE0, "bl", 0x4C0D7C),
    ):
        ins(a, op, value)
    check(literal(0x4C590E, "vldr") == 0x3F666666 and
          literal(0x4C5926, "vldr") == 0xBF666666, "first coefficient limits")
    for a, b in ((0x4C2F9A, 0x4C2FA4), (0x4C5BB4, 0x4C5BBA),
                 (0x4C5E74, 0x4C5E7A), (0x4C6044, 0x4C6050), (0x4C6632, 0x4C6636)):
        check(pair(a, b) == 0x2031BCA8, "coefficient record")

    for scale, start, step, limit, end in (
        (0x4C5BB0, 0x4C5BBE, 0x4C5BCA, 0x4C5BD0, 0x4C5D08),
        (0x4C61F6, 0x4C61FC, 0x4C620C, 0x4C6212, 0x4C634A),
    ):
        check(literal(scale, "vldr") == 0x4AFFFE00, "Q23 coefficient multiplier")
        ins(step, "adds", 0x50)
        ins(limit, "cmp", 0x280)
        ins(end, "bne", start)
        loop = list(cs.disasm(data[off(start):off(end)], start))
        ops = [i.mnemonic for i in loop if i.mnemonic.startswith("v")]
        check(ops == ["vldr", "vmul.f32", "vcvt.s32.f32", "vstr"] * 20,
              "twenty conversions per iteration")
        for op, base in (("vldr", 0), ("vstr", 8)):
            actual = [i.operands[1].mem.disp for i in loop if i.mnemonic == op]
            check(actual == list(range(base, base+80, 4)), f"{op} displacements")
        print(f"{start:#010x}: 20 consecutive words x 8 iterations; scale=8388352")

    check(literal(0x4C0ECE) == literal(0x4C0F86) == 0x20322B94, "ready flag")
    check(literal(0x4C0EEC) == literal(0x4C0FA2) == 0x20322B88, "order, route 0")
    check(literal(0x4C0F02) == literal(0x4C0FCA) == 0x20322B8C, "order, route 3")
    for a, b, one, two in ((0x4C0FB6, 0x4C0FB4, 0x4030D000, 0x40309000),
                           (0x4C0FDE, 0x4C0FDC, 0x4030F000, 0x4030B000)):
        check((literal(a), literal(b)) == (one, two), "coefficient banks")
    ins(0x4C0D88, "blo", 0x4C0E5C)
    ins(0x4C0D96, "bne", 0x4C0DFA)
    print("Two bank pairs and channel order references match")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
