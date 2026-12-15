#!/usr/bin/env python3
"""Verify the sensor-hub FIR-LMS AEC path in unpacked 1.1.0.90."""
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

    def adr(a):
        return ((a + 4) & ~3) + ins(a, "adr").operands[1].imm

    def vimm(a, v):
        check(ins(a, "vmov").operands[1].fp == v, f"float immediate at {a:#x}")

    for name, entry, caller, at in (
        ("anc_fir_lms_aec_init", 0x54A8C0, 0x54A03A, 0x54A8D8),
        ("anc_fir_lms_aec_destroy", 0x54A97C, 0x54A13A, 0x54A982),
        ("anc_optimal_tf_process", 0x4C188C, 0x4C47AA, 0x4C1902),
    ):
        ins(entry, "push")
        calls(entry, caller)
        check(string(adr(at)) == name, f"diagnostic {name}")
        print(f"{name}: {caller:#010x} -> {entry:#010x} file={off(entry):#x}")

    # Three observed constructors with a zeroed option record and one partition.
    calls(0x54BA68, 0x54A906, 0x4C170E, 0x4C1720)
    verify_ops((
        (0x54A032, "movs", 240), (0x54A036, "mov", 32000),
        (0x54A8F2, "movs", 0), (0x54A8FC, "add", 8), (0x54A902, "movs", 1),
        (0x4C1688, "mov", 0), (0x4C1700, "add", 4), (0x4C1708, "movs", 1),
        (0x54BA76, "movs", 164), (0x54BA9A, "lsls", 1), (0x54BA9C, "rsb"),
        (0x54C0A4, "movs", 0), (0x54C0A8, "movt", 0x4120),
    ))
    verify_fields((
        (0x54A8F4, "strd", 16), (0x54A8F8, "strd", 8),
        (0x4C16F6, "strd", 12), (0x4C16FA, "strd", 4),
        (0x4C1714, "str", 44), (0x4C1726, "str", 48),
        (0x54BA82, "ldrb", 0), (0x54BA84, "strb", 4),
        (0x54BA86, "ldrb", 1), (0x54BA88, "strb", 5),
        (0x54BA8C, "strd", 16), (0x54BAA2, "strd", 24), (0x54BAA6, "str", 32),
        (0x54BAAE, "str", 36), (0x54BABC, "str", 40),
        (0x54BFD0, "str", 0), (0x54C090, "str", 4),
    ))
    calls(0x54F070, 0x54BA94)
    calls(0x54F394, 0x54BF68)
    ins(0x54BF66, "movs", 1)
    n = 2 * (1 << (240 - 1).bit_length())
    check((n, n - 240, n // 2 + 1) == (512, 272, 257), "AEC geometry")

    # The outer branch overwrites lane 1. Its callee reads both inputs first.
    calls(0x54A9D8, 0x54A300)
    verify_ops(((0x54A2D2, "cmp", 2), (0x54A2D4, "beq", 0x54A2F2),
                (0x54A304, "b", 0x54A2D6), (0x54A2FA, "mov")))
    verify_fields(((0x54A2F2, "ldr", 8), (0x54A2F4, "ldr", 24),
                   (0x54A2F6, "ldr", 0), (0x54A2FC, "ldr", 0)))
    check(literal(0x54A2F8) == literal(0x54A03E) == 0x2031A374, "lane wrapper context")
    check(literal(0x54A9F0, "vldr") == 0x3B800000 and
          literal(0x54AA3A, "vldr") == 0x43800000, "outer AEC scales")
    calls(0x54D120, 0x54AA32, 0x4C1998)

    # Spectrum, recurrent update, synthesis and float residual.
    calls(0x54F410, 0x54D362, 0x54D5BE, 0x54DF20)
    calls(0x54C620, 0x54DBF0)
    calls(0x54CB90, 0x54DCE0)
    calls(0x54F4E0, 0x54DCEE)
    verify_fields((
        (0x54D14E, "ldrd", 0x9C), (0x54D2E2, "ldr", 0x24),
        (0x54D358, "ldr", 0x30), (0x54D38C, "ldr", 0x28),
        (0x54D53E, "ldr", 0x28), (0x54D5B4, "ldr", 0x34),
        (0x54D5C2, "ldrb", 4), (0x54D5EA, "ldr", 0x44),
        (0x54D80C, "ldrb", 5), (0x54D96C, "ldr", 0x38),
        (0x54D98C, "ldr", 0x44), (0x54DBE4, "vstr", 0),
        (0x54C632, "ldrd", 0x38), (0x54C636, "ldr", 0x40),
        (0x54C638, "ldr", 0x88), (0x54DCD6, "ldrd", 0x3C),
        (0x54DD92, "vstr", 0), (0x54DF18, "ldr", 0x38),
        (0x54DFA2, "vstr", 12), (0x54E018, "ldrb", 5),
    ))
    vimm(0x54D5E6, 0.875)
    vimm(0x54D5FE, 0.125)
    vimm(0x54D9AC, 0.25)
    check(literal(0x54D9B0, "vldr") == 0x3A83126F, "power epsilon")
    verify_ops((
        (0x54D5CA, "cbz", 0x54D5E2), (0x54D812, "beq", 0x54D968),
        (0x54D2D0, "add"), (0x54D52C, "add"), (0x54D9CE, "vdiv"),
        (0x54C720, "vadd"), (0x54C748, "vsub"), (0x54C9A4, "vmul"),
        (0x54CA3E, "vadd"), (0x54CC8C, "vsub"), (0x54CCC2, "vstr"),
        (0x54DCFA, "bl", 0x554ACC), (0x54DD8A, "vsub"),
        (0x54DF60, "vrinta"), (0x54DF66, "vrintz"), (0x54E01E, "beq", 0x54E5B8),
    ))
    print("AEC: 512-word real spectra, 272 sample histories, reference power and rounded residual")

    # The second route updates transfer-function training state, not capture PCM.
    calls(0x4C188C, 0x4C4802)
    ins(0x4C47A0, "movs", 1)
    ins(0x4C47F8, "movs", 3)
    calls(0x542218, 0x4C192A, 0x4C1938, 0x4C197E, 0x4C198C)
    check(literal(0x4C191C, "vldr") == literal(0x4C1970, "vldr") == 0x3D000000, "training scale")
    verify_fields(((0x4C193C, "ldrd", 20), (0x4C1940, "ldr", 44), (0x4C1990, "ldrd", 24),
                   (0x4C1994, "ldr", 48), (0x4C1A98, "ldr", 44), (0x54EA30, "ldr", 64),
                   (0x54EA32, "ldrd", 0x98), (0x4C47C2, "ldr", 0x184),
                   (0x4C5F26, "ldr", 0x84), (0x4C5F38, "ldr", 0x88)))
    calls(0x541B98, 0x4C1960)
    calls(0x5422A4, 0x4C196C)
    ins(0x5422C0, "vsub")
    ins(0x4C1A9A, "b", 0x54E9E4)
    calls(0x54F4E0, 0x54EA3A)
    calls(0x54EB00, 0x4C1AAE, 0x4C1AB8)
    mem(0x54EB00, "ldr", 64)
    calls(0x4C1A98, 0x4C47CA)
    calls(0x4C5F24, 0x4C47D4)
    ins(0x4C5F32, "movs", 240)
    mem(0x4C5F42, "ldr", 956)
    verify_ops(((0x4C5F50, "cmn", 960), (0x4C6008, "bne", 0x4C5F40)))
    print("Transfer-function AEC: lane 1 vs. lane 0, then cleaned lane 1 vs. lane 4 - lane 3; 240 learned taps")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
