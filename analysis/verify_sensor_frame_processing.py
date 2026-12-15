#!/usr/bin/env python3
"""Verify sensor overlap and event-to-FIR frame processing in unpacked 1.1.0.90."""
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

    for name, entry, site, label in (
        ("event_detection_reset", 0x4C8720, 0x54A234, 0x4C8728),
        ("event_detection_set_fir_flag", 0x4C9BC0, 0x54A264, 0x4C9BDE),
        ("event_detection_set_anc_on_flag", 0x4C9C44, 0x4C097E, 0x4C9C4C),
    ):
        ins(site, "bl", entry)
        ins(entry, "push")
        p = ((label + 4) & ~3) + ins(label, "adr").operands[1].imm
        check(string(p) == name, f"diagnostic {name}")
        print(f"{name}: {site:#010x} -> {entry:#010x} file={off(entry):#x}")

    # Constructor and dispatcher: 256 samples, 120 fresh, per-lane history.
    verify_ops((
        (0x4C8808, "movs", 120), (0x4C880C, "mov", 16000),
        (0x4C8822, "lsls", 1), (0x4C8828, "adds", 1),
        (0x4C991E, "cmp", 69), (0x4C9920, "bgt", 0x4C9976),
        (0x4C9972, "cmp", 69), (0x4C9974, "ble", 0x4C9922),
    ))
    for a in (0x4C8A62, 0x4C8A94, 0x4C8AC4):
        ins(a, "subs")
        ins(a + 2, "movs", 4)
    for a, disp in ((0x4C8A6C, 0x60), (0x4C8A9C, 0x6C), (0x4C8ACC, 0x78)):
        mem(a, "str", disp)
    calls(0x4C8CAC, 0x4C9980)
    calls(0x54EB04, 0x4C8D16, 0x4C8D96, 0x4C8E16)
    for a in (0x4C8D0C, 0x4C8D8C, 0x4C8E0C):
        ins(a, "movs", 1)

    # Join, retention before weighting, and reciprocal input/output scaling.
    verify_ops((
        (0x54EB2A, "subs"), (0x54EBF0, "ldr"), (0x54EC7C, "add"),
        (0x54EC94, "ldr"), (0x54EC98, "str"), (0x54ECB8, "bne", 0x54EC94),
        (0x54ECC4, "beq", 0x54ECF4), (0x54ED24, "vmul"),
        (0x4CDA46, "vdiv"), (0x4CDA58, "vmul"), (0x4CDB14, "b", 0x4CDB18),
        (0x54EDF0, "vcvt"), (0x54EE14, "vmul"),
    ))
    verify_fields((
        (0x54EB5C, "ldr", 16), (0x54EB62, "str", 16), (0x54EBF6, "str", 16),
        (0x54ED2C, "vstr", 16), (0x54EE1C, "vstr", 16),
    ))
    calls(0x4CDA28, 0x54EDDE)
    for a in (0x4C8CD0, 0x4C8D4E, 0x4C8DCE):
        check(ins(a, "vmov").operands[1].fp == 1, "unit scale")
    calls(0x542218, 0x4C8D26, 0x4C8DA6, 0x4C8E26)
    calls(0x54F26C, 0x4C8D38, 0x4C8DB8, 0x4C8E38)
    print("Overlap: 136 history + 120 new; raw suffix copied before window, unit post-scale")

    # Event-control word, grouped status, and distinct report fields.
    verify_ops((
        (0x4C943A, "movw", 0x0101), (0x4C943E, "movt", 0x0100),
        (0x4C945C, "cmp", 2), (0x4C945E, "beq", 0x4C9634),
        (0x4C90DE, "movs", 2), (0x4C90E0, "cmp", 2),
        (0x4C90E4, "movs", 1), (0x4C90EE, "mov"),
    ))
    verify_fields((
        (0x4C9436, "strb", 8), (0x4C9442, "str", 0),
        (0x4C9636, "strh", 0), (0x4C963A, "strb", 3),
        (0x4C96BA, "strh", 0), (0x4C979C, "strb", 3), (0x4C9992, "strb", 3),
        (0x4C90D4, "ldrb", 0), (0x4C911C, "str", 0xB4),
    ))
    for pos, prefix, names in (
        (0x20306A78, "HOWLING_STATUS_", ["INVALID", "NORMAL", "HOWLING", "DUALPEAK"]),
        (0x20306AC0, "ENV_NOISE_STATUS_", ["SMALL", "QUIET", "MIDDLE", "LARGE"]),
    ):
        check([string(p) for p in unpack_from("<4I", data, off(pos))] ==
              [prefix + s for s in names], "status names")
    check(ins(0x4C90D6, "vmov").operands[1].fp == 0.75, "wind class metric split")
    verify_fields(((0x4C939A, "ldr", 0x9C), (0x4C939E, "ldrb", 0x14),
                   (0x4C9404, "strb", 0xA0), (0x4C9C58, "strb", 0x4C),
                   (0x4C931A, "ldrb", 0x4C)))
    for a, disp, expected in ((0x4C93A4, 0xB4, 1), (0x4C93AC, 0xD8, 2), (0x4C93B4, 0xEC, 0)):
        i = mem(a, "ldr", disp)
        ins(a + i.size, "cmp", expected)
        ins(a + i.size + 2, "bne", 0x4C9388)
    calls(0x4CCAC4, 0x4C93CA)
    calls(0x4CB330, 0x4C932A)
    check(string(0x202E093E) == "LEAK STATUS: switch from %d to %d", "sensor leak label")
    verify_ops((
        (0x4C9BC8, "lsls", 29), (0x4C9BD0, "and", 4),
        (0x4C99BC, "cmp", 100), (0x4C99DA, "orr", 1),
        (0x4C99E8, "orrs"), (0x4C9A06, "bic", 1),
        (0x4C9A10, "cmp", 3), (0x4C9A1A, "bls", 0x4C9A36),
        (0x4C9A2E, "orr", 4), (0x4C9A5C, "lsls", 29),
        (0x4C9A68, "bic", 4), (0x4C9A80, "bic", 4),
        (0x4C9AE4, "add", 16), (0x4C9AEE, "movs", 12), (0x4C9B0E, "adds", 4),
    ))
    verify_fields((
        (0x4C9BD8, "str", 0x8C), (0x4C9A0A, "str", 0x24),
        (0x4C9A0E, "ldrb", 0x10), (0x4C9A62, "strb", 8), (0x4C9A6C, "str", 0x8C),
        (0x4C9ADC, "str", 4), (0x4CB61C, "vldr", 36), (0x4C9B04, "vstr", -16),
    ))
    calls(0x4CB61C, 0x4C9AFE)
    print("Event record: stage-gated bytes 0,1,3; mask at +4; change at +8; float at +12")

    calls(0x4C9838, 0x4C067A)
    check(literal(0x4C066E) == 0x2031B758 and literal(0x4C0698) == 0x2031B7A8, "result addresses")
    for a in (0x4C0680, 0x4C0686, 0x4C068C):
        ins(a, "cmp", 1)
        ins(a + 2, "beq", 0x4C0696)
    verify_ops((
        (0x4C06A0, "movs", 52), (0x4C06C2, "mov", 268),
        (0x54A7F8, "b", 0x547B48),
        (0x4C45BC, "add", 0x1A8), (0x4C45C8, "ldm"), (0x4C45CE, "stm"),
        (0x4C46AA, "lsrs", 1), (0x4C4924, "lsls", 31), (0x4C492A, "bne", 0x4C4988),
    ))
    calls(0x54A780, 0x4C06CA)
    calls(0x547B48, 0x54A724)
    calls(0x4C4560, 0x4C0824)
    verify_fields((
        (0x4C45CC, "ldr", 16), (0x4C45D6, "str", 0x1B4),
        (0x4C45DC, "str", 0x1B8), (0x4C4738, "ldr", 0x1B4),
        (0x4C473E, "str", 0x1A0), (0x4C4914, "ldrb", 0x1AB), (0x4C491E, "ldrb", 0x1AC),
    ))
    print("FIR ingress: five 32-bit words; mask bit 0 gates main update working path")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
