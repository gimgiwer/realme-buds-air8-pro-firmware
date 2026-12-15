#!/usr/bin/env python3
"""Verify capture callbacks, CP task 8 and FIR mode selection in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from pathlib import Path
from math import log10
from struct import pack, unpack_from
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
        ("load_capture_algo_process", 0x549188, 0x547D6E, literal(0x54918C)),
        ("voice_assist_fir_lms_set_cfg", 0x54A1D0, 0x548C1A, literal(0x54A1DA)),
        ("anc_fir_lms_aec_init", 0x54A8C0, 0x54A03A, adr(0x54A8D8)),
        ("anc_fir_lms_aec_destroy", 0x54A97C, 0x54A13A, adr(0x54A982)),
        ("anc_ff_fir_lms_destroy", 0x4C4394, 0x54A166, adr(0x4C439A)),
        ("cp_accel_open", 0x54F670, 0x54A450, literal(0x54F698)),
        ("cp_accel_close", 0x54F774, 0x54A610, literal(0x54F78C)),
        ("fir_lms_cp_deinit", 0x54A5B4, 0x54A142, literal(0x54A5BC)),
        ("flr_lms_cp_switch_event_detection_core", 0x54A318, 0x549DB4, literal(0x54A388)),
        ("fir_lms_fifo_put_data", 0x549ADC, 0x54A6BE, literal(0x549B02)),
        ("anc_optimal_tf_create", 0x4C1618, 0x4C3C2C, pair(0x4C17B8, 0x4C17BE)),
        ("anc_optimal_tf_process", 0x4C188C, 0x4C47AA, adr(0x4C1902)),
    ):
        ins(site, "bl", entry)
        ins(entry, "push")
        check(string(label) == name, f"diagnostic {name}")
        print(f"{name}: {site:#010x} -> {entry:#010x} file={off(entry):#x}")

    def mem(site, op, displacement):
        i = ins(site, op)
        check(i.operands[-1].mem.disp == displacement, f"displacement at {site:#x}")
        return i

    def calls(target, *sites):
        for site in sites:
            ins(site, "bl", target)

    def pointers(address, *targets):
        actual = unpack_from(f"<{len(targets)}I", data, off(address))
        check(actual == tuple(t | 1 for t in targets), f"Thumb pointers at {address:#x}")

    # Capture table: selector, 5 stored Thumb pointers and matching slot calls.
    ins(0x549198, "cmp", 4)
    table(0x54919C, [0x5491A6, 0x5491AE, 0x5491AA, 0x5491A6, 0x5491A6])
    cap = literal(0x5491AA)
    check(cap == 0x2030484C and off(cap) == 0x1E53AC, "capture table")
    mem(0x547D76, "str", 0x13C)
    for n, (suffix, entry, name, ctx, slot, dispatch) in enumerate((
        ("open", 0x548C54, 0x548C76, 0x547D88, 0x547D8E, 0x547D90),
        ("close", 0x548C2C, 0x548C2E, 0x548472, 0x548476, 0x548478),
        ("set_cfg", 0x548D04, 0x548D0C, 0x548784, 0x54878A, 0x54878E),
        ("ctl", 0x548C00, 0x548C0A, 0x54889A, 0x5488A4, 0x5488A6),
        ("process", 0x548B28, 0x548BDE, 0x548594, 0x54859C, 0x5485A0),
    )):
        pointers(cap + 4*n, entry)
        check(string(literal(name)) == "algo_process_voice_assist_fir_lms_" + suffix, suffix)
        outer = mem(ctx, "ldr", 0x13C)
        inner = mem(slot, "ldr", 4*n)
        check(outer.operands[0].reg == inner.operands[-1].mem.base, "context register")
        check(inner.operands[0].reg == ins(dispatch, "blx").operands[0].reg, "dispatch")
        print(f"capture slot {n}: {suffix} {dispatch:#010x} -> {entry:#010x}")

    # The diagnostic mentions 120; the unsigned multiply / shift are division by 240.
    k = literal(0x548B30)
    ins(0x548B3C, "umull")
    ins(0x548B42, "lsrs", 7)
    ins(0x548B4A, "rsb")
    ins(0x548B50, "subs")
    ins(0x548B54, "bne", 0x548BDE)
    check("120 data_len" in string(literal(0x548BE0)), "length diagnostic")
    check(k == ((1 << 39) + 239) // 240, "reciprocal")
    check(all((x*k >> 39) == x//240 for x in (0, 119, 120, 239, 240, 480, 2**32-1)),
          "example lengths")
    ins(0x548B56, "cmp", 239)
    ins(0x548B94, "movs", 240)
    ins(0x548BD6, "add", 960)
    calls(0x54A2B8, 0x548BCA)
    calls(0x54A684, 0x54A2DA)
    for j, site in enumerate((0x548B98, 0x548BA0, 0x548BAA, 0x548BB4, 0x548BBE)):
        mem(site, "ldr", 4*j)

    # Allocation vectors and routes through the three constructors.
    calls(0x549FC4, 0x548C8A)
    calls(0x54982C, 0x54A018)
    calls(0x5499A0, 0x54A02A)
    calls(0x549A50, 0x54A02E)
    calls(0x4C87CC, 0x54A05A)
    calls(0x4C2F80, 0x54A07C)
    for site, ptr, first, second, release in (
        (0x54A058, 0x203069E8, 0x549810, 0x5497F0, 0x5497A0),
        (0x549A50, 0x20306A00, 0x549984, 0x549964, 0x549914),
        (0x54A070, 0x20306A5C, 0x549DDC, 0x549C88, 0x549C84),
    ):
        check(literal(site) == ptr, "allocation vector")
        pointers(ptr, first, second, release)
        ins(second if second == 0x549C88 else second+2, "mul")
        print(f"memory callbacks: {ptr:#010x} file={off(ptr):#x}: "
              f"{first:#x} {second:#x} {release:#x}")
    check(literal(0x54A014) == 0x202E1D70 and literal(0x5499A6) == 0x20313368
          and literal(0x54A004) == 0x20360000, "three memory areas")
    ins(0x54982E, "mov", 0x8400)
    ins(0x5499A2, "mov", 0x7000)
    ins(0x54A008, "mov", 0x26000)
    calls(0x546974, 0x549850, 0x5499C4)
    calls(0x554CD6, 0x549806, 0x549820, 0x54997A, 0x549994, 0x549CB8, 0x549E0A)
    ins(0x5497A6, "b", 0x546AE8)
    ins(0x54991A, "b", 0x546AE8)
    ins(0x549C84, "bx")
    for x, load, disp, indirect in (
        (0x4C87F8, 0x4C87F4, 4, 0x4C87FE), (0x4CCEBC, 0x4CCEB8, 4, 0x4CCEC2),
        (0x54A8E8, 0x54A8E6, 0, 0x54A8EA), (0x4C2FCA, 0x4C2FC6, 0, 0x4C2FCE),
    ):
        size = {0x4C87F8: 252, 0x4CCEBC: 176, 0x54A8E8: 24, 0x4C2FCA: 2428}[x]
        ins(x, "movw" if size > 255 else "movs", size)
        check(mem(load, "ldr", disp).operands[0].reg == ins(indirect, "blx").operands[0].reg,
              "allocation slot")
    calls(0x4CCE98, 0x4C8B1A)
    calls(0x4C8BB8, 0x54A154)
    calls(0x4CCF94, 0x4C8BF8)
    for addr in (0x4CCF9E, 0x4CCFA8, 0x4CCFB2, 0x4CCFBC, 0x4CCFC6, 0x4CCFD0, 0x4CCFD6):
        mem(addr, "ldr", 8)

    # CP registration links the two code views without a direct BL to the worker.
    ins(0x54A442, "movs", 8)
    task = literal(0x54A444)
    check(task == 0x203054AC and unpack_from("<5I", data, off(task)) ==
          (0, 0x4C09F5, 0, 0, 0), "CP descriptor")
    check(literal(0x54F684) == literal(0x4C0A9C) == literal(0x4C0CA2) == 0x20322B98,
          "CP registry")
    for j in range(4):
        mem(0x54F6CE + 4*j, "ldr", 4+4*j)
        mem(0x54F6D0 + 4*j, "str", 4+4*j)
    check(literal(0x54F6F4) == 0x54F5BD and literal(0x54F5F4) == 0x4C0A91,
          "accel_main and event receiver")
    calls(0x4C0BE4, 0x54F630)
    mem(0x4C0AB6, "ldr", 8)
    mem(0x4C0CBA, "ldr", 4)
    ins(0x4C0CC2, "blx")
    ins(0x4C0CCC, "add", 2)
    ins(0x4C0CD0, "add", 18)
    ins(0x4C0CD6, "add", 20)
    ins(0x54A60E, "movs", 8)
    for a in (0x54A6E8, 0x54A73C):
        ins(a, "movs", 0x80)
        ins(a+8, "b", 0x54F844)
    ins(0x4C0A9A, "lsrs", 4)
    ins(0x4C0AA0, "and", 15)
    print("CP: task 8, event 0, deferred callback 0x004c09f4")

    # FIFO geometry: audio x 5 and a separate control ring.
    for descriptor, base, controls, label, load, put, get, name in (
        (0x202EDE48, 0x202EDEC0, 0x202F1AC0, "fir_lms_fifo", 0x54A492, 0x54A6BA, 0x4C09FC, 0x54A4BC),
        (0x202EA170, 0x202EA1E8, 0x202EDDE8, "event_detection_fifo", 0x54A4C4, 0x54A6FC, 0x4C09FE, 0x54A4EE),
    ):
        check((literal(load), literal(load+2)) == (base, controls), label)
        check(literal(load+16) == literal(put) == literal(get) == descriptor, label)
        check(label in string(literal(name)), label)
        for delta, size in ((4, 3072), (12, 6144), (22, 9216), (26, 12288)):
            ins(load+delta, "add", size)
        check(base+5*3072 == controls, "five contiguous lanes")
    calls(0x549A58, 0x54A4B4, 0x54A4E6)
    for site in (0x549A62, 0x549A84, 0x549A92, 0x549AA0, 0x549AAE):
        ins(site, "mov", 3072)
    ins(0x549ABC, "movs", 96)
    ins(0x549ACA, "adds", 100)
    ins(0x549AD0, "cmp", 19)
    calls(0x549674, 0x549B22, 0x549B30, 0x549B3E, 0x549B4C, 0x549B5A, 0x549B64)
    calls(0x5496C8, 0x549BC4, 0x549BD2, 0x549BE0, 0x549BEE, 0x549BFC)
    ins(0x549C0C, "b", 0x5496C8)
    check(literal(0x54A69E) == literal(0x4C0A02) == literal(0x54A31C) == 0x2031BC84,
          "routing byte")
    calls(0x549ADC, 0x54A6BE, 0x54A6FE)
    ins(0x54A6A6, "cbnz", 0x54A6F4)
    ins(0x4C09F8, "movs", 3)
    calls(0x549AC8, 0x4C0A0C, 0x4C0A1C, 0x4C0A6E)
    calls(0x549B94, 0x4C0A32, 0x4C0A5E)
    calls(0x4C0654, 0x54A6B0, 0x4C0A66)
    calls(0x4C07B8, 0x4C0A3E)
    calls(0x4C9838, 0x4C067A)
    calls(0x4C4560, 0x4C0824)
    for site in (0x4C0A26, 0x4C0A58, 0x54A6B4, 0x54A6F6):
        ins(site, "movs", 240)
    for site in (0x4C0A52, 0x54A6A8, 0x54A6F4):
        ins(site, "movs", 20)
    ins(0x4C0A22, "mov", 20)
    ins(0x4C0A48, "bne", 0x4C0A06)
    ins(0x4C0A6A, "b", 0x4C0A36)
    mem(0x4C07E2, "ldr", 24)
    ins(0x4C07F6, "vsub")
    ins(0x4C06A0, "movs", 52)
    ins(0x4C06C2, "mov", 268)
    calls(0x54A780, 0x4C06CA)
    print("FIFO: five 3072-byte rings + 96-byte control ring per route; 240 samples, 20 control bytes")

    # Input-mode lookup is separate from the classifier result.
    table(0x54A1E8, [0x54A1F6, 0x54A23A, 0x54A23A, 0x54A25A, 0x54A26A,
                     0x54A284, 0x54A226, 0x54A226, 0x54A22A])
    mem(0x54A200, "strb", 36)
    modes = literal(0x54A8AC)
    ins(0x54A8AE, "rsb")
    mem(0x54A8B6, "ldr", 24)
    classes = [unpack_from("<I", data, off(modes)+28*i+24)[0] for i in range(14)]
    check(modes == 0x203054C0 and classes == [0,2,1,1,1,1,1,1,3,3,1,3,3,1], "mode classes")
    calls(0x54A8AC, 0x54A2CE, 0x549CFA, 0x4C08AA, 0x4C0960)
    ins(0x54A2D2, "cmp", 2)
    ins(0x54A2D4, "beq", 0x54A2F2)
    calls(0x54A9D8, 0x54A300)
    calls(0x54D120, 0x54AA32, 0x4C1998)
    check(literal(0x54A9F0, "vldr") == 0x3B800000 and literal(0x54AA3A, "vldr") == 0x43800000,
          "AEC scale")
    for site, value in ((0x549D3E, 0), (0x549D6C, 0), (0x549D9A, 0), (0x549DB4, 1)):
        ins(site-2, "movs", value)
        calls(0x54A318, site)
    print("mode classes:", classes)

    # Optimal TF uses the 32 kHz / 240-sample branch, not the event FFT size.
    table(0x4C18E6, [0x4C18F0, 0x4C191C, 0x4C18F0, 0x4C1944, 0x4C18F0])
    calls(0x4C188C, 0x4C4802)
    mem(0x4C3C30, "str", 396)
    mem(0x4C6624, "ldr", 396)
    ins(0x4C6628, "b", 0x4C1AA0)
    ins(0x4C1652, "cmp", 32000)
    ins(0x4C165A, "beq", 0x4C1680)
    ins(0x4C1680, "movw", 257)
    ins(0x4C1684, "mov", 512)
    ins(0x4C1734, "movs", 200)
    ins(0x4C1736, "mov", 400)
    ins(0x4C1742, "sdiv")
    ins(0x4C1746, "sdiv")
    calls(0x54EB00, 0x4C1AAE, 0x4C1AB8)
    ins(0x4C1B32, "vdiv")
    ins(0x4C1B36, "vdiv")
    ins(0x4C1B4E, "vsqrt")
    ins(0x4C1DC6, "blo", 0x4C1DAC)
    calls(0x54F12C, 0x4C1DB2, 0x549EA4)
    ins(0x4C1DDA, "vdiv")
    calls(0x549E84, 0x4C09AA)
    calls(0x4C6624, 0x549E90)
    check(literal(0x549E98, "vldr") == 0x3B000000, "calibration scale")
    values = literal(0x549EEA)
    check(values == 0x203051D4 and data[off(values):off(values)+16] ==
          pack("<4f", -13.3, -12.1, -10.8, -9.9), "reference features")
    check(literal(0x549EB8, "vldr") == unpack_from("<I", data, off(values))[0], "first feature")
    ins(0x549EE6, "bmi", 0x549EFC)
    ins(0x549F1C, "cmp", 5)
    ins(0x549F38, "cbnz", 0x549F76)
    ins(0x549F84, "adds", 1)
    ins(0x549F60, "beq", 0x549F6C)
    calls(0x549E2C, 0x549F68)
    print("optimal TF: bins", list(range(200*512//32000, 400*512//32000)),
          "references", unpack_from("<4f", data, off(values)))

    # Algebraic model in Python doubles, not instruction emulation.
    ins(0x54F132, "bfi", 9)
    words = [literal(a, "vldr") for a in (0x54F14E, 0x54F13A, 0x54F15A, 0x54F13E, 0x54F152, 0x54F16A)]
    a, b, c, d, e, f = unpack_from("<6f", pack("<6I", *words))
    errors = []
    for x in (0.05, 0.125, 0.5, 1.0, 2.0, 10.0, 125.0):
        bits = unpack_from("<I", pack("<f", x))[0]
        m = unpack_from("<f", pack("<I", (bits & 0x7FFFFF) | 0x3F000000))[0]
        approx = (bits*a + e + m*c + d/(m+b))*f
        errors.append(abs(approx-log10(x)))
    check(max(errors) < 0.00003, "log10 model, seven spot checks")
    print(f"log10 model: max absolute difference on seven inputs {max(errors):.8f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
