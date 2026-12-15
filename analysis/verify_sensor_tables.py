#!/usr/bin/env python3
"""Verify the FFT and diagnostic tables in sensor segment 2 in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from math import cos, sin, tau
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

    def file_range(addr, lo, hi, size):
        check(lo < hi and off(addr) == lo and off(addr + size - 1) == hi - 1
              and hi - lo == size, f"exact range at {addr:#x}")

    def aligned_ascii(lo, hi):
        records = []
        p = lo
        while p < hi:
            q = data.index(b"\0", p, hi)
            nxt = (q + 4) & ~3
            check(q > p and nxt <= hi and all(0x20 <= c <= 0x7E for c in data[p:q])
                  and not any(data[q:nxt]), f"ASCII and zero alignment at {p:#x}")
            records.append((p, data[p:q].decode("ascii")))
            p = nxt
        check(p == hi, "no unconsumed bytes in string interval")
        return records

    # Arguments are real length, descriptor/complex/perm/real VA, count and
    # constructor anchors. Offsets below constrain each independently.
    for n, descriptor, coeff, perm, real, count, entry, desc_load, real_load, radix, branch in (
        (128, 0x2030077C, 0x2030138C, 0x203006EC, 0x2030158C, 56,
         0x540134, 0x54013E, 0x540152, 0, 0x5410AE),
        (256, 0x2030075C, 0x2030078C, 0x203001DC, 0x2030178C, 208,
         0x5400C4, 0x5400D0, 0x5400E4, 1, 0x5410B2),
        (512, 0x2030076C, 0x20300B8C, 0x2030037C, 0x20301B8C, 440,
         0x5400FC, 0x540108, 0x54011C, 2, 0x5410AA),
    ):
        half = n // 2
        check(unpack_from("<H2xIIH2x", data, off(descriptor)) == (half, coeff, perm, count),
              f"complex descriptor for real {n}")
        check(literal(desc_load) == descriptor and literal(real_load) == real and
              literal(branch) == entry + 1, f"FFT constructor and table references for {n}")
        verify_fields((
            (desc_load + 2, "strh", 0), (desc_load + 6, "ldrh", 12),
            (desc_load + 8, "strh", 16), (desc_load + 10, "strh", 12),
            (desc_load + 12, "ldr", 8), (desc_load + 14, "ldr", 4),
            (desc_load + 16, "str", 8), (desc_load + 18, "str", 4),
            (real_load + 4, "str", 20),
        ))
        raw = unpack_from(f"<{count}H", data, off(perm))
        check(count % 2 == 0 and all(x % 8 == 0 and x < half * 8 for x in raw),
              f"complex-sample byte offsets for {half}")
        ids = list(range(half))
        for a, b in zip(raw[0::2], raw[1::2]):
            ids[a // 8], ids[b // 8] = ids[b // 8], ids[a // 8]
        expected = [64 * (i & ((1 << radix) - 1)) + 8 * ((i >> radix) & 7) + (i >> (radix + 3))
                    for i in range(half)]
        check(ids == expected, f"mixed-radix permutation for {half}")
        for addr, length, funcs in ((coeff, half, (cos, sin)), (real, n, (sin, cos))):
            exact = tuple(fn(tau * i / length) for i in range(half) for fn in funcs)
            actual = unpack_from(f"<{2 * half}f", data, off(addr))
            check(len(actual) == len(exact) and all(abs(x - y) < 3e-8 for x, y in zip(actual, exact)),
                  f"all binary32 pairs at {addr:#x}")
        print(f"FFT {n}: {half} complex positions, {count // 2} swaps, "
              f"{half} complex and {half} real coefficient pairs")

    for addr, lo, hi, size in (
        (0x203001DC, 0x1E0D3C, 0x1E0EDC, 208 * 2),
        (0x2030037C, 0x1E0EDC, 0x1E124C, 440 * 2),
        (0x203006EC, 0x1E124C, 0x1E12BC, 56 * 2),
        (0x2030075C, 0x1E12BC, 0x1E12EC, 3 * 16),
        (0x2030078C, 0x1E12EC, 0x1E16EC, 128 * 8),
        (0x20300B8C, 0x1E16EC, 0x1E1EEC, 256 * 8),
        (0x2030138C, 0x1E1EEC, 0x1E20EC, 64 * 8),
        (0x2030158C, 0x1E20EC, 0x1E22EC, 64 * 8),
        (0x2030178C, 0x1E22EC, 0x1E26EC, 128 * 8),
        (0x20301B8C, 0x1E26EC, 0x1E2EEC, 256 * 8),
        (0x20302C8C, 0x1E37EC, 0x1E3978, 396),
        (0x20302E18, 0x1E3978, 0x1E3A30, 46 * 4),
        (0x20304318, 0x1E4E78, 0x1E51EC, 884),
        (0x203046B4, 0x1E5214, 0x1E521A, 6),
        (0x203046BC, 0x1E521C, 0x1E53AC, 400),
    ):
        file_range(addr, lo, hi, size)

    calls(0x541094, 0x54F3CE)
    calls(0x540FBC, 0x54F43C)
    calls(0x544E68, 0x54317E)
    verify_ops((
        (0x541094, "cmp", 256), (0x541098, "beq", 0x5410B2),
        (0x54109A, "cmp", 512), (0x54109E, "beq", 0x5410AA),
        (0x5410A0, "cmp", 128), (0x5410A2, "beq", 0x5410AE),
        (0x540FFE, "ldrh"), (0x541002, "ldrh"),
        (0x541006, "lsr", 2), (0x54100A, "lsrs", 2),
        (0x541018, "str"), (0x54101C, "str"), (0x541022, "ldr"),
        (0x54102A, "add", 2), (0x54102E, "cmp"),
        (0x541030, "str"), (0x541034, "str"), (0x541038, "bhi", 0x540FFE),
        (0x541044, "b", 0x540E64),
    ))
    verify_fields((
        (0x540FF2, "ldrh", 12), (0x540FF4, "ldr", 8),
        (0x540E8E, "ldr", 20), (0x540EC0, "vldr", -8),
        (0x540EC4, "vldr", -4), (0x540F38, "ldr", 20),
    ))

    # Trace name table; Capstone may omit a standalone instruction's IT suffix.
    ins(0x544E68, "cmp", 45)
    ins(0x544E6A, "itte")
    check(literal(0x544E6C) == 0x20302E18, "trace name pointer table")
    check(ins(0x544E6E, "ldr").operands[1].shift.value == 2, "4-byte name stride")
    ins(0x544E72, "movs", 0)
    names = aligned_ascii(0x1E37EC, 0x1E3978)
    ptrs = unpack_from("<46I", data, off(0x20302E18))
    check(tuple(off(p) for p in ptrs) == tuple(p for p, _ in names),
          "trace name pointers cover each aligned record in order")
    check({name for _, name in names} >= {"NONE", "RT_OS", "PLAYER", "QC_LOG"},
          "trace name examples")
    print("Trace lookup: 46 named entries and unsigned index check")

    mcpp = aligned_ascii(0x1E4E78, 0x1E51EC)
    fir = aligned_ascii(0x1E521C, 0x1E53AC)
    check(len(mcpp) == 30 and len(fir) == 12, "diagnostic record counts")
    for pos, items in (
        (0x5488DE, ((0x5488D4, "mcpp_srv_playback_algo_ctl"),)),
        (0x54885A, ((0x548850, "mcpp_srv_capture_algo_ctl"),)),
        (0x547B56, ((0x547B54, "mcpp_capture_ctl_cmd_send_handler_done"),)),
        (0x548C84, ((0x548C76, "algo_process_voice_assist_fir_lms_open"),
                    (0x548C7E, "[%s] sample_rate=%d, frame_len=%d, mic_num=%d, mode=%d"))),
        (0x548C34, ((0x548C2E, "algo_process_voice_assist_fir_lms_close"),)),
        (0x548C10, ((0x548C0A, "algo_process_voice_assist_fir_lms_ctl"),)),
    ):
        calls(0x543574, pos)
        for site, label in items:
            check(string(literal(site)) == label, f"logger cross-reference {label}")
    for site, label, call in (
        (0x548D0C, "algo_process_voice_assist_fir_lms_set_cfg", 0x548D10),
        (0x548BDE, "algo_process_voice_assist_fir_lms_process", 0x548BE2),
    ):
        check(string(literal(site)) == label, f"diagnostic cross-reference {label}")
        calls(0x543298, call)
    check(literal(0x548B12) == 0x203046B4 and
          unpack_from("<BxHH", data, off(0x203046B4)) == (3, 0x17, 0x18),
          "MCPP route prefix")
    mem(0x5479B2, "ldrh", 4)
    print("MCPP/FIR-LMS: 30 + 12 diagnostic records, route selector 3 / commands 0x17 and 0x18")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
