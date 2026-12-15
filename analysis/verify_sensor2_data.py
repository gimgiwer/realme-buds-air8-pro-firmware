#!/usr/bin/env python3
"""Verify the sensor RTOS objects, clock requests, and diagnostics in unpacked 1.1.0.90."""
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

    def file_span(va, lo, hi):
        check(lo < hi and off(va) == lo and off(va + hi - lo - 1) == hi - 1,
              f"exact range at {va:#x}")
        return data[lo:hi]

    def words(va, lo, hi, values):
        check(file_span(va, lo, hi) == b"".join(v.to_bytes(4, "little") for v in values),
              f"descriptor or table at {va:#x}")

    def formats(va, lo, hi, sites):
        raw = file_span(va, lo, hi)
        p = 0
        for site in sites:
            stop = raw.index(b"\0", p)
            end = (stop + 4) & ~3
            check(stop > p and end <= len(raw) and not any(raw[stop:end])
                  and all(c in (9, 10, 13) or 32 <= c <= 126 for c in raw[p:stop]),
                  f"aligned diagnostic record at {va + p:#x}")
            check(literal(site) == va + p, f"diagnostic reference at {site:#x}")
            p = end
        check(p == len(raw), f"complete diagnostic span at {va:#x}")

    # Bridge descriptors. The name strings are referenced by stored pointers.
    check(file_span(0x203035A0, 0x1E4100, 0x1E4168) == (
        b"core_bridge_tx_thread\0\0\0core_bridge_rx_thread\0\0\0"
        b"app_core_bridge_tx_mutex\0\0\0\0app_core_bridge_tx_mailbox\0\0"
    ), "four aligned bridge object names")
    words(0x20303608, 0x1E4168, 0x1E4178, (0x203035D0, 11, 0, 0))
    words(0x20303618, 0x1E4178, 0x1E41B4,
          (8, 8, 0x203090A8, *([0] * 6), 0x203035EC, *([0] * 5)))
    words(0x20303654, 0x1E41B4, 0x1E41DC,
          (0x00545791, 0x203035B8, 0, 0, 0, 0x203090B8, 4096, 40, 1, 0))
    words(0x2030367C, 0x1E41DC, 0x1E4204,
          (0x00545695, 0x203035A0, 0, 0, 0, 0x2030A0B8, 3072, 40, 1, 0))
    words(0x203036A4, 0x1E4204, 0x1E4224, [0] * 8)
    for site, value, call, target in (
        (0x546102, 0x20303608, 0x546104, 0x54FED4),
        (0x546120, 0x20303618, 0x546122, 0x54FF18),
        (0x54610C, 0x20303654, 0x54610E, 0x54FE48),
        (0x546116, 0x2030367C, 0x546118, 0x54FE48),
        (0x54608C, 0x203036A4, 0x546090, 0x54FEDC),
        (0x546080, 0x203036B4, 0x546082, 0x54FEDC),
    ):
        check(literal(site) == value, f"bridge descriptor reference at {site:#x}")
        calls(target, call)
    verify_ops((
        (0x54607E, "movs", 0), (0x54608A, "movs", 0),
        (0x54FEE0, "movw", 65535), (0x54FF24, "add", 12),
        (0x54FF32, "movs", 4),
    ))
    check(ins(0x54FF34, "ldr").op_str == "r0, [r2], #0x24",
          "second mailbox constructor uses second attr subrecord")
    check(ins(0x54FE4C, "ldr").op_str == "r0, [r2], #4", "thread creator extracts entry")
    calls(0x55249C, 0x54FF2A)
    calls(0x55092C, 0x54FF38)
    verify_fields((
        (0x54FF1C, "ldr", 8), (0x54FF22, "ldr", 4),
        (0x54FF28, "ldr", 0), (0x54FF30, "str", 0), (0x54FF3E, "str", 4),
        (0x54FF5E, "ldr", 0), (0x54FF74, "ldr", 4),
    ))
    print("Bridge objects: mutex, pool+pointer queue, RX/TX thread descriptors, two semaphore attributes")

    # Clock-request priorities are nominal software parameters, not measurements.
    words(0x20303700, 0x1E4260, 0x1E4280, (0, 0, 0, 26, 52, 78, 104, 208))
    words(0x20303724, 0x1E4284, 0x1E429C, (15, 18, 22, 28, 29, 40))
    check(literal(0x546188) == 0x30468000 and literal(0x5461B0) == 0x20303724
          and literal(0x54623C) == 0x20303700 and literal(0x54627A) == 0x203036FC,
          "nominal clock request gate and two overlapping table views")
    verify_ops((
        (0x54618A, "lsls"), (0x54618E, "asrs", 31), (0x546190, "and", 0x100),
        (0x546196, "beq", 0x5461CC), (0x546198, "cmp", 7), (0x54619C, "bhi", 0x546302),
        (0x5461AC, "movs", 17), (0x5461BE, "cmp", 7),
        (0x5461D4, "cmp", 0), (0x5461D6, "beq", 0x5462A8),
        (0x5461DC, "add"), (0x546232, "orrs"), (0x546266, "and", 31),
        (0x54626A, "ldr"), (0x54626E, "add"), (0x546272, "cmp", 7),
        (0x54627C, "cbz", 0x546298), (0x546282, "bhs", 0x54628A),
        (0x546288, "bhs", 0x546308), (0x54628A, "cmp", 8),
        (0x54628C, "beq", 0x5462EC), (0x546292, "adds", 4),
        (0x546298, "cmp", 0), (0x54629A, "bne", 0x54628E),
        (0x54629C, "movs", 0x18), (0x5462DE, "bic"), (0x5462EC, "ldr"),
        (0x5462F4, "movs", 7), (0x5462F6, "movs", 0x18),
    ))
    verify_fields(((0x54627E, "ldr", 0), (0x546284, "ldr", 4)))
    calls(0x542C44, 0x54629E, 0x5462F8)
    formats(0x203036C4, 0x1E4224, 0x1E4260, (0x5462EC, 0x5461C6))
    formats(0x203024F0, 0x1E3050, 0x1E3084, (0x542D78, 0x542D84, 0x542DAC))
    formats(0x20302ED0, 0x1E3A30, 0x1E3A70, (0x556AF8,))
    ins(0x556AFA, "rsb", 100)
    calls(0x543574, 0x556AFE)
    print("Clock request arbitration: eight weights, adjacent thresholds, bounded owner table; usage formatter")

    # Normal trace client and periodic timer descriptors.
    words(0x20303980, 0x1E44E0, 0x1E44F0, (0x20303990, 0x546D9D, 0x546D95, 0x546D8D))
    check(file_span(0x20303990, 0x1E44F0, 0x1E44F8) == b"SENS/\0\0\0", "trace client prefix")
    check(literal(0x546DCC) == 0x20303980, "trace client init record")
    calls(0x5470D8, 0x546DCE)
    verify_fields(((0x5470DC, "ldr", 0), (0x5470E4, "ldr", 4),
                   (0x5470EA, "ldr", 8), (0x5470F0, "ldr", 12)))
    words(0x203039E4, 0x1E4544, 0x1E4558, (0x546E11, 0x2030399C, 0, 0, 0))
    check(string(0x2030399C) == "sensor_hub_ping_mcu_timer" and
          literal(0x546E58) == 0x203039E4, "named timer init record")
    ins(0x546E56, "movs", 1)
    ins(0x546E3E, "movw", 10000)
    calls(0x54FEC4, 0x546E5A)
    calls(0x5503F4, 0x546E42)
    print("Trace client prefix and three callbacks, named 10,000-unit timer start")

    # Exact pool geometry and one instruction reference per string, including
    # every 4-byte alignment boundary and a permitted tab/newline in formats.
    formats(0x20302438, 0x1E2F98, 0x1E3008, (0x542852, 0x542836))
    formats(0x20302BB8, 0x1E3718, 0x1E37EC,
            (0x544934, 0x544942, 0x544962, 0x544C1C, 0x544B8C, 0x544B9C))
    formats(0x20303AAC, 0x1E460C, 0x1E480C,
            (0x5472EC, 0x547302, 0x5472CE, 0x54731C, 0x5473F0,
             0x547488, 0x547600, 0x5475F8, 0x54752A, 0x54756E))
    formats(0x20304060, 0x1E4BC0, 0x1E4E78,
            (0x547CD6, 0x547CE4, 0x547CEE, 0x547CF8, 0x547D02, 0x547D0C,
             0x547D18, 0x547D24, 0x547D34, 0x547D40, 0x5480B0, 0x547FCC,
             0x547E6E, 0x5480A6, 0x54805A, 0x548066, 0x548146, 0x548382,
             0x548390, 0x548484, 0x5487A6, 0x54896E, 0x548AB2, 0x548AEE))
    verify_fields(tuple((a, "ldr", d) for a, d in (
        (0x547CE2, 8), (0x547CEC, 12), (0x547CF6, 20), (0x547D00, 24), (0x547D0A, 36),
    )))
    print("Diagnostic pools: all 2 C heap, 6 channel, 10 hardware timer and 24 capture/playback references")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
