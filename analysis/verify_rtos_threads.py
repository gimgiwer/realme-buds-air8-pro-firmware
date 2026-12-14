#!/usr/bin/env python3
"""Check the 1.1.0.90 main MCU's named thread creation paths without executing firmware."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

sys.dont_write_bytecode = True
from map_firmware import DIGEST, FLASH, inventory

XIP = 0x0C018000
ALIAS = 0x1FE00000
WRAPPER, API, SERVICE = 0x0C1ACC3C, 0x0C1AEE1C, 0x0C1AE9F0
VENEER = 0x002C4810

# File offsets of LDR r0, [pc, #imm]; only simple stores intervene before BL.
WRAPPED = {
    0x0678AA: "qc_thread",
    0x0DCEC8: "core_bridge_rx_thread",
    0x0DCED2: "core_bridge_tx_thread",
    0x0DE110: "app_anc_assist",
    0x0E0C1C: "app_anc",
    0x0E2B70: "BT_SYNC",
    0x0E72A6: "app_thread",
    0x0E9042: "app_audio_thread",
    0x0F38EE: "capsensor_thread",
    0x1189E4: "tws_ctrl",
    0x11DD7A: "gfps_thread",
    0x11EB32: "ai_thread",
    0x11F8CC: "ai_voice",
    0x1210C8: "voice_share",
    0x121B84: "ota_rx",
    0x1276D6: "communication_server",
    0x13A75E: "bes_bt_main",
    0x13BAB2: "hci_rx_thread",
    0x18CA2E: "audio_flinger",
    0x18CA52: "audio_flinger_cap",
    0x194114: "app_prompt_handler",
}
STORES = {
    "qc_thread": "1c70", "gfps_thread": "1970", "ai_thread": "1c70",
    "ota_rx": "1a60", "bes_bt_main": "1a60", "hci_rx_thread": "c4e907336762",
}


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def calls(data, sections):
    """Match Thumb BL T1 and B.W T4 at halfword boundaries. Not a reachability proof."""
    hits = {}
    for lo, hi, base in sections:
        for pos in range(lo, hi - 3, 2):
            a, b = unpack_from("<HH", data, pos)
            if a & 0xF800 != 0xF000 or b & 0x9000 != 0x9000:
                continue
            s = (a >> 10) & 1
            i1 = 1 ^ s ^ ((b >> 13) & 1)
            i2 = 1 ^ s ^ ((b >> 11) & 1)
            rel = (i1 << 23) | (i2 << 22) | ((a & 0x3FF) << 12) | ((b & 0x7FF) << 1)
            target = base + pos - lo + 4 + rel - (s << 24)
            if target in (WRAPPER, API, SERVICE, VENEER):
                hits[pos] = ("bl" if b & 0x4000 else "b.w", target)
    return hits


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    ram, code = [], []
    for lo, hi, name, base in inventory(data):
        if name.startswith("Main RAM") or name == "Main upper RAM":
            ram.append((lo, hi, base))
            code.append((lo, hi, base - ALIAS))
        elif name == "Main initialized data":
            ram.append((lo, hi, base))
        elif name.startswith("Main XIP") or name == "Early main XIP":
            code.append((lo, hi, base))

    def locate(va, regions):
        for lo, hi, base in regions:
            if base <= va < base + hi - lo:
                return lo + va - base
        raise ValueError(f"Unmapped address {va:#x}")

    def address(va):
        return va - FLASH if FLASH <= va < FLASH + len(data) else locate(va, ram)

    def word(off):
        return unpack_from("<I", data, off)[0]

    def match(off, pattern):
        raw = bytes.fromhex(pattern)
        require(data[off:off + len(raw)] == raw, f"instructions at {off:#x}")

    def literal(off, reg):
        h = unpack_from("<H", data, off)[0]
        require(h >> 8 == 0x48 + reg, f"LDR r{reg} at {off:#x}")
        return word(((off + 4) & ~3) + 4 * (h & 255))

    rows, expected = [], {0x194C44: ("b.w", API)}

    def add(name, call, target, entry, attr, fields=None):
        expected[call] = ("bl", target)
        if fields is None:
            fields = unpack_from("<9I", data, address(attr))
        label, _, _, _, stack, size, priority, _, _ = fields
        require(data.startswith(name.encode() + b"\x00", address(label)), name)
        require((entry & 1) and not (stack & 7) and size and not (size & 7), name)
        rows.append((name, call, attr, entry, locate(entry & ~1, code), stack, size, priority))

    # Post-indexed LDR splits a composite descriptor; the API selects a service.
    match(0x194C3C, "0246 18b1 52f8040b 02f0eab8 7047")
    match(0x196E40, "dff80cc0 00df")
    require(word(0x196E50) == SERVICE + 1, "service pointer")
    match(0x196A1E, "d5e90426 d5f818a0")
    for off, name in WRAPPED.items():
        stores = STORES.get(name, "")
        match(off + 2, stores)
        desc = literal(off, 0)
        add(name, off + 2 + len(stores) // 2, WRAPPER, word(address(desc)), desc + 4)

    # bt_service_thread builds attributes in RAM rather than copying a descriptor.
    match(0x11A174, "f8b5 224c 256d 05b1 f8bd 4ff44063 1827 0126 1f4a 2946 "
                    "c4e90b25 04f18002 e263 1c48 04f12c02 c4e91037 a664")
    base = literal(0x11A176, 4)
    add("bt_service_thread", 0x11A1A0, API, literal(0x11A194, 0), base + 0x2C,
        (literal(0x11A186, 2), 0, None, None, base + 0x80, 0xC00, 24, 1, None))

    # main's .data copy initially has no stack. The preceding helper fills it in.
    match(0x19723A, "fff7dbff 0648 0021 064a")
    match(0x1971F4, "0120 064a 064b 22f00702 0649 9b1a 23f00703 c1e90423 c861 7047")
    attr = literal(0x197242, 2)
    require(attr == literal(0x1971FE, 1), "main attributes")
    fields = list(unpack_from("<9I", data, address(attr)))
    require(fields[4:6] == [0, 0], "main stack initializer")
    fields[4] = literal(0x1971F6, 2) & ~7
    fields[5] = (literal(0x1971F8, 3) - fields[4]) & ~7
    fields[7] = 1
    add("main", 0x197244, API, literal(0x19723E, 0), attr, fields)

    veneer = locate(VENEER, code)
    match(veneer, "01b4 0248 8446 01bc 6047")
    require(literal(veneer + 2, 0) == API + 1, "SRAM veneer")
    add("norflash_api_thread", 0x013718, VENEER, literal(0x013716, 0), literal(0x013714, 2))

    match(0x196DDC, "38b5 0b4c 0021 a26d 0a48 fff703fe 0a4d 636e a862 0bb9 "
                    "0120 38bd 0021 e26d 0748")
    config = literal(0x196DDE, 4)
    require(config == 0x2C24CA14, "RTX configuration")
    require(word(address(config) + 0x64) == 16, "timer queue capacity")
    for name, pos, field in (("idle", 0x196DE6, 0x58), ("timer", 0x196DFC, 0x5C)):
        add(name, pos, SERVICE, literal(pos - 2, 0), word(address(config) + field))

    require(calls(data, code) == expected, "branch sites for four target addresses")
    spans = sorted((s, s + n) for *_, s, n, _ in rows)
    require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "stack intervals")
    require(sum(end - start for start, end in spans) == 0x1B6C0, "stack bytes")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    result = verify(parser.parse_args().unpacked.read_bytes())
    print("name\tBL_file\tattr_VA\tThumb_ptr\tentry_file\tstack_VA\tbytes\tpriority")
    for label, site, attributes, pointer, offset, stack_va, length, prio in result:
        print(label, f"{site:#08x}", f"{attributes:#010x}", f"{pointer:#010x}",
              f"{offset:#08x}", f"{stack_va:#010x}", f"{length:#x}", prio, sep="\t")
