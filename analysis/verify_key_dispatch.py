#!/usr/bin/env python3
"""Verify selected app-thread and key dispatch paths in the unpacked 1.1.0.90 image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, FLASH

XIP = 0x0C018000

# Expected rows in storage order: key mask, event codes, literal label, Thumb callback.
UI = [
    (0x8000, (2, 4, 6, 8, 9), "google assistant key", 0x0C13EBFD),
    (1, (8,), "bt anc key", 0x0C0FD30D),
    (1, (6, 7, 9, 10, 11, 12), "app_ibrt_ui_test_key", 0x0C0F3105),
    (2, (8, 9, 6), "app_ibrt_service_test_key", 0x0C0F3101),
    (4, (8, 9, 6), "app_ibrt_service_test_key", 0x0C0F3101),
    (8, (8, 9), "app_ibrt_service_test_key", 0x0C0F3101),
]
# LDR pointing to an individual record, registration call, event, label, callback.
OTHER = [
    (0x0E5732, 0x0E5734, 17, "power on: normal", 0x0C0FCFF5),
    (0x0E5738, 0x0E573A, 18, "power on: both scan", 0x0C0FCFED),
    (0x0E573E, 0x0E5740, 19, "power on: factory mode", 0x0C0FD119),
    (0x0E5744, 0x0E5746, 20, "power on: finished", 0x0C0FCFDD),
    (0x0E5A68, 0x0E5A6A, 13, "ota function key", 0x0C0FD185),
    (0x0E5A6E, 0x0E5A70, 8, "bt function key", 0x0C0FD00D),
    (0x0E37DC, 0x0E37EA, 8, "bt function key", 0x0C0FB2B5),
]


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def word(off):
        return unpack_from("<I", data, off)[0]

    def insn(off):
        item = next(cs.disasm(data[off:off + 4], XIP + off, count=1), None)
        require(item is not None, f"decode {off:#x}")
        return item

    def literal(off, reg):
        item = insn(off)
        require(item.mnemonic.startswith("ldr") and item.reg_name(item.operands[0].reg) == reg
                and item.operands[1].mem.base == ARM_REG_PC, f"literal {off:#x}")
        return word(((off + 4) & ~3) + item.operands[1].mem.disp)

    def branch(off, target, kind="bl"):
        item = insn(off)
        require(item.mnemonic == kind and item.operands[-1].type == ARM_OP_IMM
                and item.operands[-1].imm == XIP + target, f"branch {off:#x}")

    def code(off, raw):
        require(data.startswith(bytes.fromhex(raw), off), f"code {off:#x}")

    # Mail pool, 4-byte queue entries, dispatcher and registration function.
    desc = literal(0xE7298, "r0") - FLASH
    require(unpack_from("<3I", data, desc) == (20, 48, 0x200F8688), "app mailbox")
    branch(0xE729A, 0x194DDC)
    code(0x194DF6, "0421 52f8240b")
    branch(0x194DFC, 0x19595C)
    require(literal(0xE71DE, "r5") == literal(0xE729E, "r3") == 0x200F862C, "queue handle")
    require(literal(0xE71E0, "r6") == word(0xE72E0) == 0x200F8634, "handler array")
    code(0xE71F0, "019b 202b f6d1 029c e368 142b 05d8 56f82330 04f11400 03b1 9847")
    code(0xE72CC, "0346 1428 9dbf 034a 0020 42f82310 4ff0ff30 7047")
    code(0xE7244, "eb68 3068 e360 6b69 6361 ab69 a361 eb69 e361 2b6a 2362 6b6a 6362")
    for load, call, pointer in [
        (0xE4C80, 0xE4C84, 0x0C0FCBD1), (0xE4A48, 0xE4A5A, 0x0C0FC841),
        (0xE36A4, 0xE36A8, 0x0C0FB401), (0xE3878, 0xE387C, 0x0C0FB401),
    ]:
        require(literal(load, "r1") == pointer, f"module callback {call:#x}")
        branch(call, 0xE72CC)
    for off, raw in [(0xE4C82, "0020"), (0xE4A3A, "0220"), (0xE36A6, "0e20"),
                     (0xE3820, "0e26"), (0xE387A, "3046")]:
        code(off, raw)

    # Debounce callback, key encoding and matching on the full key and low event byte.
    require(literal(0xE4C8E, "r1") == XIP + 0xE4B59, "producer callback")
    branch(0xE4C90, 0x7E820, "b.w")
    require(literal(0x7E826, "r5") == literal(0x7E52E, "r2") == 0x200D85FC, "key callback slot")
    code(0x7E832, "2960")
    code(0xE4B58, "0a4a 1378 032b 01d9 0020 7047 10b5 0024 8cb0 41ea0021 0133 6846 1370 0591 0394 0694")
    branch(0xE4B7A, 0xE721C)
    require(literal(0xE4B58, "r2") == literal(0xE4BD4, "r2") == 0x200F810A, "pending counter")
    code(0xE4BDC, "013b 1370 0b68 1a0a 0092 8df80430")
    branch(0xE4BEA, 0xE4B88)
    code(0xE4BB4, "2b68 0268 9a42 edd1 2b79 0279 9a42 e9d1 70bd")
    code(0xE4BEE, "28b1 c268 0346 12b1 6846 1969 9047")
    branch(0xE4C1C, 0xE4B88)
    code(0xE4C24, "2b68 0020 2360 2b79 2371 ab68 a360 eb68 e360 2b69 2361")
    require(unpack_from("<2I", data, literal(0xE4CA6, "r0") - FLASH) == (20, 20), "key pool")

    # A loop clears the old list and visits 0x190 / 0x14 records.
    for site in (0xE593A, 0xE5A94):
        branch(site, 0xDB1AC)
    branch(0xDB1AE, 0xE4C64)
    branch(0xE4C68, 0x9BE18, "b.w")
    require(data.startswith(b"list_clear\0", literal(0x9BE60, "r1") - FLASH), "list_clear label")
    code(0xDB1B4, "04f5c875 2046 1434")
    branch(0xDB1BC, 0xE4C18)
    branch(0xDB1C2, 0xDB1B8, "bne")
    rows = []

    def record(off, key, event, label, pointer):
        k, e, text, callback, arg = unpack_from("<5I", data, off)
        require((k, e, callback, arg) == (key, event, pointer, 0), f"record {off:#x}")
        require(data.startswith(label.encode() + b"\0", text - FLASH), f"label {off:#x}")
        entry = (callback & ~1) - XIP
        insn(entry)
        rows.append((off, k, e, label, callback, entry))

    start = literal(0xDB1B2, "r4") - FLASH
    for key, events, label, pointer in UI:
        for event in events:
            record(start + 20 * len(rows), key, event, label, pointer)
    require(len(rows) == 20 and len({row[1:3] for row in rows}) == 20, "UI bundle")
    code(0xE37DE, "03ad 0fce 0fc5 3368 03a8 2b60")
    for load, call, event, label, pointer in OTHER:
        off = literal(load, "r6" if load == 0xE37DC else "r0") - FLASH
        branch(call, 0xE4C18)
        record(off, 1, event, label, pointer)
    require(len({row[1:3] for row in rows}) == 25, "distinct pairs")
    require(len({row[4] for row in rows}) == 11, "distinct callbacks")
    code(0xDB100, "7047")
    branch(0xE530C, 0xE0938, "b.w")
    require(literal(0xE093A, "r4") == 0x200F6D28, "ANC state")
    for site in (0xE0946, 0xE0954):
        branch(site, 0xDF9B8)
    branch(0x126BFC, 0x11E718, "b.w")
    code(0x11E728, "2368 b3f5004f 01d0")

    # Timer callbacks, common conversion helper, click counting and hold transitions.
    require(literal(0x7E8A6, "r0") == literal(0x7E6AE, "r1") == XIP + 0x7E329, "normal timer")
    require(literal(0x7E868, "r0") == XIP + 0x7E67D, "startup timer")
    require(word(0x19DF7C) == 0x002B7295 and word(0x9184) == 0x200B96EC
            and word(0x9188) == 0x10624DD3, "conversion constants")
    code(0x9150, "1268 02fb00f0 00f2e730 a3fb0030 8009")
    for immediate, value, call in [
        (0x7E30C, 40, 0x7E310), (0x7E520, 400, 0x7E524),
        (0x7E4D6, 1500, 0x7E4DA), (0x7E49E, 5000, 0x7E4A4),
        (0x7E476, 500, 0x7E480), (0x7E486, 40, 0x7E488),
    ]:
        item = insn(immediate)
        require(item.mnemonic.startswith("mov") and item.operands[-1].imm == value,
                f"timer argument {immediate:#x}")
        branch(call, 0x19DF70)
    code(0x7E602, "6b7c 0024 0133 ef60 6b74")
    code(0x7E534, "0833 a888 d9b2 9047")
    code(0x7E578, "032b 7ff61eaf d6e7")
    code(0x7E4E4, "0621 374b 2a74 1b68 a971")
    code(0x7E4AC, "0721 454b a971")
    code(0x7E48C, "b6fbf0f0 8442")
    code(0x7E63E, "0d21 6888 9847")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    result = verify(parser.parse_args().unpacked.read_bytes())
    print("record_file\tkey\tevent\tlabel\tThumb_ptr\tentry_file")
    for off, mask, code_id, label, callback, entry in result:
        print(f"{off:#08x}", f"{mask:#06x}", code_id, label, f"{callback:#010x}",
              f"{entry:#08x}", sep="\t")
