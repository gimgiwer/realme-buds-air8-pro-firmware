#!/usr/bin/env python3
"""Read the gesture defaults and verify selected Thumb sites. No target execution."""
import argparse
import hashlib
from pathlib import Path
import struct

SHA256 = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000


def verify(image):
    if hashlib.sha256(image).hexdigest() != SHA256:
        raise ValueError("expected the unpacked 1.1.0.90 image")

    def read(va, fmt):
        if 0x200C8180 <= va < 0x200CE544:
            offset = 0x23E104 + va - 0x200C8180
        elif va >= FLASH:
            offset = va - FLASH
        else:
            offset = va - XIP
        return struct.unpack_from("<" + fmt, image, offset)

    def check(value, expected, label):
        if value != expected:
            raise ValueError(f"{label}: got {value!r}, expected {expected!r}")

    def code(va, file_order):
        data = bytes.fromhex(file_order)
        check(image[va-XIP:va-XIP+len(data)], data, f"Thumb site {va:#010x}")

    # The sensor touch-state machine is separate from the generic key timer.
    cfg = read(0x2C21F4D0, "ii4B9H")
    check(cfg, (-5000, -3500, 6, 3, 2, 0, 450, 20, 400, 400, 400, 400,
                1600, 5000, 20000), "gesture configuration")
    code(0x0C10B76E, "1920 01f05afc b3ee010a 01f050fc")
    code(0x0C10DBEC, "8145 29da e145 d4bf 4ff0040c 4ff0080c")
    code(0x0C10D3BE, "dfe814f0")  # TBH [pc,r4,lsl #1]
    branches = read(0x0C10D3C2, "43H")
    targets = [0x0C10D3C2 + 2 * branches[i] for i in [0, 8, 9, 10, 11]]
    check(targets, [0x0C10D968, 0x0C10D90C, 0x0C10D4FA, 0x0C10D9A2,
                    0x0C10D98C], "tap state targets")
    code(0x0C10D968, "9bf80000 0828")
    code(0x0C10D984, "01f81200 0420")
    for address, candidate in [(0x0C10DAB2, 9), (0x0C10DABC, 10),
                               (0x0C10DAA8, 11), (0x0C10D99E, 12)]:
        check(read(address, "BB"), (candidate, 0x26), "next candidate MOVS r6")
    code(0x0C10D728, "b8f81870 b0f800c0 53f83e00 201a 0cfb00fc bc45")
    code(0x0C10D634, "b5f81ac0 2d8b aceb0505")
    code(0x0C10D2B2, "8542 b4bf 1520 1620")
    scale = read(0x0C10B76E, "B")[0]
    print(f"Hold counter deltas: {cfg[12] // scale}, {(cfg[13]-cfg[12]) // scale}")

    # The count is supplied by the initializer, not stored before the flash records.
    code(0x0C0FD58C, "0024")
    code(0x0C0FD5DA, "2046 85f788fe")
    code(0x0C0787A6, "0120 0af0a2fd")
    code(0x0C083314, "0a23")
    code(0x0C083274, "14f8040b 8df80170 14f8023c 0138 013b")
    code(0x0C083286, "052b 98bf 19f80320 14f8013c 88bf 0022 1f2b 8cbf 0023")
    code(0x0C0832A0, "8df80020 0193 c0b2 95e80600 fff74cff")
    code(0x0C0832D0, "042b 01d0 0020")
    code(0x0C07E4EE, "f378 e370")  # Merge copies only record byte 3.
    count = read(0x0C083314, "B")[0]
    defaults = [read(0x2C1D83C0 + i * 4, "4B") for i in range(count)]
    check(defaults, [(side, 1, gesture, action) for side in (2, 1)
                     for gesture, action in [(1, 0), (2, 1), (3, 6), (4, 8), (6, 0)]],
          "compact defaults")
    translation = read(0x2C1D83B8, "6B")
    check(translation, (8, 9, 10, 6, 0, 13), "gesture to event")
    actions = read(0x2C1D83E8, "32I")
    check(sum(map(bool, actions)), 20, "non-null actions")
    stubs = [i for i, p in enumerate(actions) if p and read(p - 1, "H")[0] == 0x4770]
    check(stubs, [9, 10, 13, 16], "immediate BX LR actions")
    print(f"Compact profile: {1 + 4*count} bytes; immediate-return actions: {stubs}")

    # Compare both runtime initialization images with the compact profile.
    code(0x0C080168, "fff710fb 80f00100")
    code(0x0C08324C, "0138 18bf 0120")
    code(0x0C0829D6, "23fa00f0 10f0010f 14bf 0021 0221 2379")
    mask = read(0x0C082A7C, "I")[0]
    check([n for n in range(32) if mask & (1 << n)], [0, 6, 26], "context 0")
    code(0x0C08321A, "10f83310 0133 6145 0bd1 5178 7145 05d0 bcf1070f 02d0 bcf10d0f 02d1 5068")
    code(0x0C0828B0, "03a8 a847")
    desc = [read(0x2C1D8468 + i * 8, "II") for i in range(2)]
    check(desc, [(0x200C81D0, 16), (0x200C8250, 16)], "side tables")
    tables = [[read(addr + 8*i, "BB2xI") for i in range(n)] for addr, n in desc]
    check(tables[0], tables[1], "initial sides")
    for side, _, gesture, action in defaults:
        event = translation[gesture-1]
        entry = next((p for e, c, p in tables[side-1] if e == event and c == 0), None)
        check(entry, actions[action], f"side {side}, gesture {gesture}")
    expected = [
        (8, 0, 0), (9, 0x0C082E6D, 0x0C0841FD), (10, 0x0C082DA5, 0x0C084241),
        (11, 0x0C0830ED, 0x0C0830ED), (6, 0x0C082D7D, 0x0C0841A1), (13, 0, 0),
        (21, 0x0C082D65, 0x0C082D65), (22, 0x0C082D4D, 0x0C082D4D)]
    check(tables[0], [(event, ctx, p) for event, a, b in expected
                      for ctx, p in [(0, a), (2, b)]], "all initial callbacks")
    for e, c, p in tables[0]:
        print(f"Event {e:2}, context {c}: {p:#010x}")

    code(0x0C082E9E, "94f85030 23b9 bde81040 4420 77f0a7b8 4620 bde81040 77f0a2b8")
    code(0x0C082DE4, "94f85030 43b9 bde81040 4420 77f004b9")
    code(0x0C082DFC, "4b20 bde81040 77f0fbb8")
    code(0x0C082E60, "4c20 bde81040 77f0c9b8")
    name = read(0x0C167440, "I")[0]
    check(read(name, "25s")[0], b"btif_avrcp_set_panel_key\0", "AVRCP routine")
    for key in [0x44, 0x46, 0x4B, 0x4C]:
        branch = read(0x0C0F9ECC + key - 0x41, "B")[0]
        dest = 0x0C0F9ECC + 2 * branch
        for offset, flag in [(0, 1), (12, 0)]:
            check(read(dest+offset, "4B"), (flag, 0x22, key, 0x21), "AVRCP key pair")
    check(read(0x200C8188, "8B"), (0, 0, 8, 1, 13, 0, 1, 1), "initial modes")
    code(0x0C082D9C, "bde80840 f1f788bf")
    code(0x0C14E2AC, "0246 0021 0120 58f04fbf")
    code(0x0C14E2B8, "0246 0021 0220 58f049bf")
    code(0x0C1AA1FE, "0134 e4b2 0f2c 3dd8")
    code(0x0C1AA464, "441e 14f0ff04 c4d0")
    print("AVRCP key pairs, mode defaults and level-step anchors verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
