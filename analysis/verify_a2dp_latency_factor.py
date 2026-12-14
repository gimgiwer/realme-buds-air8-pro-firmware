#!/usr/bin/env python3
"""Read-only anchors for the v1.1.0.90 A2DP latency-factor path."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

sys.dont_write_bytecode = True
from map_firmware import DIGEST

XIP = 0x0C018000
DATA = 0x2C018000

def verify(data):
    def require(ok, label):
        if not ok:
            raise ValueError(f"Evidence mismatch: {label}")

    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")

    def u32(address, base=XIP):
        return unpack_from("<I", data, address - base)[0]

    def cstring(address):
        i = address - DATA
        return data[i:data.index(b"\0", i)]

    def code(address, raw):
        raw = bytes.fromhex(raw)
        i = address - XIP
        require(data[i:i+len(raw)] == raw, f"Thumb anchor {address:#x}")

    length, ident, reserved, label, tx, apply = unpack_from("<HHHIII", data, 0x207E88)
    require((length, ident, reserved, tx, apply) == (12, 0x8009, 0, 0x0C12586D, 0x0C12587D),
            "packed callback row")
    require(cstring(label) == b"SET_LATENCYFACTOR", "callback name")
    require(u32(0x0C103828) == u32(0x0C1031C0) == 0x3FCCCCCD, "factor 1.6 literals")
    require(u32(0x0C10382C) == u32(0x0C1027C0) == 0x200CC398, "shared factor address")
    require(u32(0x0C102C14) == u32(0x0C1027BC) == 0x20100250, "shared marker address")
    timer = u32(0x0C102C18)
    require(u32(timer, DATA) == 0x0C10276D, "timer callback")
    require(cstring(u32(timer + 4, DATA)) == b"APP_POST_CHOPPING_TIMER", "timer name")

    for va, raw in (
        (0x0C12587C, "91ed000a ddf7c0bf"),  # float-load and tail call
        (0x0C103804, "dfed087a b4ee670a f1ee10fa 08b5 064b 83ed000a 01d0"),
        (0x0C10381E, "fff7d5f9"),  # only equality takes this timer path
        (0x0C102BEC, "42f21071"),  # timer arg 10000
        (0x0C10276C, "0021 4ff07e5c"),  # callback reset value 1.0f
        (0x0C10277E, "a3f81ae0 c0f800c0 1170"),
        (0x0C102D08, "f7ee007a 96ed007a b4ee677a"),
        (0x0C103152, "21f05dfe 0028 3ff4e0ad 184b 3360 fff734fd"),
        (0x0C1A8502, "019b 1c7b 186a 5a7b b0fbf4f0 102a 94bf 4008 8008"),
        (0x0C102122, "1b6f 1847"),  # codec op 8
        (0x0C103EDC, "fef75efa f6ee007a 30ee270a fceec07a 17ee908a 6d08 05fb08f8"),
        (0x0C103EF8, "fef712f9 029b 4345 c0f0fc80"),
        (0x0C10409E, "b6ee008a 8046 f0ee008a fef778f9 f0ee487a e0ee287a fceee77a"),
        (0x0C1040B8, "17ee903a 4fea5808 03fb08f8"),
        (0x0C1040FC, "fdf798ff"),  # below threshold goes to flag setter
        (0x0C102048, "84f8a830"),
        (0x0C104084, "9df80410 00f006fd"),
        (0x0C10411C, "9df80410 00f0bafc"),
    ):
        code(va, raw)
    print("A2DP: float factor callback, post-chopping timer, reset to 1.0, two staging thresholds")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
