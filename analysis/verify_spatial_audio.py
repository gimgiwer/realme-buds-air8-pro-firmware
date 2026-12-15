#!/usr/bin/env python3
"""Verify the spatial PCM path of 1.1.0.90 without executing it (Capstone 5)."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

sys.dont_write_bytecode = True
from map_firmware import DIGEST

XIP, FLASH = 0x0C018000, 0x2C018000


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("expected unpacked 1.1.0.90 image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def off(addr):
        if 0x200C8180 <= addr < 0x200CE544:
            return addr - 0x200C8180 + 0x23E104
        if addr >= FLASH:
            return addr - FLASH
        if addr >= XIP:
            return addr - XIP
        if 0x35C000 <= addr < 0x35F548:
            return addr - 0x35C000 + 0x19B88
        if 0x2B9B20 <= addr < 0x2C8180:
            return addr - 0x2B9B20 + 0xB5A8
        raise ValueError(f"unmapped address {addr:#x}")

    def check(value, expected, what):
        if value != expected:
            raise ValueError(f"{what}: {value!r} != {expected!r}")

    def read(addr, fmt):
        return unpack_from("<"+fmt, image, off(addr))

    def code(addr, expected):
        value = bytes.fromhex(expected)
        p = off(addr)
        check(image[p:p+len(value)], value, f"Thumb bytes at {addr:#x}")

    def at(addr):
        p = off(addr)
        return next(md.disasm(image[p:p+4], addr, count=1))

    def bl(addr, target):
        i = at(addr)
        check((i.mnemonic, i.op_str), ("bl", f"#{target:#x}"), f"BL {addr:#x}")

    def lit(addr, expected):
        i = at(addr)
        check(i.mnemonic.split(".")[0], "ldr", f"literal load {addr:#x}")
        delta = int(i.op_str.split("[pc, #")[1].rstrip("]"), 0)
        check(read(((addr+4) & ~3)+delta, "I")[0], expected, f"literal {addr:#x}")

    # Normal settings and stream setup, independent of the four ATS stubs.
    code(0x0C0EDC98, "0120 7047 " * 4)
    code(0x0C1A8880, "1b20 1b78 8af8 0030 b14b 1a68 b14b 1a60")
    lit(0x0C1A8888, 0x200CE1B0)
    lit(0x0C1A888C, 0x2013BE3C)
    bl(0x0C1A8890, 0x0C091AA4)
    bl(0x0C1A8894, 0x0C1A87B0)
    bl(0x0C09215A, 0x0C1A87B0)
    bl(0x0C092162, 0x0C1A87B0)
    bl(0x0C1A87CA, 0x0C07EA6C)
    bl(0x0C07EA78, 0x0C07E018)
    code(0x0C1A87CE, "14b1 9df8 0730 23b1 0020")
    lit(0x0C1A87E0, 0x2013BE3C)
    lit(0x0C1A87E2, 95999)
    code(0x0C1A87E4, "1268 9a42 f5d8 0120")
    bl(0x0C1A87D8, 0x0C1A39F0)
    bl(0x0C1A87EC, 0x0C1A39F0)
    lit(0x0C1A39F2, 0x200CE140)
    code(0x0C1A39F4, "0020 1a60 7047")
    check(read(0x200CE134, "4I"), (255,)*4, "initial current/request words")

    # Init and true run entry. The old 0x2c0df3c0 lies inside STRD.
    bl(0x0C1A899A, 0x0C1A3A2C)
    lit(0x0C1A3AB8, 0x2C255C30)
    lit(0x0C1A3ABC, 0x201360FC)
    code(0x0C1A3AAE, "4ff0 0009")
    code(0x0C1A3AC8, "cde9 0097 2846 ccf8 0030")
    bl(0x0C1A3AD2, 0x0C0DF258)
    lit(0x0C1A3AE0, 0x20136100)
    code(0x0C1A3AE4, "c5f8 00c0")
    code(0x0C0DF258, "2de9 f047 dde9 0895 b9f1 010f")
    lit(0x0C0DF49A, 0x2C1B6B68)
    name = b"stereo_surround_init\0"
    start = off(0x2C1B6B68)
    check(image[start:start+len(name)], name, "init diagnostic")
    code(0x0C0DF276, "4ff4 0670")
    bl(0x0C0DF27A, 0x0C0DDF5C)
    code(0x0C0DF280, "0023 2367")
    code(0x0C0DF284, "4bf6 8033 9f42 d8bf 3546 4ff0 0002 c4bf 06eb d675 6d10 "
                    "2b46 9542 b8bf 05f1 7f03 db11 c4f8 d430 6b42 03f0 7f03")
    code(0x0C0DF3BE, "c4e9 8433 0a99")
    check(at(0x0C0DF3BE).size, 4, "old misidentified address")
    bl(0x0C0DF3C4, 0x0C0DEFE4)
    bl(0x0035F24E, 0x002C438C)
    bl(0x002C43CA, 0x002C4600)
    bl(0x002C43FC, 0x002C4760)
    lit(0x002C4762, 0x0C0DF691)
    bl(0x002C4454, 0x002C4850)
    lit(0x002C4852, 0x0C0DE815)
    code(0x0C0DFB2C, "d4e9 1d12 1944 07eb 8101 d1ed 007a f8ee e77a "
                    "02eb 4302 0233 9842 c2ed 007a")
    code(0x0C0DF738, "226f 5ab1 e26f 0244")
    code(0x002C4420, "55f8 2310 0233 a342 42f8 041f f8d3")
    code(0x002C44A8, "30f9 1320 23f8 022f 8b42 f9d1 6410")
    code(0x002C447E, "54f8 042d 41f8 2320 45f8 2320 023b 9a1c f6d1")

    # Request is latched at buffer time. Confirm wait flags and crossfade.
    lit(0x002C43C0, 0x200CE140)
    lit(0x002C43C2, 0x200CE138)
    lit(0x002C43DA, 0x20136100)
    bl(0x002C43EA, 0x002C45A0)
    lit(0x002C45A2, 0x0C0DF639)
    code(0x0C0DF650, "c0e9 2632 c0e9 2433 c0f8 e410")
    code(0x0C0DF676, "c4e9 2532 c4f8 9c30 c4f8 e410 c4f8 9030")
    code(0x0C0DFA18, "d4f8 9030 0133 092b c4f8 9030 7ff7 47ae 0023 564a "
                    "c4f8 9c30 1168 c4f8 9030")
    code(0x0C0DFA46, "d0f8 9420 0132 092a c0f8 9420 7ff7 2bae 0025 4ff0 7e51 "
                    "c0f8 a030 4ff4 0072 d0f8 ac00 c4f8 e410 c4f8 9850")
    code(0x0C0DF328, "07ee 906a dfed 5d6a b8ee e77a 4ff0 7e52 c6ee 877a 0023 c4ed 3a7a")
    check(read(0x0C0DF4A4, "I")[0], 0x3DCCCCCD, "0.1f fade numerator")
    code(0x0C0DFF78, "94ed 387a d4ed 3a7a b4ee e77a f1ee 10fa 02d5 0023 c4f8 a030")
    code(0x0C0DFF1C, "a26f 35ee e77a 02eb 8302 92ed 006a d4f8 8020 27ee 067a "
                    "02eb 8302 d2ed 006a a6ee a77a")
    code(0x0C0E0026, "37ee 667a c7fe 277a c4ed 387a")

    # Six delay rings and indexed, fixed coefficient storage.
    cfg = read(0x2C255C30, "10i13fi")
    check(cfg, (0, 115, 215, 215, 400, 353, 215, 400, 130, 400,
                70, 70, 50, 40, 50, 51, 30, 53, 110, 95, 80, 90, 130, 1),
          "96-byte spatial preset")
    code(0x0C0DEFE8, "6022 d6f0 91fb d4e9 0410 d4e9")
    check(read(0x0C0DF24C, "I")[0], 0x3C23D70A, "0.01f coefficient normalization")
    for addr in [0x0C0DF120, 0x0C0DF132, 0x0C0DF144, 0x0C0DF156, 0x0C0DF168, 0x0C0DF17A]:
        bl(addr, 0x0C0DDF10)
    lit(0x0C0DF194, 0x200C9B6C)
    lit(0x0C0DF196, 0x200C8F6C)
    code(0x0C0DF1A2, "01eb 8321")
    bl(0x0C0DF1A6, 0x0C0E086C)
    bl(0x0C0DF3B6, 0x0C0E06E8)
    bl(0x0C0E0734, 0x0C1B5AD0)
    lit(0x0C1B5AD2, 0x0035DF15)
    bl(0x0C0DF864, 0x0C0E0794)
    bl(0x0C0E082C, 0x0C1B6480)
    lit(0x0C1B6482, 0x0035DB05)
    bl(0x0C0DF8A6, 0x0C0E03E0)
    print("spatial FIR candidate locations (first 64 float32 words)")
    hashes = []
    for base in (0x200C8F6C, 0x200C9B6C):
        for index in range(3):
            addr = base + 1024*index
            offset = off(addr)
            digest = sha256(image[offset:offset+256]).hexdigest()
            hashes.append(digest)
            print(f"{addr:#010x}  file {offset:#08x}  sha256={digest}")
    check(hashes, [
        "99285518b2611a405708eeaa4b20a051fc225e3ac700313a9c0b503432aeb1ba",
        "a2831e5d5738dcfd83ae07b33bbd4f63b0c090a5f3a93c592422ae3bc48b47dc",
        "01885a1488335c5fd77aee4659516ca3582335cb20ef52a26a60200008971d64",
        "86c9e36eb8704d38b805eff2984e8c022b123418f67720f11e63834074460637",
        "62cda3f37509405dc2ac25cafc7a270cf2debaeef3d9a5963fd63576ea463ed2",
        "e5576ba43b9cd01216d955d7b02b3957213ab5c2f16e410abf4202355dc20799",
    ], "six coefficient slices")
    print("OK: settings rate < 96 kHz; warm-up crosses 9; two banks × three 64-tap slices")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
