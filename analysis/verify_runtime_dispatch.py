#!/usr/bin/env python3
"""Read-only app_audio_thread and ordinary volume route verifier (Capstone 5)."""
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

    def check(value, expected, what):
        if value != expected:
            raise ValueError(f"{what}: {value!r} != {expected!r}")

    def code(addr, expected):
        value = bytes.fromhex(expected)
        p = addr-XIP
        check(image[p:p+len(value)], value, f"Thumb bytes at {addr:#x}")

    def read(addr, fmt):
        return unpack_from("<"+fmt, image, addr-XIP)

    def at(addr):
        p = addr-XIP
        return next(md.disasm(image[p:p+4], addr, count=1))

    def branch(addr, target, op="bl"):
        i = at(addr)
        check((i.mnemonic, i.op_str), (op, f"#{target:#x}"), f"branch {addr:#x}")

    def lit(addr, expected):
        i = at(addr)
        check(i.mnemonic.split(".")[0][:3], "ldr", f"literal load {addr:#x}")
        delta = int(i.op_str.split("[pc, #")[1].rstrip("]"), 0)
        check(read(((addr+4) & ~3)+delta, "I")[0], expected, f"literal {addr:#x}")

    def label(addr, s):
        data = s.encode()+b"\0"
        check(image[addr-FLASH:addr-FLASH+len(data)], data, f"label {addr:#x}")

    # Independent CMSIS mail pools, queue word size, and app_audio_thread wait loop.
    check(unpack_from("<2I", image, 0x205FCC), (20, 48), "app pool")
    check(unpack_from("<3I", image, 0x2064E4), (20, 44, 0x200FF614), "audio pool")
    check(unpack_from("<2I", image, 0x206520), (0x0C100F75, 0x2C1B9AB8), "audio attr")
    label(0x2C1B9AB8, "app_audio_thread")
    lit(0x0C101034, 0x2C21E4E4)
    branch(0x0C101036, 0x0C1ACDDC)
    lit(0x0C10103A, 0x200FF5FC)
    lit(0x0C101042, 0x2C21E520)
    branch(0x0C101044, 0x0C1ACC3C)
    lit(0x0C10104A, 0x200FF600)
    branch(0x0C1ACDEE, 0x0C1AFA00)
    code(0x0C1ACDF6, "0421 52f8 240b")
    branch(0x0C1ACDFC, 0x0C1AD95C)
    lit(0x0C100F76, 0x200FF5FC)
    lit(0x0C100F78, 0x200FF604)
    code(0x0C100F7C, "4ff0 ff32 2968 01a8")
    branch(0x0C100F84, 0x0C1ACE84)
    code(0x0C100F88, "019b 202b f6d1 029c")
    code(0x0C100F90, "e368 032b 05d8 56f8 2330 04f1 1000 03b1 9847 2146 2868")
    branch(0x0C100FA6, 0x0C1ACEC8)
    lit(0x0C100FB6, 0x200FF5FC)
    branch(0x0C100FC8, 0x0C1AEE78)
    branch(0x0C100FD2, 0x0C1B6290)
    code(0x0C100FDA, "a360 eb68 3068 e360 2b69 2361 6b69 6361 ab69 a361 "
                    "eb69 e361 2b6a 2362 6b6a 6362")
    branch(0x0C101000, 0x0C1ACE5C, "b.w")

    # Gesture route and direct/queued convergence at the volume worker.
    code(0x0C14E2AC, "0246 0021 0120")
    code(0x0C14E2B8, "0246 0021 0220")
    branch(0x0C14E2B2, 0x0C1A7154, "b.w")
    branch(0x0C14E2BE, 0x0C1A7154, "b.w")
    lit(0x0C1A7154, 0x2013BE1E)
    code(0x0C1A715E, "4ff4 a024 0226 0025")
    code(0x0C1A7168, "cde9 0712 cde9 0464 0a93 0690 0995")
    branch(0x0C1A7176, 0x0C1AEE78)
    branch(0x0C1A717C, 0x0C1A4964)
    code(0x0C1A7180, "8442 09d0")
    branch(0x0C1A7184, 0x0C101080)
    code(0x0C1A7188, "8442 05d0 01a8")
    branch(0x0C1A718E, 0x0C100FB4)
    branch(0x0C1A719A, 0x0C1A6FE0)
    lit(0x0C101080, 0x200FF600)
    lit(0x0C1A779A, 0x0C1A74F5)
    code(0x0C1A779E, "0220")
    branch(0x0C1A77A0, 0x0C101068)
    code(0x0C101068, "0346 0328 9dbf 034a 0020 42f8 2310")
    lit(0x0C10106E, 0x200FF604)
    check(at(0x0C1A752C).mnemonic, "tbb", "audio subtype table")
    byte = read(0x0C1A7530+5, "B")[0]
    check(byte, 0x82, "subtype 5")
    check(0x0C1A7530+2*byte, 0x0C1A7634, "subtype 5 destination")
    branch(0x0C1A7636, 0x0C1A6FE0)
    code(0x0C1A6FE2, "0379 0446 012b 04d0 022b 1ad0 8bb1")
    branch(0x0C1A6FF4, 0x0C1AA328)
    branch(0x0C1A7024, 0x0C1AA518)
    branch(0x0C1A7018, 0x0C1AA17C)
    branch(0x0C1A701C, 0x0C1AA14C)
    code(0x0C1A7002, "ff2d f4d0 e368 002b f1d0 2846 9847")
    code(0x0C1AA328, "0120")
    code(0x0C1AA518, "0120")
    branch(0x0C1AA32A, 0x0C1AA1D8, "b.w")
    branch(0x0C1AA51A, 0x0C1AA3CC, "b.w")
    code(0x0C1AA202, "0f2c 3dd8")
    code(0x0C1AA282, "1027 1d26 3c46")
    code(0x0C1AA464, "441e 14f0 ff04")
    branch(0x0C1AA28C, 0x0C14A838)
    branch(0x0C1AA476, 0x0C14A838)

    # Reconstruct the arithmetic from instruction constants for the full valid domain.
    code(0x0C151DEA, "7f23 0822 13fb 0020 c0f3 0710 7047 7f20 7047")
    code(0x0C14A86A, "3f22 064b 02eb 0010 a3fb 0023 c01a 03eb 5000 c0f3 8710 7047")
    lit(0x0C14A86C, 0x02040811)
    code(0x0C14A882, "1020 7047")
    multiplier = read(0x0C14A888, "I")[0]
    for absolute in range(128):
        n = 16*absolute+63
        hi = (n*multiplier) >> 32
        got = (hi+((n-hi) >> 1)) >> 6 if 0 < absolute < 127 else (16 if absolute else 0)
        check(got, n//127, f"absolute volume {absolute}")
    a = [min(127, (127*n+8) >> 4) for n in range(17)]
    check(a, [0, 8, 16, 24, 32, 40, 48, 56, 64, 71, 79, 87, 95, 103, 111, 119, 127],
          "local to absolute")
    check([(16*x+63)//127 for x in a], list(range(17)), "local round trip")
    branch(0x0C14ABB0, 0x0C151DE4)
    check(at(0x0C14ABCC).op_str, "r6, [r7, #0x69]", "cached absolute value")
    check(at(0x0C141F50).op_str, "r5, [r4, #0x3d]", "saved local value")
    check(at(0x0C141F7C).op_str, "r5, [r4, #0x40]", "saved absolute value")

    # Normal report handoff: a separate mail handle, type-15 callback, same value.
    branch(0x0C151E14, 0x0C14AC80, "b.w")
    branch(0x0C14AC84, 0x0C14AC20)
    branch(0x0C14AC8A, 0x0C14AC20)
    branch(0x0C14AC94, 0x0C14AC20, "b.w")
    lit(0x0C14AC66, 0x0C14A77D)
    branch(0x0C14AC68, 0x0C152280)
    lit(0x0C152284, 0x2011E768)
    lit(0x0C152130, 0x2011E768)
    code(0x0C1522A0, "2260 0f22 2146 c4e9 0533 a560 c4f8 0c80 2661 6260")
    code(0x0C152196, "a568 002d ddd0 d4e9 0523 d4e9 0301 a847")
    branch(0x0C15215C, 0x0C1ACEC8)
    code(0x0C14A7A0, "94f8 9830 0f2b f5d1 94f8 6910 d4f8 9000")
    branch(0x0C14A7B0, 0x0C1672C4)
    code(0x0C14A7B4, "0128 1cbf 0d23 84f8 9830")
    print("OK: 4-slot audio mailbox, module 2/subtype 5, distinct type-15 report mailbox")
    print("17 local levels:", " ".join(map(str, a)), "; 128 reverse values match")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
