#!/usr/bin/env python3
"""Read-only capture-to-Opus verifier for 1.1.0.90 (Capstone 5)."""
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
            return addr-0x200C8180+0x23E104
        if addr >= FLASH:
            return addr-FLASH
        if addr >= XIP:
            return addr-XIP
        if 0x0035C000 <= addr < 0x0035F548:
            return addr-0x0035C000+0x19B88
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
        check(i.mnemonic.split(".")[0][:3], "ldr", f"literal load {addr:#x}")
        delta = int(i.op_str.split("[pc, #")[1].rstrip("]"), 0)
        check(read(((addr+4) & ~3)+delta, "I")[0], expected, f"literal {addr:#x}")

    def label(addr, s):
        data = s.encode()+b"\0"
        p = off(addr)
        check(image[p:p+len(data)], data, f"label {addr:#x}")

    # Ordinary capture descriptor, buffer arithmetic, sample loop and ring.
    cfg = 0x200CDCCC
    check((off(cfg), read(cfg+4, "I")[0], read(cfg+12, "BB"), read(cfg+24, "I")[0]),
          (0x243C50, 16000, (1, 16), 0x0C137975), "capture config")
    lit(0x0C138216, cfg)
    bl(0x0C13821E, 0x0C1A4DC4)
    code(0x0C1381D4, "d4f8 d431 394a 94f8 dc51 82fb 0312 d917 c1eb a211")
    code(0x0C1381E8, "94f8 dd31 05fb 01f1 3448 db08 c35c 03fb 01f1 01eb 8101 c900")
    lit(0x0C1381D8, 0x10624DD3)
    lit(0x0C1381F0, 0x2C220C9C)
    rate = read(cfg+4, "I")[0]
    channels, width = read(cfg+12, "BB")
    per_sample = read(0x2C220C9C+(width >> 3), "B")[0]
    check((40*(rate//1000)*channels*per_sample, per_sample), (1280, 2), "capture buffer")
    code(0x0C137974, "2de9 f04f 534d 85b0")
    code(0x0C1379C0, "32f9 023f 03eb 4303 9b00 03f3 0f03 a242 1380")
    lit(0x0C1379E6, 0x2010F170)
    bl(0x0C1379E8, 0x0C1B5D60)
    code(0x0C1381B6, "4ff4 fa41")
    lit(0x0C1381BA, 0x2010F170)
    bl(0x0C1381BC, 0x0C1B6320)

    # Voice thread carries wakeups; PCM flows through the separate ring.
    check(unpack_from("<2I", image, 0x208CE8), (25, 12), "voice mail pool")
    check(unpack_from("<2I", image, 0x208D44), (0x0C1382E9, 0x2C1BBFD4), "voice entry")
    label(0x2C1BBFD4, "ai_voice")
    code(0x0C137A58, "0422 0023 204c 0deb 0200 cde9 0123 2370 0393")
    bl(0x0C137A6A, 0x0C137694)
    lit(0x0C137696, 0x2010B93C)
    lit(0x0C1382EC, 0x2010B93C)
    check(at(0x0C138338).mnemonic, "tbb", "ai_voice dispatch")
    check(0x0C13833C+2*read(0x0C138340, "B")[0], 0x0C138342, "event 4")
    code(0x0C138350, "02fb 0363 1a7d 022a e0d1 1b6b 002b ddd0 9847")

    # Named recording client installs start and process callbacks; size is set by start.
    label(0x2C1C3564, "app_recording_connected")
    lit(0x0C139282, 0x0C139375)
    lit(0x0C139286, 0x0C137C39)
    code(0x0C139288, "6946 0720 cde9 0242 0493")
    bl(0x0C139292, 0x0C1384C4)
    code(0x0C1384E4, "0cf1 200c ace8 0f00 def8 1000 def8 1410 def8 1820 def8 1c30 ace8 0f00")
    code(0x0C13938C, "4ff4 2070")
    bl(0x0C139390, 0x0C137890)
    code(0x0C137890, "b0f5 f06f 08b5 02d8 044b 1860 08bd")
    lit(0x0C137898, 0x200CDAF8)
    check(read(0x200CDAF8, "I")[0], 1920, "initial PCM read size")
    bl(0x0C137C4A, 0x0C137B4C)
    bl(0x0C137B88, 0x0C137AE8)
    lit(0x0C137B14, 0x2010F170)
    bl(0x0C137B16, 0x0C1B59A0)
    label(0x2C1C33F4, "app_ai_voice_get_pcm_data")
    check(at(0x0C137BE0).op_str, "r2, sl, #1, #0x1c", "byte count to sample count")
    bl(0x0C137BE8, 0x0C138DF4)

    # Validate positive chunk sizes and derive the frame count like the Thumb code.
    lit(0x0C138CFE, 0xCCCCCCCD)
    lit(0x0C138D00, 0x00666666)
    code(0x0C138D02, "03fb 02f0 b1eb f01f")
    code(0x0C138D0C, "a3fb 0232 022d 4fea 5222 6277")
    code(0x0C138E34, "7d7f adb1 0026 3546 7968 5b46 5246 2046 2944")
    code(0x0C138E52, "0136 b8fb f2f3 b242 4ff0 000b 0544 1c44 ebd8")
    mul = read(0x0C138D60, "I")[0]
    for size, count in [(640, 1), (1920, 3)]:
        product = mul*size
        n = product & 0xFFFFFFFF
        check(((n >> 7) | ((n << 25) & 0xFFFFFFFF)) <= 0x00666666, True, "allowed length")
        check(product >> 41, count, "chunk count")
        samples = size//count//per_sample//channels
        check((samples, 1000*samples//rate), (320, 20), "PCM per encode")

    # Encoder setup and actual call chain. Only normal codec-2 work is traced.
    preset = 0x200CDCF0
    check(read(preset, "8I"),
          (0x6400, 0x02000001, 0x04510801, 64000, 16000, 3001, 200, 0),
          "codec preset")
    lit(0x0C138C4A, preset)
    bl(0x0C138C4C, 0x0C1B5FC0)
    lit(0x0C1B5FC2, 0x0035ECED)
    lit(0x0035ED00, 0x200CDD34)
    bl(0x0C138E46, 0x0C1B5930)
    lit(0x0C1B5932, 0x0035EC0D)
    code(0x0035EC48, "cde9 0033 0792 0393 3a8a 3b79 03a8 d7f8 0ca0 d7f8 18b0")
    bl(0x0035EC5E, 0x0035F498)
    lit(0x0035F49A, 0x0C0B4511)
    lit(0x0C0B453E, 0x2C216208)
    label(0x2C216208, "1.0.0.6")
    check(read(0x2C2161B0, "2I"), (0, 0), "old version address")
    code(0x0C0B480A, "c82d 08bf 41f2 8c32 41d1 40f6 c871")
    bl(0x0C0B481A, 0x0C0B9020)
    lit(0x0C0B4602, 0x0C0B4015)
    lit(0x0C0B4604, 0x0C0B3FB5)
    code(0x0C0B4606, "baf1 000f 08bf 1346 e360 ae69 6c60")
    bl(0x0035ECB4, 0x0035F4A8)
    lit(0x0035F4AA, 0x0C0B48FD)
    code(0x0C0B491C, "4068 c468 a446 04b0 bde8 f041 6047")
    bl(0x0C0B3FCE, 0x0C0B8F30)
    lit(0x0C0B3FFC, 0x2C1BF6CC)
    label(0x2C1BF6CC, "opus_encoder_run_no_head")
    lit(0x0C138E6A, 0x200CDD18)
    bl(0x0C138E6C, 0x0C1B5D60)
    print("OK: 16 kHz/mono/s16; 640 bytes → one 320-sample Opus call; 1920 → three")
    print("Verified capture, event 4, slot 7, no-header encoder and internal FIFO")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
