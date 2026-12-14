#!/usr/bin/env python3
"""Verify SBC framing and prompt resource ranges in the known unpacked image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys
sys.dont_write_bytecode = True

from map_firmware import DIGEST, FLASH

CATALOG = 0x21ED20
CATALOG_COUNT = 60
SBC_RUNS = (
    (0x1ADBCC, 0x1C0168, 874),
    (0x20BD54, 0x20C564, 24),
    (0x20C570, 0x21ED20, 1338),
    (0x21EF00, 0x232A54, 1470),
    (0x232A64, 0x234954, 180),
)
FREQUENCIES = (16000, 32000, 44100, 48000)

def require(condition, label):
    if not condition:
        raise ValueError(f"Evidence did not match: {label}")

def sbc_frame(data, pos, end):
    """Return size, header octet, bitpool and samples; validate SBC header CRC."""
    if pos + 4 > end or data[pos] != 0x9C:
        return None
    h, bitpool, stored_crc = data[pos+1:pos+4]
    mode = (h >> 2) & 3
    blocks = 4 * (1 + ((h >> 4) & 3))
    subbands = 8 if h & 1 else 4
    channels = 1 if mode == 0 else 2
    joint_bits = subbands if mode == 3 else 0
    if not 2 <= bitpool <= subbands * (16 if mode < 2 else 32):
        return None
    scale_bits = 4 * subbands * channels
    audio_bits = blocks * bitpool * (channels if mode < 2 else 1)
    size = 4 + (joint_bits + scale_bits + audio_bits + 7) // 8
    if pos + size > end:
        return None
    header_bits = data[pos+1:pos+3] + data[pos+4:pos+size]
    crc = 0x0F
    for bit in range(16 + joint_bits + scale_bits):
        feedback = ((crc >> 7) ^ (header_bits[bit // 8] >> (7 - bit % 8))) & 1
        crc = ((crc << 1) & 0xFF) ^ (0x1D if feedback else 0)
    if crc == stored_crc:
        return size, h, bitpool, blocks * subbands
    return None

def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    found = []
    pos = 0
    while (pos := data.find(b"\x9c",pos)) >= 0:
        q, frames, samples, profiles = pos, 0, 0, set()
        while item := sbc_frame(data,q,len(data)):
            size,h,bitpool,count = item
            q += size
            frames += 1
            samples += count
            profiles.add((h,bitpool))
        if frames >= 4:
            found.append((pos,q,frames))
            print(f"run\t{pos:#08x}\t{q:#08x}\t{frames}\t{samples}\t{sorted(profiles)}")
            pos = q
        else:
            pos += 1
    require(tuple(found) == SBC_RUNS, "five contiguous multi-frame SBC runs")

    require(unpack_from("<II",data,0x60170)==(0x2C1C5BCC,75164),
            "standalone stream address and length")
    require(unpack_from("<I",data,0x193E9C)[0]==FLASH+CATALOG,
            "catalogue address literal")
    entries, spans, total_frames, total_bytes = 0, set(), 0, 0
    for i in range(CATALOG_COUNT):
        flash_addr, length = unpack_from("<II",data,CATALOG+8*i)
        if length == 0:
            continue
        start = flash_addr - FLASH
        end = start + length
        require(any(a<=start<end<=b for a,b,_ in found), f"resource {i} bounds")
        p, frames, samples = start, 0, 0
        while p < end:
            item = sbc_frame(data,p,end)
            require(item is not None, f"resource {i} frame at {p:#x}")
            size,h,_,count = item
            require(FREQUENCIES[h >> 6] == 16000, f"resource {i} sample rate")
            p += size
            frames += 1
            samples += count
        spans.add((start,end))
        entries += 1
        total_frames += frames
        total_bytes += length
        print(f"entry\t{i}\t{start:#08x}\t{length}\t{frames}\t{samples}")
    require((entries,len(spans),total_frames,total_bytes)==(24,24,3012,166404),
            "catalogue resource count")
    return found

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())

if __name__ == "__main__":
    main()
