#!/usr/bin/env python3
"""Verify sensor stream-profiler arithmetic and its direct report strings."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

CODE, CODE_FILE = 0x00540000, 0x1c8ea0
SRAM, SRAM_FILE = 0x20300140, 0x1e0ca0


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def examples():
    # Nominal positive interval, no intermediate wrap.
    def reports(values, n):
        minimum, maximum, total, count = 0x7fffffff, 0, 0, 0
        out = []
        for i, v in enumerate(values, 1):
            minimum, maximum, total = min(minimum, v), max(maximum, v), total+v
            old = count
            count += 1
            if old >= n:
                out.append((i, total//n, minimum, maximum))
                minimum, maximum, total, count = 0x7fffffff, 0, 0, 0
        return out

    factor1, factor2 = 0x0a7c5ac5, 0x431bde83
    for v in (0, 599999, 600000, 24000000, 48000000, 0xffffffff):
        check(((v >> 7)*factor1) >> 39 == v//400000, f"timer normalization {v}")
        check((v*factor2) >> 50 == v//1000000, f"MHz truncation {v}")
    # The multiplier excess is less than the distance to the next integer at
    # every noninteger input throughout the respective unsigned ranges.
    for factor, exponent, divisor, max_x in (
        (factor1, 39, 3125, (1 << 25)-1), (factor2, 50, 1000000, (1 << 32)-1),
    ):
        error_numerator = factor*divisor-(1 << exponent)
        check(0 <= error_numerator*max_x < 1 << exponent, "bound on reciprocal multiply error")
    scale = ((24000000 >> 7)*factor1) >> 39
    elapsed = (10*1200)//scale
    sample = 48*elapsed//1000
    check((scale, elapsed, sample) == (60, 200, 9), "synthetic per-post estimate")
    check(reports([9]*4+[2, 6, 4, 8], 3) == [(4, 12, 9, 9), (8, 6, 2, 8)],
          "N+1 reports, N denominator, and reset")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def phys(addr):
        return addr-SRAM+SRAM_FILE if addr >= SRAM else addr-CODE+CODE_FILE

    def ops(site, seq):
        want = seq.split("; ")
        p = phys(site)
        block = cs.disasm_lite(data[p:p+4*len(want)], site, count=len(want))
        got = [f"{m.removesuffix('.w')} {q}" for _, _, m, q in block]
        check(got == want, f"{site:#x} {got}")

    def literal(load, reg, addr, word):
        disp = addr-((load+4) & ~3)
        ops(load, f"ldr {reg}, [pc, #{disp if disp < 10 else hex(disp)}]")
        check(unpack_from("<I", data, phys(addr))[0] == word, f"word at {addr:#x}")

    for a,z,load,reg,ptr,name in (
        (0x1e568c, 0x1e56a8, 0x549374, "r1", 0x549408, "[%s] Alloc new user[%d]: %s"),
        (0x1e56e0, 0x1e56ff, 0x54933c, "r1", 0x549404, "[%s] Find history user[%d]: %s"),
        (0x1e5700, 0x1e571b, 0x54951c, "r1", 0x54964c, "[%s] Can not find user: %s"),
        (0x1e571c, 0x1e573e, 0x54961c, "r1", 0x54965c, "[%s] Old freq: %dM; New freq: %dM"),
        (0x1e5754, 0x1e5791, 0x5495fc, "r1", 0x549658, "[%s] %s Freq: %dM, frame: %dus, MCPS: avg=%d, min=%d, max=%d"),
        (0x1e5794, 0x1e57a9, 0x5495f6, "r2", 0x549648, "stream_mcps_run_post"),
        (0x1e57ac, 0x1e57c0, 0x5494a6, "r2", 0x5494d4, "stream_mcps_run_pre"),
        (0x1e57c0, 0x1e57d1, 0x549440, "r2", 0x549468, "stream_mcps_stop"),
        (0x1e57d4, 0x1e57e6, 0x54933a, "r2", 0x549400, "stream_mcps_start"),
    ):
        literal(load, reg, ptr, SRAM + a - SRAM_FILE)
        check(data[a:z] == name.encode()+b"\0", f"exact string at {a:#x}")

    literal(0x5494fc, "r7", 0x549644, 0x20313298)
    literal(0x549552, "r1", 0x549650, 0x0a7c5ac5)
    literal(0x5495be, "r2", 0x549654, 0x431bde83)
    literal(0x556514, "r3", 0x55651c, 0x20306c10)
    check(phys(0x20306c10) == 0x1e7770, "timer-clock word mapping")
    check(unpack_from("<I", data, 0x1e7770)[0] == 24000000, "initialized timer-clock word")
    ops(0x556516, "ldr r0, [r3]; lsrs r0, r0, #2; bx lr")

    ops(0x54937c, "vldr s0, [pc, #0x8c]; vdiv.f32 s15, s17, s16; vmul.f32 s16, s16, s0; "
        "movs r2, #0; vcvt.u32.f32 s15, s15; vcvt.u32.f32 s16, s16")
    check(unpack_from("<I", data, phys(0x54940c))[0] == 0x447a0000, "1000.0 frame scale")
    ops(0x5493a0, "vstr s15, [r3, #0x18]; vstr s16, [r3, #4]; strd r1, r2, [r3, #8]; "
        "str sb, [r3, #0x20]; str r5, [r8, r4, lsl #3]; str r2, [r3, #0x14]; "
        "str r2, [r3, #0x10]; str r2, [r3, #0x1c]; str r2, [r3, #0x24]")
    ops(0x549450, "ldr r3, [pc, #0x1c]; add r4, r4, r4, lsl #2; str r3, [r7, r4, lsl #3]")
    literal(0x549450, "r3", 0x549470, 0x20303d0c)
    check(data[phys(0x20303d0c):phys(0x20303d0c)+5] == b"NULL\0", "free marker name")
    ops(0x5494b6, "bl #0x556414; add r5, r5, r5, lsl #2; add r5, r8, r5, lsl #3; str r0, [r5, #0x24]")
    ops(0x556434, "rsbs r0, r0, #0; bx lr")
    ops(0x5494f4, "bl #0x556414; mov r5, r4; mov sl, r0")
    ops(0x54950c, "adds r5, #1; cmp r5, #5; add r4, r4, #0xa; bne #0x5494fe")
    ops(0x549534, "ldrd sb, r4, [fp, #0x20]; cmp sb, #0; beq #0x5495b6")
    ops(0x5495b6, "mov r1, sb; movs r0, #5; bl #0x5444c0; ldr r2, [pc, #0x94]; "
        "ldr r3, [fp, #0x1c]; umull r2, r0, r2, r0; cmp r3, r0, lsr #18; lsr sb, r0, #0x12; bne #0x549618")
    ops(0x5495d2, "add r3, r8, r5; add r3, r7, r3, lsl #3; str sb, [r3, #0x1c]; b #0x54953e")
    ops(0x549622, "bl #0x543574; add r3, r8, r5; add r3, r7, r3, lsl #3; str sb, [r3, #0x1c]; b #0x54953e")
    ops(0x54954e, "bl #0x556514; ldr r1, [pc, #0xfc]; lsrs r0, r0, #5; umull r0, r1, r1, r0; "
        "sub r3, sl, r4; add r3, r3, r3, lsl #2; lsrs r1, r1, #7; lsls r3, r3, #1; "
        "udiv r3, r3, r1; ldrd r4, r2, [fp, #4]; mul r3, sb, r3; udiv r3, r3, r4")
    ops(0x549588, "it hi; strhi r3, [fp, #8]; cmp r1, r3; it lo; strlo r3, [r2, #0xc]")
    ops(0x549594, "ldr r2, [sl, #0x10]; lsls r5, r5, #3; add r3, r2; ldrd r2, r1, [sl, #0x14]; "
        "adds r0, r2, #1; cmp r2, r1; str r3, [sl, #0x10]; str r0, [sl, #0x14]; bhs #0x5495e0")
    ops(0x5495e0, "udiv r1, r3, r1; strd sb, r4, [sp]; str r1, [sp, #8]")
    ops(0x549602, "movs r3, #0; mvn r2, #0x80000000; mov r0, r6; strd r2, r3, [sl, #8]; "
        "strd r3, r3, [sl, #0x10]")
    examples()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: sensor DSP reporting arithmetic, count, reset, and 261 typed bytes")
