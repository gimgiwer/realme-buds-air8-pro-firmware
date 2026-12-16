#!/usr/bin/env python3
"""Verify the nominal Sensor FIR setup and per-invocation accounting."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_base10_approximations import rn, word

BLOCK = 240
WORDS = (
    (0x548B30, 0x1D1A90, 0x88888889),
    (0x548B44, 0x1D1A94, 0x203046BC),
    (0x548B5C, 0x1D1A94, 0x203046BC),
    (0x548C3C, 0x1D1AF0, 0x203046BC),
    (0x548C56, 0x1D1B8C, 0x20313218),
    (0x548C76, 0x1D1B90, 0x2030477C),
    (0x548C7E, 0x1D1B94, 0x20304700),
    (0x548CAC, 0x1D1B98, 0x453B8000),
    (0x548CB6, 0x1D1B9C, 0x203046BC),
    (0x548CDA, 0x1D1BA0, 0x20304738),
    (0x54937C, 0x1D22AC, 0x447A0000),
)
OPS = """
548b2c mov r5, r2
548b3c umull r3, r4, r4, r5
548b42 lsrs r4, r4, #7
548b46 bl #0x549478
548b4a rsb r3, r4, r4, lsl #4
548b4e mov sb, r4
548b50 subs.w r4, r5, r3, lsl #4
548b54 bne #0x548bde
548b56 cmp r5, #0xef
548b58 bhi #0x548b78
548b5a mov r5, r4
548b5e bl #0x5494e4
548b70 mov r0, r5
548b78 mov fp, r4
548b94 movs r3, #0xf0
548b96 str r3, [sp, #0x24]
548bca bl #0x54a2b8
548bce add.w fp, fp, #1
548bd2 cmp sb, fp
548bd4 mov r5, r0
548bd6 add.w r4, r4, #0x3c0
548bda beq #0x548b5c
548bdc b #0x548b84
548be2 bl #0x543298
548be6 bl #0x54280c
548c3e bl #0x54941c
548c5c mov lr, r4
548c5e mov ip, r0
548c60 ldm.w ip!, {r0, r1, r2, r3}
548c64 stm.w lr!, {r0, r1, r2, r3}
548c6e ldm.w ip, {r0, r1, r2, r3}
548c72 stm.w lr, {r0, r1, r2, r3}
548c8e mov.w r2, #0x3e8
548c92 vldr s15, [r4]
548c96 ldr r3, [r4, #8]
548c98 vcvt.f32.u32 s14, s15
548c9c mul r3, r2, r3
548ca0 vmov s15, r3
548ca4 vcvt.f32.u32 s15, s15
548ca8 vdiv.f32 s16, s15, s14
548cb0 vmov.f32 s0, s16
548cb4 movs r1, #0x60
548cb8 bl #0x5492ec
5492fe mov r5, r0
549304 mov sb, r1
549306 vmov.f32 s16, s0
54930a vmov.f32 s17, s1
549380 vdiv.f32 s15, s17, s16
549384 vmul.f32 s16, s16, s0
54938a vcvt.u32.f32 s15, s15
54938e vcvt.u32.f32 s16, s16
5493a0 vstr s15, [r3, #0x18]
5493a4 vstr s16, [r3, #4]
5493ac str.w sb, [r3, #0x20]
5493b0 str.w r5, [r8, r4, lsl #3]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def profile(rate, length):
    ms = rn(rn(Fraction(1000 * length)) / rn(Fraction(rate)))
    return word(ms), int(rn(Fraction(3000) / ms)), int(rn(1000 * ms))


def ordinary_visits(n, statuses, reciprocal):
    q = n * reciprocal >> 39
    require(n == BLOCK * q and len(statuses) == q, "nominal full blocks")
    return 1, tuple(960 * k for k in range(q)), 1, statuses[-1] if statuses else 0


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        return address - 0x00540000 + 0x1C8EA0

    def decode(lo, hi):
        return cs.disasm(image[offset(lo):offset(hi)], lo)

    ops = {}
    for lo, hi in (
        (0x548B28, 0x548BEA), (0x548C2C, 0x548C46), (0x548C54, 0x548CE8),
        (0x5492EC, 0x549312), (0x54937C, 0x5493BC),
    ):
        ops.update((i.address, i) for i in decode(lo, hi))
    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = ops.get(int(p, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip() if item is not None else "not at contiguous start"
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    for site, file, value in WORDS:
        op = ops[site].operands[-1]
        require(op.mem.base == ARM_REG_PC and offset(((site+4) & ~3)+op.mem.disp) == file,
                f"literal location {site:#x}")
        require(unpack_from("<I", image, file)[0] == value, f"literal word {site:#x}")
    require(image[0x1E521C:0x1E5224] == b"FIR_LMS\0", "existing NUL-terminated key")

    m = unpack_from("<I", image, 0x1D1A90)[0]
    # The reciprocal's additive error stays < 1/240 over the unsigned domain.
    residue = BLOCK * m - (1 << 39)
    require(residue == 112 and residue * ((1 << 32)-1) < (1 << 39),
            "exact unsigned quotient bound")
    for n, result in ((0, 0), (239, 0), (240, 1), (479, 1), (480, 2), (0xFFFFFFFF, 17895697)):
        require(n * m >> 39 == result == n // BLOCK, f"quotient {n}")

    for fs, length, ms, count, us in (
        (32000, 240, 0x40F00000, 400, 7500),
        (44100, 128, 0x4039C278, 1033, 2902),
    ):
        require(profile(fs, length) == (ms, count, us), f"nominal profile {fs}/{length}")

    require(ordinary_visits(0, (), m) == (1, (), 1, 0), "zero-block bracket")
    require(ordinary_visits(240, (7,), m) == (1, (0,), 1, 7), "one-block bracket")
    require(ordinary_visits(480, (7, 9), m) == (1, (0, 960), 1, 9), "two-block single bracket")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor FIR stream profiler verification failed: {error}\n")
    print("ok: FIR stream profile setup, exact divide by 240 and one pre/post per nominal visit")


if __name__ == "__main__":
    main()
