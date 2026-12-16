#!/usr/bin/env python3
"""Verify local audio mutex records and the exact playback PID arithmetic."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH = 0x0C018000, 0x2C018000
SPANS = (
    (0x10DB48, 0x10DB4C), (0x10DB50, 0x10DB64), (0x10E884, 0x10E888), (0x10E8B0, 0x10E8B4),
    (0x207BC4, 0x207BDE), (0x207BE0, 0x207BF0), (0x207C04, 0x207C1A), (0x207C1C, 0x207C2C),
)
OPS = """
0c0fd4b0 bl #0xc1201dc
0c1201dc push.w {r4, r5, r6, r7, r8, sb, sl, lr}
0c120272 bl #0xc125ae0
0c120276 bl #0xc1267a0
0c125ae0 push {r3, r4, r5, lr}
0c125ae4 ldr r3, [r5]
0c125ae6 cbz r3, #0xc125b2a
0c125af0 mov.w r1, #-1
0c125af4 ldr r0, [r5]
0c125af6 bl #0xc1acb04
0c125aee movs r4, #0
0c125afc mov r1, r4
0c125afe strd r4, r4, [r3]
0c125b02 strd r4, r4, [r3, #8]
0c125b06 strd r4, r4, [r3, #0x10]
0c125b0a movs r2, #0x2c
0c125b0e bl #0xc1b5ce0
0c125b12 movs r2, #0x2c
0c125b14 mov r1, r4
0c125b18 bl #0xc1b5ce0
0c125b1e ldr r0, [r5]
0c125b20 strb r4, [r3]
0c125b22 bl #0xc1acb28
0c125b28 pop {r3, r4, r5, pc}
0c125b2c bl #0xc1acce8
0c125b32 str r0, [r5]
0c1267a0 push {r3, r4, r5, r6, r7, lr}
0c1267a4 ldr r3, [r6]
0c1267a8 beq #0xc126878
0c1267ea mov.w r1, #0x3e800000
0c1267fa movs r5, #0
0c126800 str r0, [r4, #0x2c]
0c126802 str r1, [r4, #0x24]
0c126804 ldr r0, [r6]
0c126806 mov.w r1, #-1
0c12680a str r2, [r4, #0x28]
0c126812 str r3, [r4, #0x3c]
0c126814 bl #0xc1acb04
0c126818 ldr r0, [r6]
0c12681a str.w r5, [r4, #0x90]
0c12681e bl #0xc1acb28
0c126876 pop {r3, r4, r5, r6, r7, pc}
0c12687a bl #0xc1acce8
0c12687e str r0, [r6]
0c126880 b #0xc1267aa
0c1accea b.w #0xc1acae0
0c1ac7be ldrd r2, r5, [r4]
0c1ac7c2 ldr r0, [r0, #8]
0c1ac7cc ldr r1, [r4, #0xc]
0c1ac7e0 strb r5, [r0, #3]
0c1ac7e2 str r2, [r0, #4]
0c126d36 bl #0xc10174c
0c10174c vldr s14, [r0, #0x10]
0c101750 vmov.f32 s7, #2.000000e+00
0c101754 vldr s8, [r0, #4]
0c101758 vmov.f32 s15, s0
0c10175c vldr s9, [r0, #0x14]
0c101760 vsub.f32 s11, s0, s14
0c101764 vldr s10, [r0]
0c101768 vstr s0, [r0, #0xc]
0c10176c vstr s0, [r0, #0x10]
0c101770 vfms.f32 s15, s14, s7
0c101774 vmul.f32 s0, s0, s8
0c101778 vldr s12, [r0, #8]
0c10177c vadd.f32 s15, s15, s9
0c101780 vfma.f32 s0, s10, s11
0c101784 vldr s13, [r0, #0x18]
0c101788 vfma.f32 s0, s12, s15
0c10178c vadd.f32 s0, s0, s13
0c101790 vstr s14, [r0, #0x14]
0c101794 vstr s0, [r0, #0x18]
0c101798 bx lr
0c126d3a vldr s13, [r4, #0x8c]
0c126d3e vldr s11, [r4, #0x3c]
0c126d42 vmov.f32 s12, #5.000000e-01
0c126d46 vldr s14, [r4]
0c126d4a vldr s15, [r4, #4]
0c126d4e vfma.f32 s13, s11, s12
0c126d52 vadd.f32 s15, s14, s15
0c126d56 vcmpe.f32 s13, s15
0c126d5e vstr s13, [r4, #0x8c]
0c126d62 ble.w #0xc126fc8
0c126d66 vstr s15, [r4, #0x8c]
0c126fc8 vldr s15, [r4, #8]
0c126fcc vadd.f32 s15, s14, s15
0c126fd0 vcmpe.f32 s13, s15
0c126fd8 bmi.w #0xc126d66
0c126fdc vmov.f32 s15, s13
"""


def need(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def exact(word: int) -> Fraction:
    return Fraction(unpack("<f", pack("<I", word))[0])


def rn(x: Fraction) -> Fraction:
    """Round a finite rational to binary32, with ties to even."""
    if x == 0:
        return x
    a = abs(x)
    e = a.numerator.bit_length() - a.denominator.bit_length()
    if a < Fraction(2)**e:
        e -= 1
    ulp = Fraction(2)**max(-149, e - 23)
    n, rem = divmod(a, ulp)
    n += 2 * rem > ulp or (2 * rem == ulp and bool(n & 1))
    return (-1 if x < 0 else 1) * n * ulp


def verify(data: bytes) -> None:
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    for line in OPS.strip().splitlines():
        raw_addr, mnemonic, operands = line.split(maxsplit=2)
        addr = int(raw_addr, 16)
        p = addr - XIP
        ins = next(md.disasm(data[p:p + 4], addr, count=1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for src, dst, register, value in (
        (0x0C125AE2, 0x0C125B48, "r5", 0x201051D4),
        (0x0C125AFA, 0x0C125B50, "r3", 0x201051B8),
        (0x0C125B0C, 0x0C125B54, "r0", 0x20105160),
        (0x0C125B16, 0x0C125B58, "r0", 0x2010518C),
        (0x0C125B1C, 0x0C125B5C, "r3", 0x201051D0),
        (0x0C125B2A, 0x0C125B60, "r0", 0x2C21FBE0),
        (0x0C1267A2, 0x0C126884, "r6", 0x20105524),
        (0x0C126878, 0x0C1268B0, "r0", 0x2C21FC1C),
        (0x0C1267AC, 0x0C126888, "r4", 0x20105558),
        (0x0C1267FC, 0x0C1268A0, "r0", 0x3ECCCCCD),
        (0x0C1267FE, 0x0C1268A4, "r2", 0x3B03126F),
        (0x0C126D30, 0x0C126E78, "r0", 0x2010557C),
    ):
        p = src - XIP
        ins = next(md.disasm(data[p:p + 4], src, count=1), None)
        if ins is None or ins.mnemonic not in ("ldr", "ldr.w"):
            raise ValueError(f"Evidence mismatch: load at {src:#x}")
        reg, mem = ins.operands
        need(ins.reg_name(reg.reg) == register and mem.type == ARM_OP_MEM and
             mem.mem.base == ARM_REG_PC and ((src + 4) & ~3) + mem.mem.disp == dst,
             f"literal xref at {src:#x}")
        need(unpack_from("<I", data, dst - XIP)[0] == value, f"literal at {dst:#x}")

    for namepos, record, name in (
        (0x207BC4, 0x207BE0, b"ibrt_audio_analysis_mutex\0"),
        (0x207C04, 0x207C1C, b"ibrt_audio_sync_mutex\0"),
    ):
        need(data[namepos:record] == name + b"\0\0", "mutex name and separate alignment")
        need(unpack_from("<4I", data, record) == (FLASH + namepos, 0x0B, 0, 0), "attribute record")
    need(sum(b - a for a, b in SPANS) == 112, "typed-byte count")

    kp, ki, kd = map(exact, (0x3E800000, 0x3B03126F, 0x3ECCCCCD))
    e, old_e, older_e, old_y = map(exact, (0x3C23D70A, 0x3C23D70A, 0x3A378034, 0x3B449BA6))
    p = rn(e - old_e)
    d = rn(rn(e - 2*old_e) + older_e)
    i = rn(ki * e)
    y = rn(rn(rn(i + kp * p) + kd * d) + old_y)
    separate = rn(rn(rn(i + rn(kp * p)) + rn(kd * d)) + old_y)
    need(y == exact(0xBA378034), "observed fused order")
    need(separate == exact(0xBA378038), "unfused order differs")

    ref, lo_delta, hi_delta = map(exact, (0x3F7FFAC2, 0xBA03126F, 0x3A03126F))
    lower, upper = rn(ref + lo_delta), rn(ref + hi_delta)
    half = Fraction(1, 2)
    for feedback, expected in ((Fraction(0), ref), (Fraction(-1, 100), lower), (Fraction(1, 100), upper)):
        q = rn(ref + half * feedback)
        need(min(upper, max(lower, q)) == expected, "finite candidate clamp")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("OK: two playback mutex records, exact PID rounding and 112 data bytes")


if __name__ == "__main__":
    main()
