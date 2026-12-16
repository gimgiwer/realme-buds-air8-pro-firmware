#!/usr/bin/env python3
"""Verify the finite Sensor FIR inline power-ratio report."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_base10_approximations import LOG, log_like, rational, rn, word

OPS = """
4c5d08 bne.w #0x4c5bbe
4c5d0c vldr s0, [r4, #0x40]
4c5d10 vldr s2, [r4, #0x44]
4c5d14 movs r1, #0x7e
4c5d16 vdiv.f32 s0, s0, s2
4c5d1a vldr s4, [pc, #0x1ec]
4c5d1e vldr s6, [pc, #0x1f0]
4c5d22 vldr s8, [pc, #0x1f0]
4c5d2e vmov r0, s0
4c5d32 vcvt.f32.u32 s0, s0
4c5d36 bfi r0, r1, #0x17, #9
4c5d3a vmov s2, r0
4c5d40 vadd.f32 s4, s2, s4
4c5d48 vdiv.f32 s4, s6, s4
4c5d4c vldr s6, [pc, #0x1b0]
4c5d54 vmul.f32 s0, s0, s6
4c5d58 vldr s6, [pc, #0x1b0]
4c5d5c vadd.f32 s0, s0, s8
4c5d60 vmul.f32 s2, s2, s6
4c5d68 vadd.f32 s0, s0, s2
4c5d6c vldr s2, [pc, #0x1a8]
4c5d7e vadd.f32 s0, s0, s4
4c5d82 vmul.f32 s0, s0, s2
4c5d86 vstr s0, [r4, #0x48]
4c5e94 bl #0x543298
4c5ea6 bl #0x543298
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def inline(num, den, coeff):
    s, bias, slope, numerator, offset, finish = coeff
    ratio = rn(Fraction(num,den))
    encoding = word(ratio)
    mantissa = rational((encoding & 0x7FFFFF) | 0x3F000000)
    x = rn(rn(rn(Fraction(encoding))*s) + offset)
    y = rn(mantissa*slope)
    z = rn(numerator/rn(mantissa+bias))
    return ratio, rn(rn(rn(x+y)+z)*finish)


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        return address - 0x004C0000 + 0x1E780C

    def insn(address):
        i = offset(address)
        item = next(cs.disasm(image[i:i+4], address, 1), None)
        require(item is not None, f"decode {address:#x}")
        return item

    for line in OPS.strip().splitlines():
        p, expected = line.split(maxsplit=1)
        item = insn(int(p, 16))
        actual = f"{item.mnemonic} {item.op_str}".strip()
        require(actual == expected, f"{p}: expected {expected}, got {actual}")

    def literal(site, off, expected):
        item = insn(site)
        op = item.operands[-1]
        require(op.mem.base == ARM_REG_PC and offset(((site+4) & ~3) + op.mem.disp) == off,
                f"literal location {site:#x}")
        value = unpack_from("<I", image, off)[0]
        require(value == expected, f"literal word {site:#x}")
        return rational(value)

    coeff = tuple(literal(*v) for v in (
        (0x4C5D4C,0x1ED70C,0x34000000), (0x4C5D1A,0x1ED714,0x3EB444F9),
        (0x4C5D58,0x1ED718,0xBFBFBF75), (0x4C5D1E,0x1ED71C,0xBFDCE9A3),
        (0x4C5D22,0x1ED720,0xC2F87377), (0x4C5D6C,0x1ED724,0x4040A8C2),
    ))

    for num, den, want_p, want_metric in (
        (1,4,0x3E800000,0xC0C0A8D1), (1,2,0x3F000000,0xC040A8E0),
        (1,1,0x3F800000,0xB6F0D2F2), (2,1,0x40000000,0x4040A8A4),
        (4,1,0x40800000,0x40C0A8B1), (3,7,0x3EDB6DB7,0xC06B871E),
    ):
        ratio, metric = inline(num,den,coeff)
        require((word(ratio),word(metric)) == (want_p,want_metric), f"finite ratio {num}/{den}")

    old_log = unpack_from("<6I", image, 0x1D8018)
    require(old_log == LOG, "existing scalar log pool")
    alt = rn(10*log_like(Fraction(4),tuple(map(rational,old_log))))
    require(word(alt) == 0x40C0A8B2, "one-ULP separate multiply counterexample")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor FIR power-ratio report verification failed: {error}\n")
    print("ok: finite inline ratio, binary32 encoding reuse and exact one-ULP difference")


if __name__ == "__main__":
    main()
