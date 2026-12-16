#!/usr/bin/env python3
"""Verify finite Sensor FIR calibration and separate target-delta gain arithmetic."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_base10_approximations import (
    EXP,
    LOG,
    exp_like,
    log_like,
    rational,
    rn,
    word,
)

OPS = """
549fc8 ldr r5, [pc, #0x104]
549fcc mov r3, r5
549fd0 ldr r2, [r0]
549fd6 ldr r0, [r2]
549fd8 ldr r1, [r2, #4]
549fda ldr r2, [r2, #8]
549fde stm r3!, {r0, r1, r2}
54a076 str r5, [sp]
54a07c bl #0x4c2f80
4c2f80 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
4c2f84 sub sp, #4
4c2f86 vpush {d8, d9, d10, d11}
4c2f8a sub sp, #0x18
4c302e ldr.w sb, [sp, #0x60]
4c3152 vldr s0, [sb, #4]
4c3156 vldr s16, [pc, #-0x150]
4c315a vmul.f32 s0, s0, s16
4c315e bl #0x54f12c
4c3162 vmov.f32 s18, #2.000000e+01
4c3166 ldr r0, [r4, #0x7c]
4c3168 vmul.f32 s0, s0, s18
4c316c bl #0x4c6b6c
4c3170 vldr s0, [sb, #8]
4c3174 vmul.f32 s0, s0, s16
4c3178 bl #0x54f12c
4c317c vmul.f32 s0, s0, s18
4c3180 ldr r0, [r4, #0x78]
4c3182 bl #0x4c6b6c
4c0718 cmp r4, #7
4c071a bhi #0x4c0794
4c071c tbb [pc, r4]
4c072a vldr s0, [r6, #0x3c]
4c072e ldr r0, [r3]
4c0730 bl #0x4c1dfc
4c074a add.w r1, r6, #0x2c
4c074e ldr r0, [r3]
4c0750 bl #0x4c66d4
4c66da mov r5, r1
4c66de ldrd r0, r1, [r1]
4c66e2 add.w r3, r4, #0x960
4c66e6 ldr r2, [r5, #8]
4c66e8 stm r3!, {r0, r1, r2}
4c66ea vldr s0, [r5, #4]
4c66ee vldr s16, [pc, #0x38]
4c66f2 vmul.f32 s0, s0, s16
4c66f6 bl #0x54f12c
4c66fa vmov.f32 s18, #2.000000e+01
4c66fe ldr r0, [r4, #0x7c]
4c6700 vmul.f32 s0, s0, s18
4c6704 bl #0x4c6b6c
4c6708 vldr s0, [r5, #8]
4c670c vmul.f32 s0, s0, s16
4c6710 bl #0x54f12c
4c6714 ldr r0, [r4, #0x78]
4c6716 vmul.f32 s0, s0, s18
4c6722 b.w #0x4c6b6c
4c6b6e vldr s2, [pc, #0x38]
4c6b72 mov r4, r0
4c6b74 vmul.f32 s0, s0, s2
4c6b78 bl #0x54f0a4
4c6b7c ldr r0, [r4, #0x20]
4c6b7e vldr s2, [r0]
4c6b82 vmul.f32 s2, s2, s0
4c6b86 vstr s2, [r0]
4c6b8a ldr r0, [r4, #0x20]
4c6b8c vldr s2, [r0, #4]
4c6b90 vmul.f32 s2, s2, s0
4c6b94 vstr s2, [r0, #4]
4c6b98 ldr r0, [r4, #0x20]
4c6b9a vldr s2, [r0, #8]
4c6b9e vmul.f32 s0, s2, s0
4c6ba2 vstr s0, [r0, #8]
4c6ba6 pop {r4, pc}
4c1e00 ldr r0, [r0, #0x7c]
4c1e02 bl #0x4c6bac
4c6bb2 vldr s2, [r0, #0xc]
4c6bb6 vmov.f32 s16, s0
4c6bba vsub.f32 s0, s0, s2
4c6bbe vldr s2, [pc, #0x40]
4c6bc2 mov r4, r0
4c6bc4 vmul.f32 s0, s0, s2
4c6bc8 bl #0x54f0a4
4c6bcc ldr r0, [r4, #0x20]
4c6bce vldr s2, [r0]
4c6bd2 vmul.f32 s2, s2, s0
4c6bd6 vstr s2, [r0]
4c6bda ldr r0, [r4, #0x20]
4c6bdc vldr s2, [r0, #4]
4c6be0 vmul.f32 s2, s2, s0
4c6be4 vstr s2, [r0, #4]
4c6be8 ldr r0, [r4, #0x20]
4c6bea vldr s2, [r0, #8]
4c6bee vmul.f32 s0, s2, s0
4c6bf2 vstr s0, [r0, #8]
4c6bf6 vstr s16, [r4, #0xc]
4c6bfa vpop {d8}
4c6bfe pop {r4, pc}
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        if address < 0x00540000:
            return address - 0x004C0000 + 0x1E780C
        return address - 0x00540000 + 0x1C8EA0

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
        return value

    literal(0x549FC8, 0x1D2F70, 0x2031A378)
    init_inv = literal(0x4C3156, 0x1EA814, 0x3B000000)
    update_inv = literal(0x4C66EE, 0x1EDF34, 0x3B000000)
    down = rational(init_inv)
    require(init_inv == update_inv and down == Fraction(1,512), "matching 1/512 operands")
    calib_scale = literal(0x4C6B6E, 0x1EE3B4, 0x3D4CCCCD)
    target_scale = literal(0x4C6BBE, 0x1EE40C, 0x3D4CCCCD)
    scale = rational(calib_scale)
    require(calib_scale == target_scale, "matching scale values, different code and operands")

    table_va = 0x4C0720
    table = image[offset(table_va):offset(table_va)+8]
    require(tuple(table_va + 2*table[i] for i in (6,7)) == (0x4C0748,0x4C0728), "two distinct bit arms")

    ewords = unpack_from("<8I", image, offset(0x54F10C))
    lwords = unpack_from("<6I", image, offset(0x54F178))
    require((ewords,lwords) == (EXP,LOG), "existing exponent and log pools")
    ex = tuple(map(rational, ewords))
    lg = tuple(map(rational, lwords))
    samples = (
        (256, 0x3F000000, 0xC0C0A8E0, 0xBE9A20B3, 0x3F000080),
        (512, 0x3F800000, 0xB770D2F2, 0xB540A8C2, 0x3F800080),
        (1024, 0x40000000, 0x40C0A8A4, 0x3E9A2083, 0x40000080),
    )
    for sample, want_x, want_decibels, want_exp, want_gain in samples:
        x = rn(sample*down)
        y = rn(20*log_like(x,lg))
        z = rn(y*scale)
        g, _, _ = exp_like(z,ex)
        require(tuple(map(word,(x,y,z,g))) == (want_x,want_decibels,want_exp,want_gain),
                f"finite scale path {sample}")

    g = rational(0x3F800080)
    require(word(rn(rn(1*g)*g)) == 0x3F800100, "same calibration gain twice")
    desired = ((0,6,0x3FFF6540), (6,6,0x3F800000), (6,-6,0x3E809B80))
    for last, target, want_gain in desired:
        dg = rn(Fraction(target-last))
        g, _, _ = exp_like(rn(dg*scale), ex)
        require(word(g) == want_gain, f"separate finite target delta {last} to {target}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor FIR calibrated gain replay verification failed: {error}\n")
    print("ok: working triplet, calibration-chain residues and separate target-delta gain")


if __name__ == "__main__":
    main()
