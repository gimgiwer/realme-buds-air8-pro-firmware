#!/usr/bin/env python3
"""Verify the finite generated 320-word Sensor FIR reversal and Q15 conversion."""
from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import bits, from_bits, mul, rne

OPS = """
4c3c40 mov.w r0, #0x140
4c3c44 movs r1, #4
4c3c46 blx r2
4c3c48 str.w r0, [r4, #0x95c]
4c3c4c mov.w r0, #0x200
4c3c50 movs r1, #1
4c3c52 mov r2, r8
4c3c54 bl #0x54f394
4c3c5a str.w r0, [r4, #0x164]
4c3c60 mov.w r0, #0x280
4c3c64 blx r1
4c3c6a str.w r0, [r4, #0x168]
4c1e70 ldr.w sb, [r0, #0x164]
4c1f76 str.w sb, [sp, #0x18]
4c247a vldr s16, [pc, #-0x19c]
4c247e ldr r4, [sp, #0x20]
4c2480 vmov.f32 s0, s16
4c2484 mov r0, r4
4c2486 mov.w r1, #0x200
4c248a bl #0x5411dc
4c2b94 movw r8, #0x2388
4c2b98 ldr r0, [sp, #0x18]
4c2b9a movt r8, #0x2032
4c2b9e ldr r1, [sp, #0x20]
4c2ba0 mov r2, r8
4c2ba2 bl #0x54f4e0
4c2c32 add.w r0, r8, #0x4b0
4c2c36 movs r1, #0x4c
4c2c38 movw r2, #0x54c
4c2d20 ldr r3, [r0], #-0x50
4c2d24 ldr.w r7, [r4, #0x95c]
4c2d28 str r3, [r7, r1]
4c2d2a adds r1, #0x50
4c2d2c cmp r1, r2
4c2d2e bne #0x4c2c3c
4c2d30 ldr.w r0, [r4, #0x95c]
4c2d34 ldr.w r1, [r4, #0x168]
4c2d38 movs r2, #0
4c2d3c adds r3, r0, r2
4c2d3e vldr s0, [r3]
4c2d42 vldr s2, [r3, #4]
4c2d46 vcmp.f32 s0, #0
4c2d4a vabs.f32 s10, s0
4c2d4e vneg.f32 s8, s0
4c2d52 vmrs apsr_nzcv, fpscr
4c2d56 add.w r2, r2, #0x28
4c2d5a vcmp.f32 s16, s10
4c2d5e vselgt.f32 s0, s0, s8
4c2d62 vmrs apsr_nzcv, fpscr
4c2d6a vselgt.f32 s0, s16, s0
4c2e7e vldr s4, [r3, #0x24]
4c2e8a vcmp.f32 s4, #0
4c2e8e vabs.f32 s6, s4
4c2e92 vneg.f32 s2, s4
4c2e96 vmrs apsr_nzcv, fpscr
4c2e9a vcmp.f32 s0, s6
4c2e9e vselgt.f32 s2, s4, s2
4c2ea2 vmrs apsr_nzcv, fpscr
4c2ea6 vselgt.f32 s16, s0, s2
4c2eaa cmp.w r2, #0x500
4c2eae bne.w #0x4c2d3c
4c2eb2 vmov.f32 s0, #1.000000e+00
4c2eb6 subs r1, #2
4c2eb8 vdiv.f32 s0, s0, s16
4c2ebc vldr s2, [pc, #0xb8]
4c2ec0 subs r2, r0, #4
4c2ec2 mov.w r0, #0x140
4c2ec8 vldr s4, [r2, #4]
4c2ecc adds r2, #4
4c2ece vmul.f32 s4, s4, s2
4c2ed2 subs r0, #1
4c2ed4 vmul.f32 s4, s4, s0
4c2ed8 vcvt.s32.f32 s4, s4
4c2edc vmov r3, s4
4c2ee0 ssat r3, #0x10, r3
4c2ee4 strh r3, [r1, #2]!
4c2ee8 bne #0x4c2ec8
4c2eea vldr s0, [pc, #0x90]
4c2eee vmul.f32 s0, s16, s0
4c2ef2 vstr s0, [r4, #0x17c]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def div(x, y):
    return rne(Fraction(x) / Fraction(y))


def scaled(value, forward, reciprocal):
    return mul(mul(value, forward), reciprocal)


def sat16(value):
    return max(-32768,min(32767,int(value)))


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def offset(address):
        return address - 0x004C0000 + 0x1E780C

    def decode(start, end):
        a,b = offset(start),offset(end)
        return cs.disasm(image[a:b], start)

    def insn(address):
        item = next(decode(address,address+4), None)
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
        return from_bits(value)

    zero = literal(0x4C247A, 0x1E9AEC, 0)
    forward = literal(0x4C2EBC, 0x1EA784, 0x47000000)
    inverse = literal(0x4C2EEA, 0x1EA788, 0x38000000)
    after_seed = list(decode(0x4C247E, 0x4C2D3C))
    require(after_seed[-1].address+after_seed[-1].size == 0x4C2D3C,
            "contiguous ordinary body until peak scan")
    require(not any(item.reg_name(reg) in ("s16","d8","q4")
                    for item in after_seed for reg in item.regs_access()[1]),
            "local peak seed preserved through the pre-scan body")

    copied = list(decode(0x4C2C3C, 0x4C2D30))
    require(len(copied) == 82, "twenty-word copy instruction count")
    for j in range(19):
        load = copied[4*j+1]
        store = copied[4*j+3]
        delta = 76-4*j
        positive = str(delta) if delta < 10 else hex(delta)
        require(load.mnemonic == "ldr" and load.op_str == f"r7, [r0, #{positive}]",
                f"descending input step {j}")
        require(store.mnemonic == "str" and store.op_str == f"r7, [r3, #-{delta:#x}]",
                f"ascending output step {j}")

    selected = [300-20*i+j for i in range(16) for j in reversed(range(20))]
    require(selected == list(reversed(range(320))) and 320*2 == 0x280,
            "selected inverse-output indices and halfword storage")
    time = [zero]*512
    time[319],time[318],time[0],time[320] = (
        from_bits(0x3E99999A),from_bits(0x39100000),-from_bits(0x3E99999A),2.,
    )
    selected_values = [time[i] for i in selected]
    peak = max(abs(x) for x in selected_values)
    reciprocal = div(1,peak)
    words = [sat16(scaled(x,forward,reciprocal)) for x in selected_values]
    require((bits(peak),bits(reciprocal),bits(mul(peak,inverse)))
            == (0x3E99999A,0x40555555,0x3719999A), "positive peak and saved scale")
    require((words[0],words[1],words[-1]) == (32767,15,-32768) and not any(words[2:-1]),
            "reverse cut, saturation asymmetry and quantized small tap")
    require((bits(scaled(time[318],forward,reciprocal)),bits(div(mul(time[318],forward),peak)))
            == (0x41700000,0x416FFFFF), "reciprocal rounding versus direct division")
    require(sat16(div(mul(time[318],forward),peak)) == 14, "direct-division counterfactual")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor FIR generated bank Q15 verification failed: {error}\n")
    print("ok: 512-word inverse context, reversed 320-word prefix and finite normalized Q15")


if __name__ == "__main__":
    main()
