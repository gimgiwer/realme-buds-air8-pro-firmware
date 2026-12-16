#!/usr/bin/env python3
"""Verify the even-span boundary in the Sensor event real FFT radix-4 stage."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from map_firmware import DIGEST
from verify_sensor_complex_fft_radix8_butterfly import (
    add,
    bits,
    fma,
    from_bits,
    mul,
    sub,
)

OPS = """
4cdb68 sdiv r0, fp, r6
4cdb72 sdiv r6, r6, r1
4cdb7e cmp r1, #4
4cdb96 mov r1, r6
4cdba0 bl #0x4cdf74
4cdbe4 mov r1, r6
4cdbee bl #0x4cdf74
4cdf7a mul r4, r1, r0
4cdf7e mov fp, r2
4cdf80 mov lr, r1
4cdf84 lsl.w r1, r4, #1
4cdf88 str r3, [sp, #0x10]
4cdf8a str r1, [sp, #0xc]
4cdf8c str r4, [sp, #0x14]
4cdf8e str r0, [sp, #0x68]
4ce3ee cmp r0, #2
4ce3f0 blt.w #0x4ce5f6
4ce3f4 mov ip, r0
4ce3f6 beq.w #0x4ce5c6
4ce5b8 ldrd r4, lr, [sp, #0x14]
4ce5c0 lsls.w r0, ip, #0x1f
4ce5c4 bne #0x4ce5f6
4ce5c6 cmp.w lr, #1
4ce5ca blt #0x4ce5f6
4ce5cc add.w r0, ip, r4
4ce5d0 subs r2, r0, #1
4ce5d2 ldr r0, [sp, #0xc]
4ce5d4 lsl.w r5, ip, #2
4ce5d8 add r0, r2
4ce5da cmp.w lr, #4
4ce5de and sl, lr, #3
4ce5e2 str r0, [sp, #0xc]
4ce5e4 bhs #0x4ce5fc
4ce5e6 ldr.w lr, [sp, #0xc]
4ce5ea mov r8, ip
4ce5ec mov r3, ip
4ce5ee cmp.w sl, #0
4ce5f2 bne.w #0x4ce8f8
4ce5fc add.w r0, lr, #1
4ce600 mul r0, ip, r0
4ce606 add.w r0, fp, r0, lsl #2
4ce60e subs r0, #4
4ce610 str r0, [sp, #0x70]
4ce612 lsl.w r0, lr, #1
4ce616 adds r0, #1
4ce618 mul r0, ip, r0
4ce620 add.w r0, fp, r0, lsl #2
4ce628 subs r0, #4
4ce62a str r0, [sp, #0x6c]
4ce680 add.w r1, lr, lr, lsl #1
4ce688 adds r0, r1, #1
4ce68c mul r0, ip, r0
4ce696 add.w r0, fp, r0, lsl #2
4ce69e subs r0, #4
4ce6a0 str r0, [sp, #0x4c]
4ce6c2 add.w r0, r5, fp
4ce6c6 subs r0, #4
4ce6c8 str r0, [sp, #0x3c]
4ce712 bic r7, lr, #3
4ce716 vldr s0, [pc, #0x35c]
4ce71a vldr s2, [pc, #0x35c]
4ce72e lsl.w r6, ip, #4
4ce732 lsl.w ip, ip, #6
4ce73a mov.w fp, #0
4ce740 ldr r0, [sp, #0x70]
4ce748 vldr s4, [r0]
4ce74c ldr r0, [sp, #0x4c]
4ce74e ldr r1, [sp, #0x6c]
4ce752 vldr s6, [r0]
4ce756 ldr r0, [sp, #0x3c]
4ce758 vsub.f32 s8, s4, s6
4ce75e vmul.f32 s8, s8, s2
4ce762 vldr s10, [r0]
4ce766 vadd.f32 s4, s6, s4
4ce76a vadd.f32 s6, s8, s10
4ce76e add.w sb, r1, fp
4ce772 vstr s6, [r8, #-4]
4ce77a vldr s6, [r0]
4ce77e ldr r0, [sp, #0x34]
4ce780 vsub.f32 s6, s6, s8
4ce784 add r0, lr
4ce786 vstr s6, [r0, #-4]
4ce78c vmul.f32 s4, s4, s0
4ce790 vldr s6, [sb]
4ce796 vsub.f32 s6, s4, s6
4ce79a sub.w sl, sl, r5
4ce79e vstr s6, [r8]
4ce7a2 subs r7, #4
4ce7a8 vadd.f32 s4, s6, s4
4ce7ac vstr s4, [r0]
4ce7dc vstr s6, [r1, #-4]
4ce7ec vstr s6, [r0, #-4]
4ce7f8 vstr s6, [r1]
4ce80a vstr s4, [r0]
4ce83c vstr s6, [r1, #-4]
4ce84c vstr s6, [r0, #-4]
4ce858 vstr s6, [r1]
4ce86a vstr s4, [r0]
4ce89c vstr s6, [r1, #-4]
4ce8a0 add fp, r6
4ce8ae vstr s6, [r0, #-4]
4ce8b2 add lr, ip
4ce8bc vstr s6, [r1]
4ce8c8 vstr s4, [r0]
4ce8cc bne.w #0x4ce740
4ce8d0 ldr r2, [sp]
4ce8d2 ldr.w lr, [sp, #0xc]
4ce8d6 ldr.w ip, [sp, #0x68]
4ce8da sub.w r2, r2, sl
4ce8de sub.w lr, lr, sl
4ce8e2 add.w r8, ip, fp
4ce8e6 sub.w r3, ip, sl
4ce8ea ldrd fp, sl, [sp, #4]
4ce8ee ldr r4, [sp, #0x14]
4ce8f0 cmp.w sl, #0
4ce8f4 beq.w #0x4ce5f6
4ce8f8 add.w r0, fp, r2, lsl #2
4ce8fc add.w r1, fp, lr, lsl #2
4ce900 vldr s2, [r0]
4ce904 vldr s4, [r1]
4ce908 vldr s0, [pc, #0x16c]
4ce90c vsub.f32 s6, s2, s4
4ce910 add.w r0, fp, r3, lsl #2
4ce914 vmul.f32 s6, s6, s0
4ce918 vldr s8, [r0, #-4]
4ce91c ldr r6, [sp, #0x10]
4ce91e vadd.f32 s8, s6, s8
4ce922 add.w r7, r6, r8, lsl #2
4ce926 lsl.w sb, ip, #1
4ce92a vstr s8, [r7, #-4]
4ce932 vldr s8, [r0, #-4]
4ce936 add.w r0, r8, sb
4ce93a vsub.f32 s6, s8, s6
4ce93e add.w r0, r6, r0, lsl #2
4ce942 add.w r6, r2, r4
4ce946 vadd.f32 s4, s4, s2
4ce94a vldr s2, [pc, #0x128]
4ce94e add.w r6, fp, r6, lsl #2
4ce952 vstr s6, [r0, #-4]
4ce956 vmul.f32 s4, s4, s2
4ce95a vldr s6, [r6]
4ce95e vsub.f32 s6, s4, s6
4ce962 vstr s6, [r7]
4ce966 vldr s6, [r6]
4ce96a vadd.f32 s4, s6, s4
4ce96e vstr s4, [r0]
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")


def boundary(a, b, c, d, positive, negative):
    delta = mul(sub(b, d), positive)
    sigma = mul(add(b, d), negative)
    return add(a, delta), sub(sigma, c), sub(a, delta), add(c, sigma)


def positions(length, groups, g):
    src = (g+1)*length-1
    stride = length*groups
    dst = 4*g*length
    return tuple(src+k*stride for k in range(4)), (
        dst+length-1, dst+length, dst+3*length-1, dst+3*length,
    )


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
        return from_bits(value)

    negative = literal(0x4CE716, 0x1F6280, 0xBF3504F3)
    positive = literal(0x4CE71A, 0x1F6284, 0x3F3504F3)
    require(literal(0x4CE94A, 0x1F6280, 0xBF3504F3) == negative
            and literal(0x4CE908, 0x1F6284, 0x3F3504F3) == positive,
            "both group routes use the same loaded constants")

    for length, groups, chunks, tail in ((4, 16, 4, 0), (16, 4, 1, 0), (64, 1, 0, 1)):
        require((groups//4, groups%4) == (chunks, tail) and 4*length*groups == 256,
                "nominal stage geometry")
        inputs, outputs = [], []
        for g in range(groups):
            ins, outs = positions(length, groups, g)
            inputs.extend(ins)
            outputs.extend(outs)
        require(len(set(inputs)) == len(set(outputs)) == 4*groups
                and all(0 <= i < 256 for i in inputs+outputs), "distinct interior locations")

    require(positions(4, 16, 1) == ((7, 71, 135, 199), (19, 20, 27, 28)),
            "second group in L=4 stage")
    require(positions(64, 1, 0) == ((63, 127, 191, 255), (63, 64, 191, 192)),
            "last stage and its sole scalar group")
    require(tuple(map(bits, boundary(1., 2., 4., 8., positive, negative)))
            == (0xC04F876C, 0xC1312318, 0x40A7C3B6, 0xC0448C60),
            "signed finite fixture")
    a,b,c,d = 0.0625,0.0625,0.,0.5
    require((bits(boundary(a,b,c,d,positive,negative)[0]), bits(fma(sub(b,d),positive,a)))
            == (0xBE7CC8AA, 0xBE7CC8A9), "separate product versus fused substitute")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Sensor event radix-4 even-span verification failed: {error}\n")
    print("ok: even-span slot positions, shared ± rotation constants and separate finite rounding")


if __name__ == "__main__":
    main()
