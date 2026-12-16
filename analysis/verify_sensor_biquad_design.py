#!/usr/bin/env python3
"""Verify positive-frequency biquad selection, coefficient installation and reporting."""
import argparse
from cmath import exp
from hashlib import sha256
from math import cos, pi, sin
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

VIEWS = ((0x540000, 0x557de0, 0x1c8ea0), (0x4c0000, 0x4d2b60, 0x1e780c),
         (0x20300140, 0x20306cac, 0x1e0ca0))


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def examples():
    # Nominal double-precision ideal response, independent of the embedded
    # sine/cosine approximations and binary32 intermediate rounding.
    w, q = 2*pi*4000/32000, 0.707
    a = sin(w)/(2*q)
    d = 1+a
    c = cos(w)
    a1, a2 = -2*c/d, (1-a)/d
    for high in (False, True):
        s = 1+c if high else 1-c
        row = s/(2*d), (-s if high else s)/d, s/(2*d), -a1, -a2

        def response(angle, terms):
            z = exp(-1j*angle)
            b0,b1,b2,fb1,fb2 = terms
            return abs((b0+b1*z+b2*z*z)/(1-fb1*z-fb2*z*z))

        check(abs(response(pi if high else 0, row)-1) < 1e-12, "passband endpoint")
        check(response(0 if high else pi, row) < 1e-12, "stopband endpoint")
        check(abs(response(w, row)-q) < 1e-12, "illustrative cutoff magnitude")
    for x, text in ((-0.125, "-0.125000"), (-1.125, "-1.125000"), (0.25, "0.250000")):
        whole = int(x)
        sign = "-" if x < 0 and whole == 0 else ""
        fraction = int(abs(x-whole)*1_000_000)
        check(f"{sign}{whole}.{fraction:06d}" == text, "diagnostic sign and fractional truncation")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def phys(addr):
        for lo,hi,p in VIEWS:
            if lo <= addr < hi:
                return p+addr-lo
        raise ValueError(f"unexpected witness address {addr:#x}")

    def ops(site, seq):
        want = seq.split("; ")
        p = phys(site)
        block = cs.disasm_lite(data[p:p+4*len(want)], site, count=len(want))
        got = [f"{m.removesuffix('.w')} {q}" for _, _, m, q in block]
        check(got == want, f"{site:#x} {got}")

    def u32(addr, expect):
        check(unpack_from("<I", data, phys(addr))[0] == expect, f"word at {addr:#x}")

    def string(addr, expect):
        p = phys(addr)
        check(data[p:p+len(expect)] == expect, f"string at {addr:#x}")

    ops(0x54ac3c, "ldrb r3, [r6, #-0x4]; cmp r3, #1; beq #0x54abd8; ldr r1, [r8, #8]; "
        "vldr s0, [r6]; vmov s4, r1; vadd.f32 s2, s0, s0; vcvt.f32.s32 s4, s4; vcmp.f32 s2, s4; "
        "vmrs apsr_nzcv, fpscr; bge #0x54ac78; vcvt.s32.f32 s2, s0; vldr s0, [r6, #4]; "
        "vldr s1, [r6, #8]; vmov r2, s2; mov r0, sb; b #0x54acba")
    ops(0x54acb8, "movs r3, #0; bl #0x54b3bc; b #0x54abea")
    ops(0x54abea, "ldr r0, [sp, #0x14]; ldr r2, [sp, #0x10]; ldr r0, [r0]; ldr r2, [r2]; "
        "add r1, r0, sl; str r5, [r0, sl]; strd r5, r5, [r1, #4]; str r5, [r1, #0xc]")
    ops(0x54ac00, "ldr r0, [sp, #0x20]; add r1, r2, fp; str r0, [r2, fp]; ldr r0, [sp, #0x24]; "
        "adds r4, #1; str r0, [r1, #4]; ldr r0, [sp, #0x28]; adds r6, #0x18; str r0, [r1, #8]; "
        "vldr s0, [sp, #0x18]; add fp, fp, #0x14; vneg.f32 s0, s0; add sl, sl, #0x10; "
        "vstr s0, [r1, #0xc]; vldr s0, [sp, #0x1c]; vneg.f32 s0, s0; vstr s0, [r1, #0x10]")

    ops(0x54b3c2, "subs r3, #2; cmp r3, #8; mov r4, r0; bhi #0x54b460; "
        "vmov.f32 s16, s1; vmov.f32 s18, s0; tbh [pc, r3, lsl #1]")
    table = 0x54b3d6
    offsets = unpack_from("<9H", data, phys(table))
    check([table+2*v for v in offsets[:2]] == [0x54b3e8, 0x54b474], "type-2 and type-3 targets")
    for site, pc_disp, call1, call2 in ((0x54b3e8, 0x1ec, 0x54b408, 0x54b418), (0x54b474, 0x160, 0x54b494, 0x54b4a4)):
        ops(site, f"vmov s0, r2; vldr s2, [pc, #{pc_disp:#x}]; vcvt.f32.s32 s0, s0; "
            "vmul.f32 s0, s0, s2; vmov s2, r1; vcvt.f32.s32 s2, s2; vdiv.f32 s18, s0, s2")
        ops(call1, "bl #0x54f5a4; vadd.f32 s2, s16, s16; vdiv.f32 s16, s0, s2; vmov.f32 s0, s18")
        ops(call2, "bl #0x54f5a8")
    ops(0x54b424, "vsub.f32 s4, s2, s0")
    ops(0x54b43c, "vdiv.f32 s4, s4, s8; vdiv.f32 s10, s0, s8; vsub.f32 s2, s2, s16; "
        "vdiv.f32 s0, s2, s8; vstr s6, [r4, #8]; vstr s6, [r4, #0x10]; vstr s4, [r4, #0xc]; "
        "vstr s10, [r4]; b #0x54b9be")
    ops(0x54b4b0, "vadd.f32 s4, s0, s2")
    ops(0x54b4c4, "vneg.f32 s4, s4; vdiv.f32 s6, s6, s8; vdiv.f32 s4, s4, s8")
    ops(0x54b9c0, "vstr s0, [r4, #4]; movs r1, #1; vpop {d8, d9, d10, d11, d12, d13}; "
        "pop {r4, lr}; b #0x54b9f8")
    ops(0x54ba4c, "strd r1, r1, [r0, #0x14]; str r1, [r0, #0x1c]")
    ops(0x54154e, "vstr s10, [r4, #-0x10]; vstr s11, [r4, #-0xc]; vstr s14, [r4, #-8]; vstr s15, [r4, #-4]")
    for i, t in enumerate((2,2,3,3,3,3)):
        b = 0x1fa4e4 + 12 + 24*i
        check(data[b] == t and unpack_from("<f", data, b+4)[0] == (4000,4000,200,200,100,100)[i],
              f"known 32k filter row {i}")
    ops(0x4c16c2, "mov r2, #0x1ec; bl #0x554ad2; ldrd r3, r0, [r5]; mov r1, r4; mov r2, r7; bl #0x557500")

    ops(0x557508, "mov r8, r2; mov sb, r1; mov r7, r0")
    ops(0x55755c, "mov r0, r4; mov r1, r8; bl #0x54aaac")
    ops(0x4c69aa, "movs r5, #0; vstr s16, [r0, #4]; str sb, [r0]; str r5, [r0, #8]; str r5, [r0, #0xc]")
    ops(0x4c6a00, "ldrb r3, [r6, sl]; add r0, sp, #0xc; mov r1, r7; bl #0x54b3bc")
    ops(0x4c6a18, "str r5, [r0, sl]; strd r5, r5, [r2, #4]; str r5, [r2, #0xc]")
    ops(0x4c6a3a, "vldr s0, [sp, #0xc]; vneg.f32 s0, s0; vstr s0, [r1, #0xc]; "
        "vldr s0, [sp, #0x10]; vneg.f32 s0, s0; vstr s0, [r1, #0x10]")
    for start, seq in (
        (0x4c6a88, "vldr s0, [r4, #4]; vldr s16, [pc, #0xd4]; vmul.f32 s0, s0, s16; bl #0x54f0a4"),
        (0x4c6ac2, "vldr s0, [r4, #8]; vmul.f32 s0, s0, s16; bl #0x54f0a4"),
        (0x4c6af8, "vldr s0, [pc, #0x6c]; ldr r5, [r4, #0xc]; bl #0x54f0a4"),
    ):
        ops(start, seq)
    u32(0x4c6b64, 0x3d4ccccd)
    u32(0x4c6b68, 0)
    ops(0x4c6a98, "ldr r0, [r4, #0x20]; vldr s2, [r0]; vmul.f32 s2, s2, s0; vstr s2, [r0]; "
        "ldr r0, [r4, #0x20]; vldr s2, [r0, #4]; vmul.f32 s2, s2, s0; vstr s2, [r0, #4]; "
        "ldr r0, [r4, #0x20]; vldr s2, [r0, #8]; vmul.f32 s0, s2, s0; vstr s0, [r0, #8]")

    for block in (0x4c6ace, 0x4c6b02):
        if block == 0x4c6ace:
            ops(block, "ldr r0, [r4, #0x20]; vldr s2, [r0]; vmul.f32 s2, s2, s0; vstr s2, [r0]")
        else:
            ops(block, "ldr r0, [r4, #0x20]; ldr r1, [sp, #4]; vldr s2, [r0]; uxtb r1, r1; "
                "vmul.f32 s2, s2, s0; vstr s2, [r0]")
    for block in (0x4c6adc, 0x4c6b14):
        ops(block, "ldr r0, [r4, #0x20]; vldr s2, [r0, #4]; vmul.f32 s2, s2, s0; vstr s2, [r0, #4]; "
            "ldr r0, [r4, #0x20]; vldr s2, [r0, #8]; vmul.f32 s0, s2, s0; vstr s0, [r0, #8]")

    ops(0x54b204, "vcvt.s32.f32 s6, s3; vcmp.f32 s3, #0; movw r6, #0x69a3; mov r7, r0; "
        "vmrs apsr_nzcv, fpscr; vmov r0, s6; movt r6, #0x2030; vrintz.f32 s8, s3; movw r1, #0x5a3e; "
        "mov r3, r6; vcmp.f32 s3, #0; movt r1, #0x2030; it lt; movlt r3, r1; cmp r0, #0; it ne; movne r3, r6")
    ops(0x54b23a, "vsub.f32 s10, s3, s8; vsub.f32 s8, s8, s3; vmrs apsr_nzcv, fpscr; "
        "mov r2, r6; vselgt.f32 s10, s10, s8")
    ops(0x54b320, "vldr s9, [pc, #0x88]; vselgt.f32 s0, s0, s4; vmul.f32 s4, s3, s9; "
        "vmul.f32 s3, s5, s9; vmul.f32 s12, s12, s9; vmul.f32 s10, s10, s9; vmul.f32 s0, s0, s9")
    ops(0x54b34c, "movw r1, #0x59fc; vcvt.s32.f32 s0, s0; vcvt.s32.f32 s2, s4")
    ops(0x54b372, "adr r2, #0x3c; vstr s14, [sp, #0x18]; movt r1, #0x2030")
    u32(0x54b3ac, 0x49742400)
    string(0x54b3b0, b"iirfilt_raw\0")
    string(0x203059fc, b"%s, a = %s%d.%06d, %s%d.%06d, b = %s%d.%06d, %s%d.%06d, %s%d.%06d\0")
    string(0x20305a3e, b"-\0")
    string(0x203069a3, b"\0")
    examples()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: sensor biquad selector lineage, installation, and 84 typed bytes")
