#!/usr/bin/env python3
"""Join verified static dynamic-EQ pieces for one finite host fixture."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

import verify_upper_ram_deq_band_analysis as analyzer
import verify_upper_ram_deq_output_biquad as output
import verify_xip_deq_setup_envelope_coefficients as setup
import verify_xip_dynamic_eq_gain_update as gain
import verify_xip_f32_eq_trig_kernels as trig
import verify_xip_f32_medium_angle_reduction as reduction
import verify_xip_type8_eq_coefficients as builder
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def chain(data, gain_old, use_sample_factor=False):
    """Independent calls to the pure arithmetic models; never execute image code."""
    n, rate = 240, 48000
    raw = tuple(((19*i*i+7*i+3) % 2049)-1024 for i in range(n))
    coeff = (-0.25, 0.125, 0.5, 0.25, -0.125)
    _, hist, band_mean = analyzer.analysis_band(raw, 2**-15, coeff, (0.0, 0.0, 0.0))
    hdr = unpack_from("<2f", data, 0x23B278)
    init_scale, initial = unpack_from("<2f", data, 0x0C65D4)
    fast_const = unpack_from("<8f", data, 0x01C9E8)
    c2c, c30 = (setup.header_scale(h, init_scale, fast_const) for h in hdr)
    measurement = trig.rn(trig.rn(band_mean + 0.0)*trig.rn(c2c/1.0))
    frame_const = unpack_from("<12f", data, 0x0C65DC)
    factor_a, factor_b = unpack_from("<2f", data, 0x23B298)
    a = setup.frame_factor(rate, n, factor_a, initial, frame_const)
    b = setup.frame_factor(rate, n, factor_b, initial, frame_const)
    chosen = 1 if use_sample_factor else 3
    base, threshold = (unpack_from("<f", data, q)[0] for q in (0x23B288, 0x23B294))
    u = gain.update(1/256, measurement, gain_old, base, threshold, a[chosen], b[chosen], 0.25, 1.5)
    _, amp, quadrant, _, row = builder.reference(data, 8000, rate, 0.75, trig.f(u[-1]))
    # The output path refills scratch from the original signed input, not the analyzer output.
    wet = tuple(trig.rn(trig.rn(x)*c30) for x in raw)
    buf, out_hist = output.section(wet, (0.0, 0.0, 0.0, 0.0), tuple(map(trig.f, row)))
    return {
        "analysis": (trig.bits(band_mean), trig.bits(c2c), trig.bits(c30), trig.bits(measurement)),
        "analysis_history": tuple(map(trig.bits, hist)),
        "k": tuple(map(trig.bits, (a[chosen], b[chosen]))),
        "gain": u,
        "amplitude": amp,
        "quadrant": quadrant,
        "row": row,
        "first": tuple(map(trig.bits, buf[:4])),
        "last": tuple(map(trig.bits, buf[-4:])),
        "history": tuple(map(trig.bits, out_hist)),
        "sha256": sha256(pack("<240f", *buf)).hexdigest(),
    }


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    for component in (reduction, trig, setup, analyzer, gain, builder, output):
        component.verify(data)
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def ops(pc, *expected):
        start = pc-XIP
        insns = list(dis.disasm(data[start:start+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count at {pc:#x}")
        for ins, exp in zip(insns, expected, strict=True):
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{ins.address:#x}: {exp}")

    ops(0x0C0DEB98, "movs r6, #0", "add r3, sp, #0x40", "movs r2, #0x30", "movs r1, #0", "mov r0, r3",
        "add.w sl, sp, #8", "mov fp, r3", "str r3, [sp, #4]", "bl #0xc1b5ce0")
    ops(0x0C0DEBB0, "str r6, [sp, #8]", "strd r6, r6, [sl, #4]", "strd r6, r6, [sl, #0xc]", "str.w r6, [sl, #0x14]")
    ops(0x0C0DEC14, "bl #0xc1b5e70")
    ops(0x0C0DEE4A, "vldr s14, [r4, #0x2c]", "vcvt.f32.s32 s15, s15", "movs r3, #0", "vdiv.f32 s13, s14, s15", "mov r1, sl",
        "ldr.w r8, [sp, #4]", "vldmia r8!, {s15}", "vldr s14, [r8, #0x14]", "vadd.f32 s15, s15, s14",
        "vmul.f32 s15, s15, s13", "adds r3, #1", "cmp r2, r3", "vstmia r1!, {s15}", "bne #0xc0dee5e")
    ops(0x0C0DEE82, "add.w r6, r4, #0x254", "mov r1, r7", "vldmia sl!, {s0}", "mov r0, r4", "bl #0xc0de278", "vldr s13, [r6, #0x30]",
        "vmul.f32 s15, s0, s4", "vldr s14, [r6, #0x18]", "vmul.f32 s15, s15, s13", "vfma.f32 s15, s14, s5", "vstmia r6!, {s15}",
        "vstr s15, [r6, #0x14]")
    ops(0x0C0DEC88, "add.w fp, r4, #0x254", "vldr s15, [r7, #0xe8]", "vcvt.s32.f32 s15, s15", "ldrb.w r3, [r7, #0xe0]",
        "vmov r2, s15", "vldr s1, [r7, #0xec]", "ldr r1, [r4, #4]", "vldmia fp!, {s0}", "add r0, sp, #0x20", "bl #0xc0e13c4",
        "ldr.w r3, [sb, #0x20c]", "ldr r2, [sp, #0x28]", "add.w r1, r6, r6, lsl #2", "add.w r3, r3, r1, lsl #2", "str r2, [r3]",
        "ldr r2, [sp, #0x2c]", "adds r6, #1", "str r2, [r3, #4]", "ldr r2, [sp, #0x30]", "adds r7, #0x10", "str r2, [r3, #8]",
        "vldr s15, [sp, #0x20]", "vneg.f32 s15, s15", "vstr s15, [r3, #0xc]", "vldr s15, [sp, #0x24]", "vneg.f32 s15, s15",
        "vstr s15, [r3, #0x10]")
    ops(0x0C0DED2C, "ldrsh.w r3, [r5, r0, lsl #1]", "vldr s14, [r4, #0x30]", "vmov s15, r3", "vcvt.f32.s32 s15, s15",
        "vmul.f32 s15, s15, s14", "vstmia ip!, {s15}")
    ops(0x0C0DED50, "mov r2, r8", "mov r1, r8", "mov r0, sb", "bl #0xc1b5530")

    normal, alt = chain(data, 9.0), chain(data, 5.0)
    for q in (normal, alt):
        need(q["analysis"] == (0x3C1B33FF, 0x3FC88A80, 0x3F800000, 0x3C73292E), "band mean and one-channel aggregate")
        need(q["analysis_history"] == (0x3AB6D7CC, 0x3AFB7CC8, 0xBC2D57CC), "analyzer history")
        need(q["k"] == (0x3F139C80, 0x3F722F80), "frame A/B weights")
        need(q["gain"][:3] == (0x3C613EAA, 0xC214F1C5, 0x40EE4FA2), "common level and target")
        need(q["quadrant"] == 1, "same reduced type-8 angle")
    for q, g, amp, row, first, last, hist, digest in (
        (normal, (0x41057B24, 0x3F868AB2), 0x3F87FA80, (0x3F85CB34, 0xBF25DC0C, 0x3E804364, 0x3F25DC0C, 0xBE977034),
         (0xC48566DC, 0xC485BF56, 0xC4707575, 0xC44CD25B), (0xC3EB736B, 0x4392DBD8, 0xC468BA5F, 0xC24C88A5),
         (0xC1980000, 0xC45F4000, 0xC24C88A5, 0xC468BA5F), "2f82643c0f4d2df0dcc14b4aa4eabb35c90af301f4d9906e6246b6809fa8c38e"),
        (alt, (0x40A439D3, 0x3F2A74F5), 0x3F84FF40, (0x3F83A3B2, 0xBF248F84, 0x3E83AF4C, 0x3F248F84, 0xBE923E14),
         (0xC48340F7, 0xC4823E76, 0xC46D9526, 0xC44DD2E4), (0xC3ECD334, 0x4397B845, 0xC4652C01, 0xC21C8A96),
         (0xC1980000, 0xC45F4000, 0xC21C8A96, 0xC4652C01), "8dcf5178e92f91f99249d47917fd9c247aafbf2e872d741366b8cd8c45c11de3"),
    ):
        need(q["gain"][3:] == g and q["amplitude"] == amp and q["row"] == row, "two distinct gain-to-builder updates")
        need((q["first"], q["last"], q["history"], q["sha256"]) == (first, last, hist, digest), "complete output scratch and history")
    negative = chain(data, 9.0, use_sample_factor=True)
    need(negative["gain"][3:] == (0x410FF176, 0x3F9095E2) and
         negative["sha256"] == "cb7b64d53c586a53e4a8e422c537a14976278fae171ae2fc76f5636a95c429ba",
         "sample factors as final k is a distinct negative control")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("synthetic DEQ analysis, frame smoothing, type-8 build and float output joins: OK")


if __name__ == "__main__":
    main()
