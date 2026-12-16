#!/usr/bin/env python3
"""Join dry/wet conversion to the checked finite synthetic dynamic-EQ frame."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

import verify_deq_synthetic_numeric_chain as chain
import verify_ram2_playback_dynamic_eq_blend as blend
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from verify_upper_ram_deq_band_analysis import analysis_band
from verify_upper_ram_deq_output_biquad import section
from verify_xip_f32_eq_trig_kernels import bits, f, fused, rn

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def mix_pcm(dry, wet, w, width):
    """Finite nominal binary32 mix, nearest ties-away then signed-width clip."""
    z = fused(rn(1.0-w), rn(dry), rn(wet*w))
    n = int(abs(z)+0.5)
    n = -n if z < 0 else n
    lim = 1 << (width-1)
    return min(lim-1, max(-lim, n))


def pcm_buffer(raw, wet, width, target, step, left=0.0, right=0.0):
    """One selected mono block: the other release slot stays unchanged."""
    out, first_clear = [], None
    for i, (x, y) in enumerate(zip(raw, wet, strict=True)):
        left = blend.update(left, target, step)
        out.append(mix_pcm(x, y, left, width))
        if first_clear is None and left < step and right < step:
            first_clear = i
    return out, left, first_clear


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    chain.verify(data)
    blend.verify(data)
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)

    def ops(pc, *expected):
        q = pc-XIP
        got = list(dis.disasm(data[q:q+4*len(expected)], pc, count=len(expected)))
        need(len(got) == len(expected), f"instruction count at {pc:#x}")
        for ins, exp in zip(got, expected, strict=True):
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{ins.address:#x}: {exp}")

    ops(0x0C0DE81C, "ldr r7, [r0, #0x10]", "mov r5, r1", "sdiv r3, r2, r7", "ldr r1, [r0, #8]", "sub sp, #0x74",
        "cmp r1, r3", "bne.w #0xc0deee6", "ldr r2, [r0, #0xc]", "mov r4, r0", "cmp r2, #0x10", "beq.w #0xc0deb90",
        "cmp r2, #0x18", "bne.w #0xc0deede", "ldr.w r3, [r0, #0x2a0]", "cmp r3, #0", "beq.w #0xc0deae6")
    ops(0x0C0DEB90, "ldr.w r3, [r0, #0x2a0]", "cmp r3, #0", "beq #0xc0deae6")
    ops(0x0C0DE9F2, "ldr.w r3, [r5, r0, lsl #2]", "vldr s14, [r4, #0x30]", "vmov s15, r3", "vcvt.f32.s32 s15, s15",
        "vmul.f32 s15, s15, s14", "vstmia ip!, {s15}")
    ops(0x0C0DEA16, "mov r2, sb", "mov r1, sb", "mov r0, r8", "bl #0xc1b5530")
    ops(0x0C0DED50, "mov r2, r8", "mov r1, r8", "mov r0, sb", "bl #0xc1b5530")
    ops(0x0C0DEA2E, "mov r0, r2", "b #0xc0deaa8")
    ops(0x0C0DED68, "mov r0, r2", "b #0xc0dede2")
    for pc, condition, end, cont in ((0x0C0DEA7C, 0x0C0DEAA0, 0x0C0DEAD6, 0x0C0DEAA8),
                                     (0x0C0DEDB6, 0x0C0DEDDA, 0x0C0DEE22, 0x0C0DEDE2)):
        ops(pc, "vldr s15, [r4, #0x2b0]", "vldr s14, [r4, #0x2a8]", "vcmpe.f32 s14, s15", "vmrs apsr_nzcv, fpscr",
            f"bpl #{condition:#x}", "vldr s14, [r4, #0x2ac]", "vcmpe.f32 s15, s14", "vmrs apsr_nzcv, fpscr", "it gt",
            "strgt.w r0, [r4, #0x2a0]", "ldr r3, [r4, #8]", "adds r2, #1", "cmp r3, r2", f"ble #{end:#x}",
            "vldr s15, [r4, #0x2a4]")
        need(condition+8 == cont, "both count loops continue to the weight target")
    ops(0x0C0DEAD6, "ldr r2, [r4, #0x10]", "adds r7, #1", "cmp r2, r7", "add.w r8, r8, #0xc", "add.w r6, r6, #4", "bgt #0xc0de9e8")
    ops(0x0C0DEE22, "ldr r2, [r4, #0x10]", "adds r7, #1", "cmp r2, r7", "add.w sb, sb, #0xc", "add.w r6, r6, #4", "bgt.w #0xc0ded22")

    count = 240
    raw16 = tuple(((19*i*i+7*i+3) % 2049)-1024 for i in range(count))
    raw24 = tuple(x*256 for x in raw16)
    analysis_coeff = (-0.25, 0.125, 0.5, 0.25, -0.125)
    d16 = analysis_band(raw16, 2**-15, analysis_coeff, (0.0,)*3)
    d24 = analysis_band(raw24, 2**-23, analysis_coeff, (0.0,)*3)
    need(d16 == d24 and bits(d16[-1]) == 0x3C1B33FF, "equal normalized synthetic analyzer pass")
    eq = chain.chain(data, 9.0)
    coeff = tuple(map(f, eq["row"]))
    c30 = f(eq["analysis"][2])
    wet16, _ = section(tuple(rn(rn(x)*c30) for x in raw16), (0.0,)*4, coeff)
    wet24, _ = section(tuple(rn(rn(x)*c30) for x in raw24), (0.0,)*4, coeff)
    need(sha256(pack("<240f", *wet16)).hexdigest() == eq["sha256"], "prior float dry/wet join")
    need(all(rn(x*256) == y for x, y in zip(wet16, wet24, strict=True)), "float scratch differs only by scale on this fixture")
    scale = unpack_from("<f", data, 0x0C675C)[0]
    need(bits(scale) == 0x3DCCCCCD, "previously verified step numerator")
    step = rn(scale/rn(count))
    need(bits(step) == 0x39DA740E, "synthetic configured block step")
    p16, w16, clear16 = pcm_buffer(raw16, wet16, 16, 1.0, step)
    p24, w24, clear24 = pcm_buffer(raw24, wet24, 24, 1.0, step)
    need(bits(w16) == bits(w24) == 0x3DCCCCC2 and clear16 is None and clear24 is None, "final ramp complements both widths")
    need(p16[:4] == [-1021, -995, -931, -829] and p16[-4:] == [-477, 317, -897, -22], "16-bit head and tail")
    need(p24[:4] == [-261381, -254736, -238346, -212220] and p24[-4:] == [-122189, 81253, -229575, -5687], "24-bit head and tail")
    need(sha256(pack("<240h", *p16)).hexdigest() == "aea78b7a0e82389e62f0ba09819a250b0f7f314e1a92e091409235c6a1392195", "signed16 PCM hash")
    need(sha256(pack("<240i", *p24)).hexdigest() == "600c23978eca67d595f801857665dcbedbd74284774e3e9fec7155804e8df16a", "signed24-in-word PCM hash")
    need(sum(a*256 != b for a, b in zip(p16, p24, strict=True)) == 239, "independent PCM quantization rather than shifting a result")

    # Isolated output controls, not more purported stock frames.
    for width in (16, 24):
        clip = 1 << (width-1)
        need([mix_pcm(0, y, 0.5, width) for y in (1, -1)] == [1, -1], "signed half ties away")
        need([mix_pcm(0, y, 1.0, width) for y in (clip+8, -clip-8)] == [clip-1, -clip], "each signed width clips independently")
    release_step = rn(scale/4.0)
    beginning = rn(2*release_step)
    v, last, first = pcm_buffer((0, 0, 123, -234), (40.0, 40.0, 40.0, 40.0), 16, 0.0, release_step, beginning)
    need(v == [1, 0, 123, -234] and last == 0.0 and first == 1, "strict release holds on equality, later sample stores continue")
    _, _, second = pcm_buffer((0, 0, 123, -234), (40.0,)*4, 16, 0.0, release_step, beginning, release_step)
    need(second is None, "other weight equal to step prevents clear")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("synthetic DEQ PCM16/24 join, dry/wet ramp and strict release fallthrough: OK")


if __name__ == "__main__":
    main()
