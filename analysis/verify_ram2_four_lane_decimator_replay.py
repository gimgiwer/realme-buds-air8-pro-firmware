#!/usr/bin/env python3
"""Check all four phase orders and replay two ordinary mode-4 PCM blocks."""

from argparse import ArgumentParser
from fractions import Fraction as Q
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits
from verify_ram2_resample_recurrence import verify as verify_route
from verify_xip_deq_setup_envelope_coefficients import header_scale

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, RAM2, UPPER = 0x0C018000, 0x002B9B20 - 0x00B5A8, 0x0035C000 - 0x019B88
N, LANES = 480, 4
ROWS = (
    (1, 0xBF1F44AB, 0x3E1A95B1, 0x3CCA93F7, 0x3D1DD5B3, 0x3C955252),
    (1, 0xBEE85C00, 0x3ED8DE63, 0x3F800000, 0x3F72DAE6, 0x3F77B568),
    (1, 0xBE948CD5, 0x3F363FCA, 0x3F800000, 0x3ECA5866, 0x3F7F7741),
    (1, 0xBE5A1D96, 0x3F6A2F5B, 0x3F800000, 0x3E38B7E2, 0x3F7FD3D4),
)
PHASES = ((4, 2, 1, 3, 0), (4, 2, 1, 0, 3), (1, 0, 2, 4, 3), (1, 0, 2, 4, 3))
EXPECTED = (
    (
        "68ca0f3921a85ade44c41e2ce401b16c4ca923a50560e0801d281db5fe48b561",
        "16a3cd49445ed19dd346fcea5a6c0628fe6b2734ea4e83818ca6007dc6f93627",
        "212b57ca4300259d2fb56af77d6d2079b71f5c2e3d2df7caf520e3aa72b6d672",
        "419ef2575f919cd6479afa7f7157ea49c519524cc83b585902b516a444e59bff",
    ),
    (
        "a307f4cca3971b39d59cdfc17c1d803d1e5a532732208916a7f6b4da2b1f07ce",
        "0966378c94618f195e85d0c8e3561101a38b129799c7f468ae5cae45966b5d40",
        "7fd0572086fcc02dbeab79602b6d337daced7cd8c7d63ff5696df3bf9d77e4ae",
        "07218160a74cbf4ca09245c404550aee16fdf4a8a7757d38beea6c0e33dbb320",
    ),
)
OPS = """
c0e1a32 ldr r3, [r1]
c0e1a34 vldr s15, [pc, #0x1cc]
c0e1a38 str r3, [r0]
c0e1a3a vldr s0, [r1, #4]
c0e1a3e vmul.f32 s0, s0, s15
c0e1a42 mov sb, r1
c0e1a44 bl #0xc1b5f50
c0e1a48 ldr r0, [r7, #0x18]
c0e1a4a vstr s0, [r7, #0x14]
c0e1c3e ldrsh r3, [r1, #2]!
c0e1c42 vldr s14, [r4, #0x14]
c0e1c46 vmov s15, r3
c0e1c4a vcvt.f32.s32 s15, s15
c0e1c4e vmul.f32 s15, s15, s14
c0e1c52 ldr r3, [r4, #0x18]
c0e1c54 cmp r7, r1
c0e1c56 add r3, r2
c0e1c58 vstr s15, [r3]
c0e1c88 mov r2, r0
c0e1c8a ldr r3, [r4, #0x18]
c0e1c8c add.w r3, r3, r5, lsl #2
c0e1c90 vldr s15, [r3]
c0e1c94 vrinta.f32 s15, s15
c0e1c98 vcvt.s32.f32 s15, s15
c0e1c9c vmov r3, s15
c0e1ca0 ssat r3, #0x10, r3
c0e1ca4 adds r5, #1
c0e1ca6 cmp r6, r5
c0e1ca8 strh r3, [r2, #2]!
c0e1cac bgt #0xc0e1c8a
c0e1cb6 ldr r2, [r4, #0x18]
c0e1cb8 sdiv r3, r6, r1
c0e1cbc add.w r2, r2, sb, lsl #2
c0e1cc0 mov r0, r7
c0e1cc2 str r1, [sp]
c0e1cc4 mov r1, r2
c0e1cc6 bl #0xc1b64e0
c0e1cca ldr r1, [r4, #0x10]
c0e1ccc add.w sb, sb, #1
c0e1cd0 cmp sb, r1
c0e1cd2 add.w r7, r7, #0xc
c0e1cd6 blt #0xc0e1c70
35d460 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
35d464 sub sp, #0x1c
35d466 ldr r7, [sp, #0x40]
35d468 str r2, [sp]
35d46a cmp r7, #1
35d46c lsr.w r2, r3, #2
35d470 ldr.w fp, [r0]
35d474 str r2, [sp, #8]
35d476 and sl, r3, #3
35d47a ldrd r4, r5, [r0, #4]
35d5f6 mov r3, r2
35d5f8 add.w r0, r4, #0x10
35d5fc add.w r2, r5, #0x14
35d600 str.w sl, [sp, #0xc]
35d604 str.w fp, [sp, #4]
35d608 mov sl, r0
35d60a mov fp, r2
35d60c lsl.w ip, r7, #2
35d610 lsls r7, r7, #4
35d612 mul r3, r7, r3
35d616 ldr r4, [sp]
35d618 str r3, [sp, #0x10]
35d61a adds r3, r4, r3
35d61c str r3, [sp, #0x14]
35d61e ldr r0, [sp, #8]
35d620 vldr s7, [fp, #-0x14]
35d624 vldr s6, [fp, #-0x10]
35d628 vldr s5, [fp, #-0xc]
35d62c vldr s9, [fp, #-8]
35d630 vldr s8, [fp, #-4]
35d634 vldr s10, [sl, #-0x10]
35d638 vldr s11, [sl, #-0xc]
35d63c vldr s14, [sl, #-8]
35d640 vldr s15, [sl, #-4]
35d644 cmp r0, #0
35d646 beq.w #0x35d79a
35d64a mov r3, r1
35d64c ldr r2, [sp]
35d64e vmul.f32 s12, s8, s15
35d652 vfma.f32 s12, s5, s11
35d656 vfma.f32 s12, s6, s10
35d65a vldr s3, [r3]
35d65e vfma.f32 s12, s9, s14
35d662 vmul.f32 s13, s8, s14
35d666 vfma.f32 s12, s7, s3
35d66a vfma.f32 s13, s5, s10
35d66e vstr s12, [r2]
35d672 add.w lr, r3, ip
35d676 vldr s4, [lr]
35d67a vfma.f32 s13, s6, s3
35d67e vfma.f32 s13, s7, s4
35d682 vfma.f32 s13, s9, s12
35d686 add.w r6, r2, ip
35d68a vstr s13, [r6]
35d68e add.w r5, lr, ip
35d692 vldr s11, [r5]
35d696 vmul.f32 s15, s6, s4
35d69a vfma.f32 s15, s7, s11
35d69e vfma.f32 s15, s5, s3
35d6a2 vfma.f32 s15, s8, s12
35d6a6 vfma.f32 s15, s9, s13
35d6aa add.w r4, r6, ip
35d6ae vstr s15, [r4]
35d6b2 add.w sb, r5, ip
35d6b6 vldr s10, [sb]
35d6ba vmul.f32 s14, s6, s11
35d6be vfma.f32 s14, s7, s10
35d6c2 vfma.f32 s14, s5, s4
35d6c6 vfma.f32 s14, s8, s13
35d6ca vfma.f32 s14, s9, s15
35d6ce add.w r8, r4, ip
35d6d2 subs r0, #1
35d6d4 vstr s14, [r8]
35d6d8 add r3, r7
35d6da add r2, r7
35d6dc bne #0x35d64e
35d6de ldr r3, [sp, #0x10]
35d6e0 add r1, r3
35d6e2 ldr r3, [sp, #0x14]
35d6e4 ldr r0, [sp, #0xc]
35d6e6 cbz r0, #0x35d750
35d750 ldr r3, [sp, #4]
35d752 vstr s10, [sl, #-0x10]
35d756 subs r3, #1
35d758 vstr s11, [sl, #-0xc]
35d75c vstr s14, [sl, #-8]
35d760 vstr s15, [sl, #-4]
35d764 add.w fp, fp, #0x14
35d768 add.w sl, sl, #0x10
35d76c str r3, [sp, #4]
35d76e beq.w #0x35d5ec
35d772 ldr r1, [sp]
35d774 b #0x35d61e
2c2e72 mov r2, r3
2c2e74 bl #0x2c47d0
2c2e78 ldr r3, [sp, #0x40]
2c2e7a cmp r7, #0
2c2e7c sxth r2, r3
2c2e7e ble #0x2c2e6c
2c2e80 cmp r5, #0
2c2e82 mul r2, r5, r2
2c2ee6 add lr, r2
2c2ee8 cmp r7, lr
2c2eea add r3, r5
2c2eec bgt #0x2c2ea2
2c2eee b #0x2c2e6c
2c2ef0 add.w sl, r0, r6
2c2ef4 ldr r0, [sp, #4]
2c2ef6 add.w fp, lr, r5
2c2f02 ldrsh sl, [r0], #2
2c2f06 cmp r0, fp
2c2f08 strh sl, [ip, #2]!
2c2f0c bne #0x2c2f02
35d47e bne.w #0x35d5f6
2c2ea2 add.w sl, r4, r3, lsl #1
2c2ea6 add.w fp, r8, lr, lsl #1
2c2eb6 cmp.w sb, #9
2c2eba bls #0x2c2ef0
2c2efc mov r0, sl
2c2efe add.w fp, r6, fp, lsl #1
2c2f0e b #0x2c2ee6
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        base = XIP if a >= XIP else (UPPER if a >= 0x0035C000 else RAM2)
        p = a - base
        return next(md.disasm(image[p:p + 4], a, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        i = ins(int(anchor, 16))
        actual = f"{i.mnemonic} {i.op_str}" if i else "undecodable"
        need(actual == expected, f"0x{anchor}: {actual}, expected {expected}")
    verify_route(image)
    need(unpack_from("<3I", image, 0x016CBC) == (0, 0, 4), "mode-4 stored header")
    rows = tuple(unpack_from("<6I", image, 0x016CC8 + 24*j) for j in range(4))
    need(rows == ROWS, "all four stored sections")
    a = 0x0C0E1A34
    m = ins(a).operands[1]
    need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, "input scale literal")
    p = ((a + 4) & ~3) + m.mem.disp - XIP
    need(p == 0x0C9C04 and unpack_from("<I", image, p)[0] == 0x3D4CCCCD, "0.05 input scale")
    need(unpack_from("<I", image, 0x19DF5C)[0] == 0x0035EDF9, "known gain approximation veneer")
    const = unpack_from("<8f", image, 0x01C9E8)
    gain = header_scale(unpack_from("<f", image, 0x016CC0)[0], unpack_from("<f", image, p)[0], const)
    need(bits_of(gain) == 0x3F800000, "record's actual unity widening scale")
    coeff = [tuple(map(from_bits, (b0, b1, b2, a1 ^ 0x80000000, a2 ^ 0x80000000)))
             for _, a1, a2, b0, b1, b2 in rows]
    return (gain, coeff)


def signature(kind, items):
    data = tuple(items)
    return sha256(pack(f"<{len(data)}{kind}", *data)).hexdigest()


def zero_history():
    return [[(Q(0),)*4 for _ in range(4)] for _ in range(LANES)]


def input_block(start):
    return [16*((g*23 + lane*41) % 512 - 256) + (1500*(lane+1) if g % 113 == 0 else 0)
            for g in range(start, start + N) for lane in range(LANES)]


def process(src, gain, coeff, state, alternative=False):
    scratch = [f32(Q(s) * gain) for s in src]
    for lane in range(LANES):
        for section, row in enumerate(coeff):
            x1, x2, y1, y2 = state[lane][section]
            for group in range(N):
                i = group * LANES + lane
                x = scratch[i]
                terms = (x, x1, x2, y1, y2)
                first, *tail = PHASES[0 if alternative else group & 3]
                y = f32(row[first] * terms[first])
                for j in tail:
                    y = fma(row[j], terms[j], y)
                scratch[i] = y
                x1, x2, y1, y2 = x, x1, y, y1
            state[lane][section] = x1, x2, y1, y2
    return scratch


def compact(scratch):
    def sat16(x):
        signed = (-1 if x < 0 else 1) * int(abs(x) + Q(1, 2))
        return min(32767, max(-32768, signed))

    rounded = list(map(sat16, scratch))
    return [rounded[LANES*g + lane] for g in range(0, N, 2) for lane in range(LANES)]


def examples(gain, coeff):
    state = zero_history()
    outputs = []
    for k in range(2):
        src = input_block(k*N)
        scratch = process(src, gain, coeff, state)
        out = compact(scratch)
        need(len(out) * 2 == 1920, "one full compacted PCM block")
        sigs = (
            signature("h", src), signature("I", map(bits_of, scratch)), signature("h", out),
            signature("I", (bits_of(v) for lane in state for sec in lane for v in sec)),
        )
        need(sigs == EXPECTED[k], f"input + scratch + output + saved state for block {k}")
        outputs.append((scratch, out))
    need(outputs[0][1][:4] == [-64, -11, 42, 96] and outputs[1][1][:4] == [344, -228, 1361, 1898],
         "first output lane group in each block")

    reset = compact(process(input_block(N), gain, coeff, zero_history()))
    need(signature("h", reset) == "c644747bf6d6c50a0be99684f4cd7b660fbb4a1798c2b4a296d87e8d5a5232ad",
         "reset second-block PCM negative control")
    need(sum(a != b for a, b in zip(outputs[1][1], reset, strict=True)) == 289, "carry comparison")

    flat = process(input_block(0), gain, coeff, zero_history(), alternative=True)
    fib = outputs[0][0]
    need(signature("I", map(bits_of, flat)) == "24a6a011e3a126034c279680e8ce972f2d4de73800ed544d11c1c15dc37f9458",
         "single-order float negative control")
    need(sum(a != b for a, b in zip(fib, flat, strict=True)) == 1668, "float rounding difference count")
    need((bits_of(fib[4]), bits_of(flat[4])) == (0xC3C3B902, 0xC3C3B901), "one-ULP example")
    need(compact(flat) == outputs[0][1], "the alternative does not change this block's PCM checksum")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        examples(*verify(parser.parse_args().unpacked.read_bytes()))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print("Verified: three full-quartet FMA orders; two 480-to-240 synthetic PCM blocks and history checks.")


if __name__ == "__main__":
    main()
