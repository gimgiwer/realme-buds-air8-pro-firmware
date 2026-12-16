#!/usr/bin/env python3
"""Read-only static check of local voice dtype_cvt callbacks and nominal arithmetic."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
ANNOTATIONS = (
    (0x0EDA40, 0x0EDA60, "xip-voice-format-constructor-literals"),
    (0x0EDB00, 0x0EDB04, "xip-voice-format-pair-normalization-literal"),
    (0x0EDB40, 0x0EDB44, "xip-voice-format-pair-float-scale-literal"),
    (0x0EDBA4, 0x0EDBA8, "xip-voice-format-pair-quantization-literal"),
    (0x19D73C, 0x19D740, "xip-voice-format-headroom-veneer-literal"),
    (0x206B4C, 0x206B58, "xip-voice-format-method-table"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def signed_low_half(n):
    return unpack("<h", pack("<H", n & 0xFFFF))[0]


def headroom(samples):
    peak = max(min(abs(x), 32767) for x in samples)
    return 0 if not peak else max(0, 15 - peak.bit_length())


def synthetic_checks():
    mono = f32(8192 * f32(1 / (1 << (1 + 15))))
    pair_scale_neg = f32(f32((1 << 1) * 2) * 2**-15)
    pair_scale_pos = f32(f32(f32(1 / (1 << 1)) * 2) * 2**-15)
    pair_neg = tuple(f32(x * pair_scale_neg) for x in (8192, -12288))
    pair_pos = tuple(f32(x * pair_scale_pos) for x in (8192, -12288))
    pair_narrow = tuple(signed_low_half(int(f32(x * f32(32768 / 2)))) for x in (0.25, -0.5))
    mono_narrow = tuple(signed_low_half(int(f32(x + (0.5 if x > 0 else -0.5)))) for x in (2.5, -2.5))
    pair_float = tuple(f32(x * 32768) for x in (0.25, -0.5))
    need(mono == 0.125 and pair_neg == (1.0, -1.5) and pair_pos == (0.25, -0.375),
         "nominal signed-exponent widening")
    need(pair_narrow == (4096, -8192) and mono_narrow == (3, -3), "pair and mono narrowing")
    need(pair_float == (8192, -16384), "equal two-float pair scales rather than copies")
    need((headroom(pair_narrow), headroom(mono_narrow)) == (1, 13), "nominal output headroom")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(a):
        if 0x002B0200 <= a < 0x002B96F8:
            return 0x0020B0 + a - 0x002B0200
        return a - XIP

    def ins(a, exact):
        p = off(a)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    def literal(a, exact, file_p, raw):
        m = ins(a, exact).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        p = off(((a + 4) & ~3) + m.mem.disp)
        need(p == file_p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: word at {file_p:#x}")

    need(unpack_from("<III", image, 0x206B4C) == (0x0C105975, 0x0C105915, 0x0C105971),
         "dtype_cvt ctor, process and configure entries")
    need(image[0x1A922E:0x1A9238] == b"dtype_cvt\0", "constructor name")

    instructions = """
c105918 ldrd r3, r7, [r0, #4]
c10591c ldrh.w r3, [r3, #0x4e]
c105928 vcvt.f32.u32 s16, s16
c105930 add.w r8, r1, r7, lsl #2
c105944 ldr r3, [r5, #0xc]
c105946 ldr.w r2, [r6, r4, lsl #2]
c10594a ldr r1, [r8], #4
c10594e ldr.w r3, [r3, r4, lsl #2]
c105952 add.w r0, r2, #8
c105956 adds r1, #8
c10595a ldr r2, [r2, #0xc]
c10595c vmov.f32 s0, s16
c105960 blx r3
c105970 movs r0, #0
c105972 bx lr
c105978 ldrh r2, [r1, #0x12]
c10597a ldrh r3, [r1, #0x14]
c10597c cmp r2, r3
c105984 bne #0xc105a2e
c1059a0 str r1, [r0, #8]
c1059a4 str r3, [r0]
c1059a6 lsls r1, r1, #2
c1059b6 str r0, [r4, #0xc]
c1059b8 mov.w r8, #0xa
c1059bc mul r7, r8, lr
c1059c2 movw ip, #0x804
c1059c6 movw sb, #0x402
c1059ca movw sl, #0x403
c1059dc mla r2, r8, r1, r3
c1059e0 add r3, r7
c1059e2 ldrh r2, [r2, #6]
c1059e4 ldrh r3, [r3, #6]
c1059e6 cmp r2, ip
c1059e8 bne #0xc1059fa
c1059ea cmp r3, ip
c1059ec bne #0xc105a06
c1059f0 str r3, [r0], #4
c1059fa cmp r2, sb
c1059fc bne #0xc105a0e
c1059fe cmp r3, ip
c105a00 bne #0xc105a26
c105a04 b #0xc1059f0
c105a06 cmp r3, sb
c105a08 bne #0xc105a2a
c105a0c b #0xc1059f0
c105a0e cmp r2, sl
c105a10 bne #0xc105a1c
c105a12 cmp.w r3, #0x200
c105a16 bne #0xc105a26
c105a1a b #0xc1059f0
c105a1c cmp.w r2, #0x200
c105a20 bne #0xc105a26
c105a22 cmp r3, sl
c105a24 beq #0xc105a38
c105a26 cmp r2, r3
c105a28 beq #0xc105a3c
c105a3a b #0xc1059f0
c105a3c mov r3, r6
c105a3e b #0xc1059f0
c105a64 b.w #0xc106d7c
c105a78 ldrsh.w ip, [r0, #0xa]
c105a7c ldr r3, [r0]
c105a7e ldr r1, [r1]
c105a84 blt #0xc105ae0
c105a88 lsl.w r0, r0, ip
c105a90 vcvt.f32.s32 s15, s15
c105a98 vdiv.f32 s13, s14, s15
c105aa0 vmul.f32 s13, s13, s0
c105aa4 vmul.f32 s13, s13, s15
c105aa8 add.w r2, r3, r2, lsl #2
c105aac ldrsh.w r0, [r3]
c105ab4 ldrsh.w r0, [r3, #2]
c105ac4 vmul.f32 s14, s14, s13
c105ac8 vmul.f32 s15, s15, s13
c105ad0 vstr s14, [r1]
c105ad4 vstr s15, [r1, #4]
c105ae0 rsb.w ip, ip, #0
c105ae6 lsl.w r0, r0, ip
c105aee vcvt.f32.s32 s13, s13
c105af6 vmul.f32 s13, s13, s0
c105afa vmul.f32 s13, s13, s15
c105afe b #0xc105aa8
c105b10 ldr r3, [r0]
c105b12 ldr r1, [r1]
c105b18 add.w r2, r3, r2, lsl #3
c105b20 vmul.f32 s15, s15, s14
c105b26 vstr s15, [r1]
c105b2e vmul.f32 s15, s15, s14
c105b38 vstr s15, [r1, #-4]
c105b5a ldr r0, [r5]
c105b5c ldr r4, [r3]
c105b5e vdiv.f32 s13, s15, s0
c105b74 vmul.f32 s14, s13, s14
c105b78 vmul.f32 s15, s13, s15
c105b7c vcvt.s32.f32 s14, s14
c105b80 vcvt.s32.f32 s15, s15
c105b88 strh ip, [r3, #-0x4]
c105b90 strh ip, [r3, #-0x2]
c105b98 lsls r1, r2, #1
c105b9a bl #0xc1b5730
c105b9e strh r0, [r5, #0xa]
c105bba ldr r0, [r4]
c105bbc ldr r3, [r3]
c105bc2 vmov.f32 s14, #5.000000e-01
c105bce vcmpe.f32 s15, #0
c105bd2 vmrs apsr_nzcv, fpscr
c105be2 vcvt.s32.f32 s15, s15
c105bea strh lr, [ip, #2]!
c105bf0 mov r1, r2
c105bf2 bl #0xc1b5730
c105bf6 strh r0, [r4, #0xa]
c105c08 ldrsh.w ip, [r0, #0xa]
c105c0e add.w ip, ip, #0xf
c105c12 lsl.w r3, r3, ip
c105c22 vdiv.f32 s14, s13, s15
c105c26 ldr r3, [r0]
c105c28 ldr r0, [r1]
c105c32 ldrsh ip, [r3, #2]!
c105c40 vmul.f32 s15, s15, s14
c105c44 vstmia r0!, {s15}
c105c4a movs r3, #0
c105c4c strh r3, [r1, #0xa]
c106d92 ldr r0, [r0]
c106d94 ldr r1, [r5]
c106da0 bl #0xc1b6510
c106da4 ldrsh.w r3, [r5, #0xa]
c106da8 strh r3, [r4, #0xa]
c1b5734 mov ip, r0
c1b5738 bx ip
c1b6514 mov ip, r0
c1b6518 bx ip
2b3014 b.w #0x2b0298
"""
    for line in instructions.strip().splitlines():
        a, op = line.split(" ", 1)
        ins(int(a, 16), op)
    p = off(0x0C105BD6)
    bias = tuple(f"{op.mnemonic} {op.op_str}" for op in md.disasm(image[p:p + 10], 0x0C105BD6, count=3))
    need(bias == ("ite gt", "vaddgt.f32 s15, s15, s14", "vsuble.f32 s15, s15, s14"), "mono bias order")

    for a, op, p, raw in (
        (0x0C105986, "ldr r2, [pc, #0xb8]", 0x0EDA40, 0x2C1C122E),
        (0x0C10599C, "ldr r3, [pc, #0xa4]", 0x0EDA44, 0x2C21EB4C),
        (0x0C1059B4, "ldr r6, [pc, #0x90]", 0x0EDA48, 0x0C105A61),
        (0x0C1059EE, "ldr r3, [pc, #0x5c]", 0x0EDA4C, 0x0C105B05),
        (0x0C105A02, "ldr r3, [pc, #0x4c]", 0x0EDA50, 0x0C105A6D),
        (0x0C105A0A, "ldr r3, [pc, #0x48]", 0x0EDA54, 0x0C105B45),
        (0x0C105A18, "ldr r3, [pc, #0x3c]", 0x0EDA58, 0x0C105BA9),
        (0x0C105A38, "ldr r3, [pc, #0x20]", 0x0EDA5C, 0x0C105BFD),
        (0x0C105A9C, "vldr s15, [pc, #0x60]", 0x0EDB00, 0x38000000),
        (0x0C105AF2, "vldr s15, [pc, #0xc]", 0x0EDB00, 0x38000000),
        (0x0C105B14, "vldr s14, [pc, #0x28]", 0x0EDB40, 0x47000000),
        (0x0C105B56, "vldr s15, [pc, #0x4c]", 0x0EDBA4, 0x47000000),
        (0x0C1B5732, "ldr r0, [pc, #8]", 0x19D73C, 0x00207F39),
        (0x0C1B6512, "ldr r0, [pc, #8]", 0x19E51C, 0x002B3015),
    ):
        literal(a, op, p, raw)
    synthetic_checks()


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Voice dtype_cvt: checked installed callbacks, nominal scale/rounding and metadata")
