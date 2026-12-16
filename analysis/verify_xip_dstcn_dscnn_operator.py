#!/usr/bin/env python3
"""Verify the compiled DSTCN_DSCNN staged voice-DSP data flow."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

XIP, CP = 0x0c018000, 0x00200b80 - 0x01dca8


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def examples():
    # Nominal exactly representable arithmetic, not device coefficients.
    def pack_s16(y, slope, factor):
        z = (y*slope if y < 0 else y)*factor
        return int(z + (0.5 if z > 0 else -0.5))

    def last_row(pre, hin, hout, left, slope, factor):
        row = [a+b for a,b in zip(pre, left, strict=True)] if hin == hout else pre
        return [pack_s16(y, s, factor) for y,s in zip(row, slope, strict=True)]

    check(12*max(4, 8, 12) == 144 and 4*8 == 32, "allocation versus secondary base")
    check(1/(1 << (30-10-10)) == 1/1024, "channel-stage scale")
    check([1/(1 << (main-10-10)) for main in (22, 30)] == [1/4, 1/1024], "two FC scale bases")
    check(pack_s16(-1.25, 0.5, 2) == -1 and pack_s16(0.75, 0.25, 2) == 2, "negative-only slope")
    v, x, s = [-0.75, 0.5], [1.0, -2.0], [0.5, 0.25]
    check(last_row(v, 2, 2, x, s, 2) == [1, -1], "residual before slope")
    check(last_row(v, 4, 2, x, s, 2) == [-1, 1], "unequal widths use FC2 alone")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def phys(addr):
        return addr-XIP if addr >= XIP else addr-CP

    def ops(site, seq):
        want = seq.split("; ")
        p = phys(site)
        block = cs.disasm_lite(data[p:p+4*len(want)], site, count=len(want))
        got = [f"{m.removesuffix('.w')} {q}" for _, _, m, q in block]
        check(got == want, f"{site:#x} {got}")

    def words(off, *expected):
        check(unpack_from(f"<{len(expected)}I", data, off) == expected, f"words at {off:#x}")

    words(0x207340, 0x0203, 0x0c109bdd, 0x2c1ba6dc)
    words(0x242df4, 0x2c21f340)
    words(0x24252c, 0x2c21f300, 0x2c21f408, 0x2c21f37c, 0x2c21f438)
    words(0x0f1c54, 0x0c109c69, 0x2c21f32c, 0x2c1ba6b4, 0x2c1ba68c, 0x80000008)
    words(0x19e17c, 0x002020d1)
    words(0x19e55c, 0x00201b45)
    words(0x19d89c, 0x00200ecd)
    words(0x19dcfc, 0x00202915)
    words(0x19da4c, 0x00201c61)
    words(0x19d61c, 0x00202601)
    words(0x1f348, 0)
    for a,z,s in (
        (0x1a268c, 0x1a26b2, b"ENN: %s.%s error: input dtype error!\n\0"),
        (0x1a26b4, 0x1a26dc, b"%s.%s error: temp memory alloc failed!\n\0"),
        (0x20732c, 0x207340, b"op_dstcn_dscnn_init\0"),
    ):
        check(data[a:z] == s, f"string {a:#x}")

    ops(0x0c109bde, "ldr r2, [r1, #0x20]; ldr r3, [pc, #0x70]; sub sp, #0x24; "
        "mov r5, r1; str r3, [r1, #0x44]; ldrh r3, [r2]; ldrh r1, [r2, #2]; ldrh r2, [r2, #8]; "
        "cmp r3, r1; it lo; movlo r3, r1; cmp r3, r2; it lt; movlt r3, r2; "
        "add ip, r0, #0xc; add r4, r3, r3, lsl #1")
    ops(0x0c109c16, "movs r2, #0x10; lsls r1, r4, #2; add r0, sp, #4; bl #0xc106ba0; "
        "ldr r3, [r5, #0x18]; str r0, [r5, #0x28]")
    ops(0x0c109c38, "ldr r1, [pc, #0x1c]; ldr r0, [pc, #0x20]; bl #0xc1b54b0; "
        "ldr r0, [sp, #0x1c]; add sp, #0x24; pop {r4, r5, pc}")
    ops(0x0c109c48, "ldr r1, [pc, #0xc]; ldr r0, [pc, #0x14]; bl #0xc1b54b0; ldr r0, [pc, #0x10]; b #0xc109c32")

    ops(0x0c109c6c, "ldr r4, [r0, #0x20]; ldrh r2, [r0, #0x12]; ldrh r5, [r4, #2]; ldr r7, [r0, #0x28]; "
        "vpush {d8}; sub sp, #0x4c; lsls r3, r5, #2; str r3, [sp, #0x44]; subs r2, #1; "
        "ldrd r1, r3, [r0, #0x18]")
    ops(0x0c109cb0, "lsr ip, ip, #8; mla r1, ip, r1, lr; str r1, [sp, #0x24]")
    ops(0x0c109cca, "lsr ip, ip, #8; mla r2, ip, r2, r1; str r2, [sp, #0x40]")
    ops(0x0c109cf2, "ldrh sl, [r3, #0x4c]; ldrsh ip, [r3, #0xb0]; str r2, [sp, #0x28]; "
        "ldr r2, [r3, #0xe4]; str r2, [sp, #0x2c]; rsb r3, fp, #0x1e; sub r3, r3, lr; "
        "mov lr, #1; lsl r3, lr, r3")
    ops(0x0c109d2a, "cmp sl, #0x100; vdiv.f32 s0, s14, s15; add r5, r7, r5, lsl #2; "
        "beq #0xc109e0e; rsb r3, sb, #0x1e; subs r0, r3, r0; lsl r0, lr, r0; "
        "sub r3, r3, ip; lsl r3, lr, r3")
    ops(0x0c109e0e, "rsb r3, sb, #0x16; subs r0, r3, r0; lsl r0, lr, r0; vmov s15, r0; "
        "sub r3, r3, ip; lsl lr, lr, r3")
    ops(0x0c109d62, "ldr r3, [sp, #0x18]; str r3, [sp, #8]; ldr r3, [sp, #0x1c]; str r3, [sp, #4]; "
        "ldr r3, [sp, #0x20]; ldr r0, [sp, #0x24]; str r3, [sp]; mov r2, r8; mov r3, r7; bl #0xc1b6170")
    ops(0x0c109d78, "mov r8, #1; rsb r3, sb, #0xf; lsl r3, r8, r3; vmov s0, r3; ldrh r2, [r4]; "
        "vcvt.f32.s32 s0, s0; mov r1, r5; mov r0, r7; bl #0xc1b6550")
    ops(0x0c109d98, "ldrh r6, [r3, #0x54]; str r8, [sp, #8]; strd r6, sl, [sp, #0xc]; "
        "ldrh r3, [r4, #8]; str r3, [sp, #4]; ldrh r3, [r4]; str r3, [sp]; "
        "ldrd r2, r1, [sp, #0x38]; vmov.f32 s0, s17; mov r3, r7; mov r0, r5; bl #0xc1b5890")
    ops(0x0c109dbc, "ldrh r3, [r4, #8]; ldr r2, [sp, #0x34]; str sb, [sp]; mov r1, r5; mov r0, r7; bl #0xc1b5cf0")
    ops(0x0c109dcc, "strd r6, sl, [sp, #0xc]; str r8, [sp, #8]; ldrh r3, [r4, #2]; str r3, [sp, #4]; "
        "ldrh r3, [r4, #8]; ldr r2, [sp, #0x28]; str r3, [sp]; ldr r1, [sp, #0x30]; "
        "mov r3, r7; vmov.f32 s0, s16; mov r0, r5; bl #0xc1b5890")
    ops(0x0c109dec, "ldrh r3, [r4, #2]; ldrh r2, [r4]; cmp r2, r3; beq #0xc109e3a; mov r0, r7; "
        "ldr r2, [sp, #0x2c]; ldr r1, [sp, #0x40]; str sb, [sp]; bl #0xc1b5cf0")
    ops(0x0c109e3a, "rsb r3, fp, #0xf; lsl r3, r8, r3; vmov s0, r3; vcvt.f32.s32 s0, s0; "
        "vmov.f32 s15, #1.000000e+00; vdiv.f32 s0, s15, s0")
    ops(0x0c109e52, "ldr r3, [sp, #0x1c]; ldr r6, [sp, #0x44]; subs r0, r3, #1; ldr r3, [sp, #0x18]; "
        "mul r0, r3, r0; ldr r3, [sp, #0x20]; mul r0, r3, r0; ldr r3, [sp, #0x24]; add r6, r5; "
        "add r0, r3, r0, lsl #1; mov r1, r5; bl #0xc1b5a40")
    ops(0x0c109e72, "ldrh r3, [r4, #2]; mov r1, r7; mov r0, r5; mov r2, r6; bl #0xc1b5610")
    ops(0x0c109e7e, "ldrh r3, [r4, #2]; ldr r2, [sp, #0x2c]; ldr r1, [sp, #0x40]; str sb, [sp]; "
        "mov r0, r6; bl #0xc1b5cf0; movs r0, #0")

    ops(0x0c1b6172, "ldr r0, [pc, #8]; mov ip, r0; pop {r0}; bx ip")
    ops(0x0c1b5cf2, "ldr r0, [pc, #8]; mov ip, r0; pop {r0}; bx ip")
    ops(0x002020da, "ldr r4, [sp, #0x60]; str r1, [sp, #4]; ldr r1, [sp, #0x68]; cmp r4, #0; "
        "mul r5, r4, r1; ble #0x202202")
    ops(0x0020213e, "ldrh lr, [r3]; ldrh r2, [r1, #-0x8]; smlalbb r8, sb, lr, r2; "
        "ldrh lr, [r3, #2]; ldrh r2, [r1, #-0x6]; smlalbb sl, fp, lr, r2")
    ops(0x00202162, "ldr r2, [sp]; ldrh lr, [r3, #6]; adds r0, #1; add r3, r2; "
        "ldrh r2, [r1, #-0x2]; cmp ip, r0; smlalbb r4, r5, lr, r2; add r1, r1, #8; bne #0x20213e")
    for pc in (0x0020218c, 0x00202198, 0x002021a4, 0x002021b2):
        ops(pc, "bl #0x2bc2d0")
    ops(0x002021d2, "vfma.f32 s13, s16, s19")
    ops(0x002021f0, "vfma.f32 s15, s16, s11; vstr s12, [r1, #-0x10]; vstr s14, [r1, #-8]; "
        "vstr s15, [r1, #-4]; bne #0x202118")
    ops(0x00202102, "vldr s20, [pc, #0x11c]")
    ops(0x00202916, "ldr r4, [sp, #8]; mov ip, #1; rsb lr, r4, #0xf; cmp r3, #0; lsl ip, ip, lr; ble #0x202976")
    ops(0x00202938, "vldmia r0!, {s15}; vcmpe.f32 s15, #0; vmrs apsr_nzcv, fpscr; itt mi; "
        "vldrmi s12, [r2]; vmulmi.f32 s15, s15, s12; adds r2, #4; vmul.f32 s15, s15, s14")
    ops(0x00202954, "vcmpe.f32 s15, #0; vmrs apsr_nzcv, fpscr; ite gt; vaddgt.f32 s15, s15, s13; "
        "vsuble.f32 s15, s15, s13; vcvt.s32.f32 s15, s15; vmov r4, s15; strh r4, [r1], #2; "
        "cmp r1, r3; bne #0x202938; pop {r4, pc}")
    examples()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: DSTCN_DSCNN staged DSP, optional equal-width add and 130 typed bytes")
