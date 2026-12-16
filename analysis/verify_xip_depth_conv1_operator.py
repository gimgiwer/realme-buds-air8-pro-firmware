#!/usr/bin/env python3
"""Verify the compiled DEPTH_CONV1 setup, numeric handoff and signed MAC tail."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

XIP, CP = 0x0c018000, 0x00200b80 - 0x01dca8


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def examples():
    # Exact products keep these host examples independent of fma availability.
    def f32(x):
        return unpack("<f", pack("<f", x))[0]

    def scale(a, b):
        return f32(1.0 / (1 << (30-a-b)))

    def finish(products, factor, addend):
        return f32(f32(sum(products))*factor + addend)

    check(scale(10, 10) == 1/1024, "nominal scale")
    check(finish([2*6, -4*3, 3*4], scale(10, 10), 0.125) == 0.13671875, "MAC and addend")
    wide = 3*32767*32767
    check(wide > 0x7fffffff and finish([32767*32767]*3, scale(10, 10), 0) > 0,
          "signed accumulation wider than 32 bits")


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

    words(0x207320, 0x0201, 0x0c1099f5, 0x2c1ba680)
    words(0x242db8, 0x2c21f320)
    words(0x24252c, 0x2c21f300, 0x2c21f408, 0x2c21f37c, 0x2c21f438)
    words(0x0f1a88, 0x0c109aa1, 0x2c21f30c, 0x2c1ba630, 0x80000008, 0x2c1ba5e8, 0x2c1ba608)
    words(0x19d3ac, 0x00201d05)
    words(0x1f1c4, 0)
    words(0x1f1f0, 0x2001df60, 0x2001df10)
    check(data[0x20730c:0x207320] == b"op_depth_conv1_init\0", "constructor name")
    check(data[0x1a2680:0x1a268c] == b"DEPTH_CONV1\0", "descriptor name")

    ops(0x0c1099f6, "ldr r3, [r1, #0x20]; ldr r2, [pc, #0x8c]; ldrh r5, [r3, #2]; "
        "ldrh r3, [r3, #4]; add ip, r0, #0xc; sub sp, #0x2c; mov r4, r1; str r2, [r1, #0x44]; mul r5, r3, r5")
    ops(0x0c109a20, "movs r2, #0x10; lsls r1, r5, #2; add r0, sp, #0xc; bl #0xc106ba0; "
        "ldr r3, [r4, #0x18]; str r0, [r4, #0x28]; ldr r3, [r3]; ldrh r3, [r3, #0xc]; "
        "movs r2, #0; cmp r3, #0x200; str r2, [r4, #0x24]; bne #0xc109a70")
    ops(0x0c109a3c, "ldr r3, [r4, #0x1c]; ldrh r3, [r3, #0x14]; sub r1, r3, #0x100; "
        "cmp r1, #0x100; bhi #0xc109a7c")
    ops(0x0c109a4a, "ldrh r3, [r4, #0xe]; ldrh r5, [r4, #0x14]; cmp r3, #7; beq #0xc109a5c; "
        "cmp r5, #2; bne #0xc109a60; mov r0, r2; add sp, #0x2c; pop {r4, r5, pc}; cmp r5, #3; beq #0xc109a56")
    ops(0x0c109a62, "ldr r1, [pc, #0x28]; ldr r0, [pc, #0x28]; str r5, [sp]; "
        "bl #0xc1b54b0; ldr r0, [pc, #0x24]; b #0xc109a58")
    ops(0x0c109a72, "ldr r1, [pc, #0x18]; ldr r0, [pc, #0x20]; bl #0xc1b54b0; b #0xc109a6c")
    ops(0x0c109a7e, "ldr r1, [pc, #0xc]; ldr r0, [pc, #0x18]; bl #0xc1b54b0; b #0xc109a6c")
    ops(0x0c106bb6, "rsbs r0, r0, #0; ldr r1, [r2, #0xc]; ands r4, r0")
    ops(0x0c106bd0, "mov r2, ip; movs r1, #0; mov r0, r4; bl #0xc1b6530")

    ops(0x0c109aa2, "ldrd r6, r7, [r0, #0x18]; mov r4, r0; ldr r5, [r0, #0x20]; ldr r0, [r6]; "
        "ldrsh r3, [r7, #0x10]; ldrsh r2, [r0, #0x10]; ldr r1, [r7, #4]; rsb r2, r2, #0x1e; "
        "subs r2, r2, r3; movs r3, #1; lsls r3, r2; vmov s15, r3")
    ops(0x0c109ac4, "ldrd r3, r2, [r6, #4]; add r3, r2; ldrh r2, [r0, #0xc]; ldr r0, [r0, #4]; "
        "lsrs r2, r2, #8; mla r0, r2, r3, r0; vcvt.f32.u32 s15, s15")
    ops(0x0c109ad8, "ldrh r3, [r4, #0xe]; ldr r2, [r7, #0x24]; ldrh r7, [r7, #0x14]; "
        "vmov.f32 s14, #1.000000e+00; vdiv.f32 s0, s14, s15; sub sp, #0x44; cmp r3, #0; bne #0xc109b92")
    ops(0x0c109aec, "ldrh r3, [r4, #0x12]; subs r3, #1; add r3, r3, r3, lsl #2; add ip, r6, r3, lsl #2; "
        "ldr r3, [r6, r3, lsl #2]; ldrd ip, r6, [ip, #4]; add r6, ip; ldrh ip, [r3, #0xc]; "
        "ldr r3, [r3, #4]; lsr ip, ip, #8; mla r3, ip, r6, r3")
    ops(0x0c109b92, "ldr r3, [r4, #0x28]; b #0xc109b10")
    ops(0x0c109b10, "str r7, [sp, #0x14]; ldrh r6, [r5, #4]; str r6, [sp, #0x10]; "
        "ldrh r6, [r5, #2]; str r6, [sp, #0xc]; ldrh r6, [r5, #0xc]; str r6, [sp, #8]; "
        "ldrh r6, [r5]; ldrh r7, [r5, #0xa]; mul r6, r7, r6; str r6, [sp, #4]; "
        "ldrh r6, [r5, #8]; str r6, [sp]; bl #0xc1b53a0")
    ops(0x0c1b53a2, "ldr r0, [pc, #8]; mov ip, r0; pop {r0}; bx ip")
    ops(0x0c109b30, "ldrh r1, [r4, #0xe]; cbz r1, #0xc109b8c")
    ops(0x0c109b66, "ldr r3, [r4, #0x28]; str r3, [sp, #0x1c]; mul r0, r6, r0; "
        "ldrsh r3, [r5, #0x10]; ldr r7, [r4, #0x40]; str r0, [sp, #0x20]; cmp r1, #7; "
        "str r0, [sp, #0x2c]; strh r3, [sp, #0x32]; beq #0xc109b96; cmp r1, #9; beq #0xc109bbe")
    ops(0x0c109b84, "movs r2, #0; add r1, sp, #0x28; add r0, sp, #0x1c; blx r7; movs r0, #0")
    ops(0x0c109b96, "ldr r3, [r4, #0x1c]; strh r6, [sp, #0x34]; ldrh r1, [r3, #0x4c]; ldrh r2, [r3, #0x50]; "
        "ldr r3, [r3, #0x44]; str r3, [sp, #0x3c]; strh r1, [sp, #0x36]; strh r2, [sp, #0x38]")
    ops(0x0c109bb0, "add r1, sp, #0x28; add r2, sp, #0x34; add r0, sp, #0x1c; blx r7; movs r0, #0")
    ops(0x0c109bbe, "ldr r3, [r5, #0x1c]; ldrh r1, [r3]; strh r1, [sp, #0x34]; ldrh r3, [r3, #2]; "
        "strh r3, [sp, #0x36]; add r2, sp, #0x34; add r1, sp, #0x28; add r0, sp, #0x1c; blx r7; movs r0, #0")

    ops(0x00201d10, "ldrh r7, [sp, #0x194]; mov r5, r2; ldrd r2, r0, [sp, #0x18c]; movw ip, #0x10d; "
        "mov r6, r3; cmp r7, ip; mov r4, r1; str r6, [sp, #0xd8]; ldr r3, [sp, #0x180]; "
        "str r0, [sp, #0x98]; ldrd r1, r6, [sp, #0x184]; bne #0x2020b2")
    ops(0x00201d8a, "vldr s20, [pc, #0x310]")
    ops(0x00201ea6, "strd r5, r4, [sp, #0x88]; movs r3, #0; strd r2, r3, [sp, #0x28]; "
        "strd r2, r3, [sp, #0x30]; strd r2, r3, [sp, #0x18]; strd r2, r3, [sp, #0x20]")
    ops(0x00201eca, "smlalbb r4, r5, r6, r7; smlalbb r4, r5, r3, r2")
    for start, offset, reg in ((0x00201fc8, 0x20, 18), (0x00201fd4, 0x18, 19), (0x00201fe0, 0x30, 17)):
        ops(start, f"ldrd r0, r1, [sp, #{offset:#x}]; bl #0x2bc2d0; vmov s{reg}, r0")
    ops(0x00201fec, "ldrd r0, r1, [sp, #0x28]; bl #0x2bc2d0; ldrd r5, r4, [sp, #0x88]; vmov s11, r0")
    ops(0x00201ffc, "vldr s13, [r5, #4]; vldr s14, [r5, #8]; vldr s15, [r5, #0xc]; vldr s12, [r5]")
    ops(0x00202014, "vfma.f32 s13, s16, s19; adds r1, #1; str r1, [sp, #0x80]; vfma.f32 s12, s16, s18; "
        "add r4, r2; vfma.f32 s14, s16, s17; vfma.f32 s15, s16, s11; vstr s12, [r3]; "
        "vstr s13, [r3, #4]; vstr s14, [r3, #8]; vstr s15, [r3, #0xc]")
    ops(0x002020b2, "ldr r1, [pc, #0x14]; ldr r0, [pc, #0x14]; mov r2, r7; add sp, #0x144; "
        "vpop {d8, d9, d10}; pop {r4, r5, r6, r7, r8, sb, sl, fp, lr}; b #0x2b2a70")
    examples()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: DEPTH_CONV1 compiled setup, 0x010d numeric path, and 60 typed bytes")
