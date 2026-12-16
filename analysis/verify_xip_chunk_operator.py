#!/usr/bin/env python3
"""Verify the compiled CHUNK descriptor and nominal signed-16 layout."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

XIP, FLASH = 0x0c018000, 0x2c018000
RAM1 = 0x002b0200 - 0x0020b0


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def examples():
    def layout(src, k, shift_in, shift_out, channels, rows):
        assert len(shift_out) == k and len(src) == channels*rows
        q = (channels+k-1)//k
        r = channels-(q-1)*k
        cursor, dest = 0, []
        for j, out_shift in enumerate(shift_out):
            width = max(1, q if j < r else q-1)
            shift = out_shift-shift_in
            out = []
            for row in range(rows):
                for i in range(width):
                    x = src[row*channels+cursor+i]
                    y = x >> shift if shift > 0 else x << -shift
                    out.append(((y+0x8000) & 0xffff)-0x8000)
            cursor += width
            dest.append(out)
        return dest

    check(layout(list(range(10)), 3, 0, [0]*3, 5, 2) ==
          [[0, 1, 5, 6], [2, 3, 7, 8], [4, 9]], "uneven split and row order")
    check(layout(list(range(6)), 3, 0, [0]*3, 6, 1) == [[0, 1], [2, 3], [4, 5]], "exact split")
    src = [-9, -8, -1, 2, 7, -4, 16384, -20000, 11, 12, 13, 14, 15, 16, -16385, 20000]
    check(layout(src, 3, 6, [8, 6, 4], 8, 2) ==
          [[-3, -2, -1, 2, 3, 3], [2, 7, -4, 14, 15, 16], [0, -14464, -4, 14464]],
          "right arithmetic shift, identity and wrapped halfwords")
    check(layout(list(range(6)), 3, 4, [4]*3, 3, 2) ==
          [[0, 3], [1, 4], [2, 5]], "unit-width case")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

    def phys(addr):
        return addr-XIP if addr >= XIP else addr-RAM1

    def ops(site, seq):
        want = seq.split("; ")
        p = phys(site)
        block = cs.disasm_lite(data[p:p+4*len(want)], site, count=len(want))
        got = [f"{m.removesuffix('.w')} {q}" for _, _, m, q in block]
        check(got == want, f"{site:#x} {got}")

    def words(off, *expected):
        check(unpack_from(f"<{len(expected)}I", data, off) == expected, f"words at {off:#x}")

    chunk = 0x207288
    words(chunk, 0x0102, 0x0c109649, 0x2c1ba39c)
    words(0x242de0, FLASH+chunk)
    words(0x24252c, 0x2c21f300, 0x2c21f408, 0x2c21f37c, 0x2c21f438)
    words(0x0f1688, 0x0c109511, 0x2c1ba370, 0x80000008, 0x2c1ba344)
    words(0x19d4bc, 0x002b2a71)
    for start, end, value in (
        (0x1a2344, 0x1a236f, b"chunk layer input data type is not int16!\n\0"),
        (0x1a2370, 0x1a239c, b"chunk layer output data type is not int16!\n\0"),
        (0x1a239c, 0x1a23a2, b"CHUNK\0"),
    ):
        check(data[start:end] == value, f"string {start:#x}")

    ops(0x0c109648, "ldr r2, [r1, #0x18]; push {r3, lr}; ldr r3, [pc, #0x38]; str r3, [r1, #0x44]; "
        "ldr r3, [r2]; ldrh r3, [r3, #0xc]; cmp r3, #0x200; bne #0xc10967e")
    ops(0x0c10965a, "ldrh r3, [r1, #0x12]; subs r3, #1; add r3, r3, r3, lsl #2; "
        "ldr r3, [r2, r3, lsl #2]; ldrh r3, [r3, #0xc]; cmp r3, #0x200; it eq; "
        "moveq r0, #0; bne #0xc109674; pop {r3, pc}")
    ops(0x0c109674, "ldr r0, [pc, #0x14]; bl #0xc1b54b0; ldr r0, [pc, #0x14]; "
        "pop {r3, pc}; ldr r0, [pc, #0x14]; bl #0xc1b54b0; b #0xc10967a; nop ")
    ops(0x0c1b54b2, "ldr r0, [pc, #8]; mov ip, r0; pop {r0}; bx ip")
    ops(0x002b2a9c, "pop {r4, r5, lr}; add sp, #0x10; bx lr")

    ops(0x0c109514, "ldr r2, [r0, #0x18]; ldr ip, [r0, #0x20]; ldr r6, [r2]; "
        "ldrh r5, [ip]; ldrh r1, [ip, #4]; ldr r4, [r6, #4]; ldrh fp, [ip, #2]")
    ops(0x0c10952c, "str r0, [sp, #0x14]; ldrd r3, r0, [r2, #4]; add r3, r0; ldrh r0, [r6, #0xc]; "
        "ldrsh r6, [r6, #0x10]; str r6, [sp, #4]; lsrs r0, r0, #8; mul lr, r0, r3")
    ops(0x0c109542, "adds r3, r1, r5; subs r3, #1; sdiv r3, r3, r5; str r3, [sp, #0xc]; subs r3, #1; "
        "str r3, [sp, #8]; mls r3, r3, r5, r1; str r3, [sp, #0x10]; cmp r5, #0; beq #0xc1095fa")
    ops(0x0c109560, "ldr r1, [sp, #0x14]; ldr r4, [sp, #0x10]; ldrh r1, [r1, #0x12]; "
        "subs r1, r1, r5; add r1, r3; add r1, r1, r1, lsl #2; add r0, r2, r1, lsl #2; "
        "ldr r6, [r2, r1, lsl #2]; ldrd r1, r0, [r0, #4]; add r1, r0; ldrh r0, [r6, #0xc]; "
        "ldr r7, [r6, #4]; lsrs r0, r0, #8; mul sb, r0, r1; ldrsh r0, [r6, #0x10]")
    ops(0x0c10958a, "ldrd r6, r1, [sp, #8]; cmp r4, r3; it gt; movgt r6, r1; ldr r1, [sp, #4]; "
        "cmp r6, #1; mov r8, r6; it lt; movlt r8, #1; subs r6, r0, r1; cmp fp, #0; "
        "beq #0xc109640; cmp r6, #0; add sb, r7; ble #0xc109602")
    for start, shift, branch in ((0x0c1095bc, "asr", 0x0c1095c2), (0x0c109612, "lsl", 0x0c109618)):
        step = "mov r2, sl; add r1, sb, r7, lsl #1; ldrh r3, [ip, #4]; mla r3, r5, r3, r2; "
        step += "add r3, r4, r3, lsl #1; adds r2, #1; ldrsh r3, [r3, lr]; cmp r0, r2; "
        ops(start, step + f"{shift} r3, r3, r6; strh r3, [r1], #2; bne #{branch:#x}")
        ops(start+0x24, f"adds r5, #1; cmp fp, r5; add r7, r8; bne #{start:#x}")
    ops(0x0c10960a, "subs r6, r1, r0")
    ops(0x0c1095e8, "ldrd r3, r2, [sp, #0x18]; ldrh r5, [ip]; str r4, [sp]; "
        "adds r3, #1; cmp r5, r3; mov sl, r0; bgt #0xc109560")
    ops(0x0c1095fa, "movs r0, #0; add sp, #0x24; pop {r4, r5, r6, r7, r8, sb, sl, fp, pc}")
    ops(0x0c109640, "add r0, r8, sl; b #0xc1095f2; nop ")

    for a,z in ((0x0c109510, 0x0c109646), (0x0c109648, 0x0c109686)):
        instructions = list(cs.disasm_lite(data[phys(a):phys(z)], a))
        check(sum(n for _, n, _, _ in instructions) == z-a, "exact instruction extent")
        calls = [(adr, arg) for adr, _, m, arg in instructions if m in ("bl", "blx")]
        expect = [] if a == 0x0c109510 else [(0x0c109676, "#0xc1b54b0"), (0x0c109680, "#0xc1b54b0")]
        check(calls == expect, f"calls at {a:#x}")
    examples()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("OK: compiled CHUNK entry, type check, ordered packed chunks and 121 typed bytes")
