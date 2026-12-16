#!/usr/bin/env python3
"""Verify sensor-local rate expansion, PCM groups and filter state order."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from map_firmware import DIGEST

DATA = ((0x1F96A4, 0x1F96B6, "adjacent-window-selector-name"),)
OPS = """
5575dc strd r5, r8, [r0, #8]
5575e8 tbb [pc, r7]
5575f8 lsls r1, r6, #1
557608 bl #0x55745c
55760c movw r2, #0x1ead
557610 movs r1, #2
557612 movt r2, #0x4d
557616 b #0x55771a
55761c lsls r1, r6, #2
557630 movw r2, #0x1ead
557634 movs r1, #4
557636 movt r2, #0x4d
55763a b #0x55771a
55763c add.w r0, r6, r6, lsl #1
557644 lsls r1, r0, #1
557658 movw r2, #0x1ead
55765c movs r1, #6
55765e movt r2, #0x4d
557662 b #0x55771a
557688 add.w r1, r6, r6, lsl #1
5576a2 movw r2, #0x1ead
5576a6 movs r1, #3
5576a8 movt r2, #0x4d
5576ac b #0x55771a
55771a strd r1, r0, [r4, #0x10]
557720 str r2, [r4, #0x18]
557494 strd sl, r6, [r5, #0xc]
5574f4 bl #0x54aaac
4d2b48 ldrd r5, ip, [r0, #0x10]
4d2b4c ldrd lr, r4, [r0, #8]
4d2b50 ldr r6, [r0, #0x18]
4d2b52 str r5, [sp, #8]
4d2b54 mov r0, ip
4d2b56 strd lr, r4, [sp]
4d2b5a blx r6
4d1e48 adr r1, #0x4c
4d1e4c bl #0x543298
4d1e92 bl #0x543298
4d1eac push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
4d1eb2 str r2, [sp, #0x4c]
4d1eb4 ldrd r2, lr, [sp, #0x74]
4d1eb8 ldr.w ip, [sp, #0x7c]
4d1ebe str.w ip, [sp, #0x28]
4d1ec2 strd lr, r1, [sp, #0x44]
4d1ec6 beq.w #0x4d218c
4d1ecc beq.w #0x4d23d8
4d1ed6 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
4d1eda subs.w r7, r3, lr
4d1eea sxth r0, r1
4d1efc and r1, r1, #1
4d1f02 mul sl, r0, r7
4d1f06 mul r4, r0, lr
4d1f64 ldr r2, [sp, #0x2c]
4d1f70 sub.w sl, sl, r1
4d1f82 sub.w r4, r4, lr
4d1fa8 cmp r1, #0
4d1faa beq #0x4d1f64
4d1fd0 add.w sb, sb, #2
4d1ff6 ldrh.w ip, [r4, #8]
4d1ffe strh.w ip, [r3, #2]
4d20bc ldrh.w r1, [r7, r1, lsl #1]
4d20ca strh.w r1, [r7, r4, lsl #1]
4d2152 strh.w r1, [r7, r3, lsl #1]
4d26e4 mul r2, r1, r0
4d26f2 b.w #0x54ad34
4d218c subs.w r4, r3, lr
4d21aa bic r0, ip, #1
4d21ba mul sb, r4, ip
4d21cc mul r8, ip, r6
4d21d0 add.w r3, r7, sb, lsl #2
4d21fa lsl.w r8, r6, #3
4d2212 subs r4, r4, r1
4d2218 sub.w sb, sb, r1
4d2248 ldr.w ip, [sp, #0x28]
4d2250 lsls.w r1, ip, #0x1f
4d2254 beq #0x4d220c
4d227a add.w sl, sl, #2
4d2284 add fp, r8
4d2288 add ip, r8
4d2298 ldr r1, [r3, #0x10]!
4d229e str r1, [r6, #4]
4d22ba ldr.w r1, [r3, r1, lsl #2]
4d22c6 str.w r1, [r6, r3, lsl #2]
4d2300 ldr r1, [r3, #0x10]!
4d2306 str r1, [r6, #4]
4d2320 add.w r6, sb, r1
4d232a ldr.w r1, [r3, r1, lsl #2]
4d2334 str.w r1, [r7, r3, lsl #2]
4d2396 ldr.w r1, [r3, r1, lsl #2]
4d23a2 str.w r1, [r7, r3, lsl #2]
4d279c ldr r1, [sp, #0x4c]
4d279e mul r2, ip, r0
4d27aa b.w #0x54b0ec
4d23d8 subs.w sl, r3, lr
4d23fc bic r0, ip, #1
4d2412 mul r3, ip, lr
4d2416 mul sb, sl, ip
4d2468 sub.w sb, sb, r0
4d2472 sub.w sl, sl, lr
4d249c ldr.w ip, [sp, #0x28]
4d24d6 add.w ip, ip, #2
4d24f6 ldr r5, [r1, #0x10]
4d24fc str.w r5, [sl, #4]
4d2580 ldr r1, [r5, #0x10]!
4d2586 str r1, [r4, #4]
4d25ae ldr.w r1, [r0, r1, lsl #2]
4d25b8 str.w r1, [r0, r5, lsl #2]
4d27e6 ldr r1, [sp, #0x4c]
4d27e8 mul r2, ip, r0
4d27f4 b.w #0x54af34
54ad74 ldrsh r7, [r3, #8]!
54aece vcvta.s32.f32 s0, s0
54aed6 ssat r2, #0x10, r2
54af74 vldr s0, [r6]
54af7c vcvt.f32.s32 s0, s0
54b0c2 vcvta.s32.f32 s0, s0
54b0ca ssat r2, #0x18, r2
54b0f2 ldr r3, [r0, #0xc]
54b12c vldr s0, [sb, #0x14]
54b138 vmul.f32 s0, s2, s0
54b140 vstr s0, [r3, #0x10]
54b1b6 ldr.w r4, [sb, #0x10]
54b1ca adds r6, #4
54b1ce add.w r7, r7, #0xc
54b1da sdiv r3, r8, r4
54b1de mov r0, r7
54b1e0 mov r1, r6
54b1e2 mov r2, r6
54b1e4 str r4, [sp]
54b1e6 bl #0x541404
54140a ldr r7, [sp, #0x40]
54140e cmp r7, #1
541422 bne.w #0x54159a
5415b0 lsl.w ip, r7, #2
5415b4 lsls r7, r7, #4
5415d8 vldr s10, [sl, #-0x10]
5415dc vldr s11, [sl, #-0xc]
5415e0 vldr s14, [sl, #-8]
5415e4 vldr s15, [sl, #-4]
5415fe vldr s3, [r3]
541616 add.w lr, r3, ip
54161a vldr s4, [lr]
541626 vfma.f32 s13, s9, s12
5416f6 vstr s10, [sl, #-0x10]
5416fc vstr s11, [sl, #-0xc]
541700 vstr s14, [sl, #-8]
541704 vstr s15, [sl, #-4]
541708 add.w fp, fp, #0x14
54170c add.w sl, sl, #0x10
"""
LAYOUT = ((0x004C0000, 0x1E780C), (0x00540000, 0x1C8EA0))


def file_offset(va):
    base, start = next((base, start) for base, start in reversed(LAYOUT) if va >= base)
    return va - base + start


def expand_in_place(storage, n, c, f):
    for k in range(n-c, -1, -c):
        for j in range(f):
            for i in range(c):
                storage[k*f + j*c + i] = storage[k+i]


def filter_fixture(dst, c, previous):
    """Dyadic example section with b0=b1=1, b2=a1=a2=0, not a stored preset."""
    x_prev = list(previous)
    for lane in range(c):
        for i in range(lane, len(dst), c):
            x = dst[i]
            dst[i] = x + x_prev[lane]
            x_prev[lane] = x
    return tuple(x_prev)


def fixture():
    x = [10, -20, 30, -40]
    n, c = len(x), 2
    for f in (2, 3, 4, 6):
        dst = x + [None] * (n * (f - 1))
        expand_in_place(dst, n, c, f)
        assert dst == x[:2]*f + x[2:]*f
    f = 3
    dst = x + [None] * (n * (f - 1))
    expand_in_place(dst, n, c, f)
    assert filter_fixture(dst, c, (1, -2)) == (30, -40)
    assert dst == [11, -22, 20, -40, 20, -40, 40, -60, 60, -80, 60, -80]


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unexpected SHA-256 for unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    m = {}
    for line in OPS.strip().splitlines():
        v, expected = line.split(maxsplit=1)
        va = int(v, 16)
        ofs = file_offset(va)
        ins = next(md.disasm(image[ofs:ofs + 4], va, count=1))
        assert ins.mnemonic + " " + ins.op_str == expected, (v, ins.mnemonic, ins.op_str)
        m[va] = ins.op_str
    for lower, upper in ((0x55760C, 0x557612), (0x5576A2, 0x5576A8),
                         (0x557630, 0x557636), (0x557658, 0x55765E)):
        ptr = int(m[lower].split("#")[1], 0) | (int(m[upper].split("#")[1], 0) << 16)
        assert ptr == 0x004D1EAD and ptr & ~1 == 0x004D1EAC
    adr = 0x004D1E48
    va = ((adr + 4) & ~3) + int(m[adr].split("#")[1], 0)
    a, b, _ = DATA[0]
    assert file_offset(va) == a and image[a:b] == b"get_conj_win_half\0"
    fixture()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError, AssertionError, StopIteration) as error:
        parser.exit(1, f"sensor rate expansion verification failed: {error}\n")
    print("ok: linked expansion callback, 16/24/32 groups and forward lane histories")


if __name__ == "__main__":
    main()
