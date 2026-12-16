#!/usr/bin/env python3
"""Verify the stored Main/Sensor IIR resampler record mirrors."""

from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from math import log10, pi
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
VIEW = 0x0C018000
SENSOR_VIEW = 0x00540000 - 0x1C8EA0
ROWS = (
    (2, 4, 0x016CBC, 0x1FB748, 0x200C5234, 0x202E151C, -28.752199769),
    (3, 5, 0x016EA8, 0x1FB934, 0x200C5420, 0x202E1708, -70.049305467),
    (4, 5, 0x017094, 0x1FBB20, 0x200C560C, 0x202E18F4, -74.259293226),
    (6, 5, 0x017280, 0x1FBD0C, 0x200C57F8, 0x202E1AE0, -105.424663491),
)
LITERALS = (
    (0x0C1B45F6, 0x19C684, 0x200C57F8),
    (0x0C1B4648, 0x19C688, 0x002C2E49),
    (0x0C1B458A, 0x19C68C, 0x200C5234),
    (0x0C1B4598, 0x19C690, 0x002C3001),
    (0x0C1B45AC, 0x19C694, 0x200C5420),
    (0x0C1B45D0, 0x19C698, 0x200C560C),
    (0x0C1B46DE, 0x19C80C, 0x200C57F8),
    (0x0C1B46EC, 0x19C810, 0x002C2E49),
    (0x0C1B4700, 0x19C814, 0x200C5234),
    (0x0C1B4712, 0x19C818, 0x002C3001),
    (0x0C1B4726, 0x19C81C, 0x200C5420),
    (0x0C1B474C, 0x19C820, 0x200C560C),
)
OPS = """
0c1b458a ldr r3, [pc, #0x100]
0c1b458c str r7, [sp]
0c1b458e lsls r1, r6, #1
0c1b4590 mov.w r0, #0x3e80
0c1b4594 bl #0xc1b48d4
0c1b4598 ldr r2, [pc, #0xf4]
0c1b459a movs r3, #2
0c1b459c strd r0, r2, [r4, #0x14]
0c1b45a0 mov r0, r4
0c1b45a2 str r3, [r4, #0x10]
0c1b45a4 add sp, #0xc
0c1b45a6 pop.w {r4, r5, r6, r7, r8, sb, pc}
0c1b45ac ldr r3, [pc, #0xe4]
0c1b45ae str r7, [sp]
0c1b45b0 add.w r1, r6, r6, lsl #1
0c1b45b4 movw r0, #0xbb80
0c1b45b8 bl #0xc1b48d4
0c1b45bc ldr r2, [pc, #0xd0]
0c1b45be movs r3, #3
0c1b45c0 strd r0, r2, [r4, #0x14]
0c1b45c4 mov r0, r4
0c1b45c6 str r3, [r4, #0x10]
0c1b45c8 add sp, #0xc
0c1b45ca pop.w {r4, r5, r6, r7, r8, sb, pc}
0c1b45d0 ldr r3, [pc, #0xc4]
0c1b45d2 str r7, [sp]
0c1b45d4 lsls r1, r6, #2
0c1b45d6 movw r0, #0xbb80
0c1b45da bl #0xc1b48d4
0c1b45de ldr r2, [pc, #0xb0]
0c1b45e0 movs r3, #4
0c1b45e2 strd r0, r2, [r4, #0x14]
0c1b45e6 mov r0, r4
0c1b45e8 str r3, [r4, #0x10]
0c1b45ea add sp, #0xc
0c1b45ec pop.w {r4, r5, r6, r7, r8, sb, pc}
0c1b45f6 ldr r3, [pc, #0x8c]
0c1b45f8 str r7, [sp]
0c1b45fa lsls r1, r6, #1
0c1b45fc movw r0, #0xbb80
0c1b4600 bl #0xc1b48d4
0c1b4604 ldr r2, [pc, #0x88]
0c1b4606 movs r3, #6
0c1b4608 strd r0, r2, [r4, #0x14]
0c1b460c mov r0, r4
0c1b460e str r3, [r4, #0x10]
0c1b4610 add sp, #0xc
0c1b4612 pop.w {r4, r5, r6, r7, r8, sb, pc}
0c1b4648 ldr r2, [pc, #0x3c]
0c1b464a movs r3, #3
0c1b464c strd r0, r2, [r4, #0x14]
0c1b467e bl #0xc1b60c0
0c1b46de ldr r3, [pc, #0x12c]
0c1b46e0 str.w r8, [sp]
0c1b46e4 movw r0, #0xbb80
0c1b46e8 bl #0xc1b48d4
0c1b46ec ldr r2, [pc, #0x120]
0c1b46ee movs r3, #6
0c1b46f0 strd r0, r2, [r4, #0x14]
0c1b46f4 mov r0, r4
0c1b46f6 str r3, [r4, #0x10]
0c1b46f8 add sp, #8
0c1b46fa pop.w {r4, r5, r6, r7, r8, pc}
0c1b4700 ldr r3, [pc, #0x110]
0c1b4702 lsl.w r1, r6, r2
0c1b4706 str.w r8, [sp]
0c1b470a mov.w r0, #0x3e80
0c1b470e bl #0xc1b48d4
0c1b4712 ldr r2, [pc, #0x104]
0c1b4714 movs r3, #2
0c1b4716 strd r0, r2, [r4, #0x14]
0c1b471a mov r0, r4
0c1b471c str r3, [r4, #0x10]
0c1b471e add sp, #8
0c1b4720 pop.w {r4, r5, r6, r7, r8, pc}
0c1b4726 ldr r3, [pc, #0xf4]
0c1b4728 str.w r8, [sp]
0c1b472c add.w r1, r6, r6, lsl #1
0c1b4730 movw r0, #0xbb80
0c1b4734 bl #0xc1b48d4
0c1b4738 ldr r2, [pc, #0xdc]
0c1b473a movs r3, #3
0c1b473c strd r0, r2, [r4, #0x14]
0c1b4740 mov r0, r4
0c1b4742 str r3, [r4, #0x10]
0c1b4744 add sp, #8
0c1b4746 pop.w {r4, r5, r6, r7, r8, pc}
0c1b474c ldr r3, [pc, #0xd0]
0c1b474e str.w r8, [sp]
0c1b4752 lsls r1, r6, #2
0c1b4754 movw r0, #0xbb80
0c1b4758 bl #0xc1b48d4
0c1b475c ldr r2, [pc, #0xb8]
0c1b475e movs r3, #4
0c1b4760 strd r0, r2, [r4, #0x14]
0c1b4764 mov r0, r4
0c1b4766 str r3, [r4, #0x10]
0c1b4768 add sp, #8
0c1b476a pop.w {r4, r5, r6, r7, r8, pc}
0c1b4806 bl #0xc1b60c0
0c1b48e8 mov r8, r3
0c1b4926 mov r1, r8
0c1b4928 mov r0, r6
0c1b492a bl #0xc0e1a20
005575f4 movw r3, #0x151c
005575f8 lsls r1, r6, #1
005575fa mov.w r0, #0x3e80
005575fe movt r3, #0x202e
00557602 mov r2, r8
00557604 str.w sb, [sp]
00557608 bl #0x55745c
0055760c movw r2, #0x1ead
00557610 movs r1, #2
00557612 movt r2, #0x4d
00557616 b #0x55771a
00557618 movw r3, #0x18f4
0055761c lsls r1, r6, #2
0055761e movw r0, #0xbb80
00557622 movt r3, #0x202e
00557626 mov r2, r8
00557628 str.w sb, [sp]
0055762c bl #0x55745c
00557630 movw r2, #0x1ead
00557634 movs r1, #4
00557636 movt r2, #0x4d
0055763a b #0x55771a
00557640 movw r3, #0x1ae0
00557644 lsls r1, r0, #1
00557646 movw r0, #0xbb80
0055764a movt r3, #0x202e
0055764e mov r2, r8
00557650 str.w sb, [sp]
00557654 bl #0x55745c
00557658 movw r2, #0x1ead
0055765c movs r1, #6
0055765e movt r2, #0x4d
0055768c movw r3, #0x1708
00557690 movw r0, #0xbb80
00557694 movt r3, #0x202e
00557698 mov r2, r8
0055769a str.w sb, [sp]
0055769e bl #0x55745c
005576a2 movw r2, #0x1ead
005576a6 movs r1, #3
005576a8 movt r2, #0x4d
0055746e mov r8, r3
005574f0 mov r0, r5
005574f2 mov r1, r8
005574f4 bl #0x54aaac
"""


def require(ok, label):
    if not ok:
        raise SystemExit(f"Mismatch: {label}")


def response(d, pos, count, cycles):
    z = exp(-2j * pi * cycles)
    value = 1
    for i in range(count):
        tag, a1, a2, b0, b1, b2 = unpack_from("<I5f", d, pos + 12 + i * 24)
        require(tag & 0xFF == 1, "type-1 coefficient row")
        value *= ((b2 * z + b1) * z + b0) / ((a2 * z + a1) * z + 1)
    return 20 * log10(abs(value))


def verify(d):
    require(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr):
        off = addr - (VIEW if addr >= VIEW else SENSOR_VIEW)
        return next(md.disasm(d[off : off + 4], addr, count=1), None)

    for line in OPS.strip().splitlines():
        anchor, expected = line.split(" ", 1)
        ins = inst(int(anchor, 16))
        require(ins and f"{ins.mnemonic} {ins.op_str}".rstrip() == expected, f"Thumb instruction {anchor}")
    for addr, off, expected in LITERALS:
        src = inst(addr).operands[-1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"PC-relative load at {addr:#x}")
        require(((addr + 4) & ~3) + src.mem.disp - VIEW == off, f"literal offset at {addr:#x}")
        require(unpack_from("<I", d, off)[0] == expected, f"literal word at {off:#x}")

    require(d[0x19C684:0x19C69C] == d[0x19C80C:0x19C824], "equal DSP pointer-pool order")
    length = 12 + 20 * 24
    active = 0
    for i, (factor, count, main, sensor, main_ptr, sensor_ptr, expected) in enumerate(ROWS):
        require(main == ROWS[0][2] + i * length and sensor == ROWS[0][3] + i * length,
                f"independent fixed strides {factor}")
        require(0x00B5A8 + main_ptr - 0x200B9B20 == main, "Main RAM2 address mapping")
        require(0x1FA36C + sensor_ptr - 0x202E0140 == sensor, "Sensor address mapping")
        a, b = [d[off : off + length] for off in (main, sensor)]
        require(len(a) == length and a == b, f"complete mirrored record {factor}")
        require(unpack_from("<III", a) == (0, 0, count), f"matched header {factor}")
        prefix = 12 + count * 24
        require(not any(a[prefix:]), f"observed zero areas; not a consumption claim {factor}")
        values = [response(d, off, count, 0.25) for off in (main, sensor)]
        require(values[0] == values[1] and abs(values[0] - expected) < 1e-8, f"ideal active-section response {factor}")
        active += count
        print(f"F={factor}: {count} active sections; equal ideal raw cascade at quarter rate {values[0]:.6f} dB")
    require(active == 19 and 4 * length == 1968, "19 active sections in 1968 matched bytes per side")
    require(ROWS[-1][2] + length == 0x01746C and ROWS[-1][3] + length == 0x1FBEF8, "matched final extents")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    verify(parser.parse_args().image.read_bytes())
