#!/usr/bin/env python3
"""Verify the ordinary dynamic-EQ output biquad, history and grouped arithmetic."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_xip_f32_eq_trig_kernels import bits, f, fused, rn
from verify_xip_type8_eq_coefficients import reference

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UPPER = 0x0C018000, 0x0035C000 - 0x019B88
BULK = ((4, 2, 1, 3, 0), (4, 2, 0, 1, 3), (1, 0, 2, 4, 3), (1, 0, 2, 4, 3))
TAIL = ((2, 1, 3, 4, 0), (4, 2, 1, 0, 3), (2, 1, 0, 4, 3))


def need(ok, what):
    if not ok:
        raise ValueError(what)


def section(samples, state, coeff):
    """Use the proved scalar operation order and ordinary finite host fixture numbers."""
    out = []
    x1, x2, y1, y2 = state
    boundary = 4*(len(samples)//4)
    for i, x in enumerate(samples):
        a = (x, x1, x2, y1, y2)
        order = BULK[i % 4] if i < boundary else TAIL[i-boundary]
        j = order[0]
        y = rn(coeff[j]*a[j])
        for j in order[1:]:
            y = fused(coeff[j], a[j], y)
        out.append(y)
        x1, x2, y1, y2 = x, x1, y, y1
    return out, (x1, x2, y1, y2)


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    dis = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    dis.detail = True

    def ops(pc, *expected):
        base = XIP if pc >= XIP else UPPER
        insns = list(dis.disasm(data[pc-base:pc-base+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count at {pc:#x}")
        for ins, exp in zip(insns, expected, strict=True):
            need(f"{ins.mnemonic} {ins.op_str}" == exp, f"{ins.address:#x}: {exp}")

    pc = 0x0C1B5532
    ins = next(dis.disasm(data[pc-XIP:pc-XIP+4], pc, count=1), None)
    need(ins is not None, "veneer literal read")
    op = ins.operands[-1]
    need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and ((pc+4)&~3)+op.mem.disp-XIP == 0x19D53C,
         "veneer PC-relative operand")
    need(unpack_from("<I", data, 0x19D53C)[0] == 0x0035D2E1, "upper-RAM output biquad Thumb pointer")
    ops(0x0C1B5530, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x0C0DE92A, "mov sl, r4", "cmp r2, #0", "mov.w fp, #0", "str.w r2, [sl, #0x204]")
    ops(0x0C0DE960, "ldr.w r3, [sl, #0x20c]")
    ops(0x0C0DE9DE, "ldr r3, [r4, #8]", "add.w r8, r4, #0x204")
    ops(0x0C0DEA0A, "ldr r3, [r4, #8]")
    ops(0x0C0DEA16, "mov r2, sb", "mov r1, sb", "mov r0, r8", "bl #0xc1b5530")
    ops(0x0C0DED18, "ldr r3, [r4, #8]", "add.w sb, r4, #0x204")
    ops(0x0C0DED44, "ldr r3, [r4, #8]")
    ops(0x0C0DED50, "mov r2, r8", "mov r1, r8", "mov r0, sb", "bl #0xc1b5530")
    ops(0x0035D2E4, "lsrs r7, r3, #2", "ldr r5, [r0]", "and r6, r3, #3", "ldrd r0, r4, [r0, #4]",
        "lsl.w sb, r7, #4", "adds r4, #0x14", "add.w lr, r0, #0x10", "add.w r8, r2, r7, lsl #4")
    ops(0x0035D2FE, "vldr s7, [r4, #-0x14]", "vldr s6, [r4, #-0x10]", "vldr s5, [r4, #-0xc]", "vldr s9, [r4, #-8]",
        "vldr s8, [r4, #-4]", "vldr s10, [lr, #-0x10]", "vldr s11, [lr, #-0xc]", "vldr s14, [lr, #-8]",
        "vldr s15, [lr, #-4]", "cmp r7, #0", "beq.w #0x35d456")
    ops(0x0035D332, "vmul.f32 s12, s8, s15", "vfma.f32 s12, s5, s11", "vfma.f32 s12, s6, s10", "vldr s3, [r0, #-0x10]",
        "vfma.f32 s12, s9, s14", "vfma.f32 s12, s7, s3", "vmul.f32 s13, s8, s14", "vstr s12, [r3, #-0x10]",
        "vfma.f32 s13, s5, s10", "vldr s4, [r0, #-0xc]", "vfma.f32 s13, s7, s4", "vfma.f32 s13, s6, s3",
        "vfma.f32 s13, s9, s12", "vstr s13, [r3, #-0xc]", "vmul.f32 s15, s6, s4", "vldr s11, [r0, #-8]",
        "vfma.f32 s15, s7, s11", "vfma.f32 s15, s5, s3", "vfma.f32 s15, s8, s12", "vfma.f32 s15, s9, s13",
        "vstr s15, [r3, #-8]", "vmul.f32 s14, s6, s11", "vldr s10, [r0, #-4]", "vfma.f32 s14, s7, s10",
        "vfma.f32 s14, s5, s4", "vfma.f32 s14, s8, s13", "vfma.f32 s14, s9, s15", "subs.w ip, ip, #1",
        "add.w r3, r3, #0x10", "add.w r0, r0, #0x10", "vstr s14, [r3, #-0x14]", "bne #0x35d332")
    ops(0x0035D3B0, "mov r3, r8", "add r1, sb", "cbz r6, #0x35d412", "vmul.f32 s13, s5, s11", "vfma.f32 s13, s6, s10",
        "vfma.f32 s13, s9, s14", "vldr s12, [r1]", "vfma.f32 s13, s8, s15", "vfma.f32 s13, s7, s12", "cmp r6, #1",
        "vstr s13, [r3]", "beq #0x35d432", "vmul.f32 s15, s8, s14", "vfma.f32 s15, s5, s10", "vldr s11, [r1, #4]",
        "vfma.f32 s15, s6, s12", "vfma.f32 s15, s7, s11", "vfma.f32 s15, s9, s13", "cmp r6, #2", "vstr s15, [r3, #4]",
        "beq #0x35d444", "vmul.f32 s14, s5, s12", "vldr s10, [r1, #8]", "vfma.f32 s14, s6, s11", "vfma.f32 s14, s7, s10",
        "vfma.f32 s14, s8, s13", "vfma.f32 s14, s9, s15", "vstr s14, [r3, #8]")
    ops(0x0035D412, "subs r5, #1", "vstr s10, [lr, #-0x10]", "vstr s11, [lr, #-0xc]", "vstr s14, [lr, #-8]",
        "vstr s15, [lr, #-4]", "add.w r4, r4, #0x14", "add.w lr, lr, #0x10", "beq #0x35d45a", "mov r1, r2", "b #0x35d2fe")
    ops(0x0035D432, "vmov.f32 s15, s14", "vmov.f32 s11, s10", "vmov.f32 s14, s13", "vmov.f32 s10, s12", "b #0x35d412",
        "vmov.f32 s14, s15", "vmov.f32 s10, s11", "vmov.f32 s15, s13", "vmov.f32 s11, s12", "b #0x35d412",
        "mov r3, r2", "b #0x35d3b4")

    # The already verified type-8 host row becomes the coefficients of this upper-RAM stage.
    row = reference(data, 2000, 48000, 0.75, 6)[4]
    need(row == (0x3F8DDE26, 0xBFDC5C09, 0x3F2C87C6, 0x3FDC5C09, 0xBF484412), "type-8 installed row")
    coeff = tuple(map(f, row))
    x = (0.125, -0.75, 0.5, -0.25, 1.0, -0.875, 0.0625)
    y, state = section(x, (0.0, 0.0, 0.0, 0.0), coeff)
    y1, tmp = section(x[:3], (0.0, 0.0, 0.0, 0.0), coeff)
    y2, final = section(x[3:], tmp, coeff)
    want = [0x3E0DDE26, 0xBF4ED547, 0x3EDC4E20, 0xBE8A81F5, 0x3F896476, 0xBF4CE2AF, 0x3D0359FE]
    need(list(map(bits, y)) == want, "one seven-sample group plus tail")
    want[3] = 0xBE8A81F3
    need(list(map(bits, y1+y2)) == want, "split 3+4 exercises alternate fourth-word sum order")
    state_words = (0x3D800000, 0xBF600000, 0x3D0359FE, 0xBF4CE2AF)
    need(tuple(map(bits, state)) == tuple(map(bits, final)) == state_words, "history persists across a split")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("dynamic-EQ output biquad, persistent history and binary32 grouping: OK")


if __name__ == "__main__":
    main()
