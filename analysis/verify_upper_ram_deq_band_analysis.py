#!/usr/bin/env python3
"""Verify binary32 per-band analyzer state, signed PCM gain and mean magnitude."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from verify_xip_f32_eq_trig_kernels import bits, fused, rn

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UPPER = 0x0C018000, 0x0035C000 - 0x019B88


def need(ok, what):
    if not ok:
        raise ValueError(what)


def analysis_band(signed_pcm, scale, coeff, state):
    """Reconstruct one section on finite host samples, with separate D2/D1 state."""
    a1, a2, b0, b1, b2 = coeff
    d2, d1, last = state
    values = []
    for w in signed_pcm:
        x = rn(rn(w)*scale)
        last = fused(b0, x, d1)
        d1 = fused(-a1, last, fused(b1, x, d2))
        d2 = fused(b2, x, -rn(a2*last))
        values.append(last)
    mean, reciprocal = 0.0, rn(1.0/len(values))
    for y in values:
        mean = fused(abs(y), reciprocal, mean)
    return values, (d2, d1, last), mean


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

    for pc, off, expected in (
        (0x0C1B5E72, 0x19DE7C, 0x0035ED85),
        (0x0C0DE87A, 0x0C6B74, 0x34000000),
        (0x0C0DEBC6, 0x0C6B78, 0x38000000),
        (0x0C0DE8DC, 0x0C6B84, 0),
        (0x0C0DEC28, 0x0C6B84, 0),
    ):
        p = pc-XIP
        ins = next(dis.disasm(data[p:p+4], pc, count=1), None)
        need(ins is not None, f"literal load at {pc:#x}")
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and ((pc+4)&~3)+op.mem.disp-XIP == off,
             f"literal operand at {pc:#x}")
        need(unpack_from("<I", data, off)[0] == expected, f"image word at {off:#x}")
    ops(0x0C1B5E70, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x0C0DE888, "ldr r3, [r4, #8]", "add.w r8, r4, #0x144", "cmp r3, #0", "ble #0xc0de8be", "movs r2, #0",
        "ldr r1, [r4, #0x10]", "ldr.w r3, [r4, #0x24c]", "mla r1, r1, r2, sb", "add.w r1, r5, r1, lsl #2",
        "vldr s15, [r1]", "vcvt.f32.s32 s15, s15", "vmul.f32 s15, s15, s17", "add.w r3, r3, r2, lsl #2", "vstr s15, [r3]",
        "ldr r3, [r4, #8]", "adds r2, #1", "cmp r3, r2", "bgt #0xc0de894", "movs r1, #1", "mov r0, r8", "ldr.w r2, [r4, #0x24c]",
        "bl #0xc1b5e70")
    ops(0x0C0DE8DC, "vldr s15, [pc, #0x2a4]", "vdiv.f32 s13, s16, s14", "ldr.w r1, [r4, #0x24c]", "vldmia r1!, {s14}",
        "vabs.f32 s14, s14", "adds r2, #1", "cmp r2, r3", "vfma.f32 s15, s14, s13", "bne #0xc0de8e8",
        "ldr.w r2, [r4, #0x140]", "adds r6, #1", "cmp r2, r6", "vstmia r7!, {s15}", "add.w r8, r8, #0x20", "bgt #0xc0de88e")
    ops(0x0C0DEBD6, "ldr r3, [r4, #8]", "add.w sb, r4, #0x144", "cmp r3, #0", "ble #0xc0dec0c", "movs r2, #0",
        "ldr r1, [r4, #0x10]", "ldr.w r3, [r4, #0x24c]", "mla r1, r1, r2, r6", "ldrsh.w r1, [r5, r1, lsl #1]",
        "add.w r3, r3, r2, lsl #2", "vmov s15, r1", "vcvt.f32.s32 s15, s15", "vmul.f32 s15, s15, s16", "vstr s15, [r3]",
        "ldr r3, [r4, #8]", "adds r2, #1", "cmp r3, r2", "bgt #0xc0debe2", "movs r1, #1", "mov r0, sb", "ldr.w r2, [r4, #0x24c]",
        "bl #0xc1b5e70")
    ops(0x0C0DEC28, "vldr s14, [pc, #-0xa8]", "movs r2, #0", "vdiv.f32 s13, s17, s15", "ldr.w r1, [r4, #0x24c]",
        "vldmia r1!, {s15}", "vabs.f32 s15, s15", "adds r2, #1", "cmp r2, r3", "vfma.f32 s14, s15, s13", "bne #0xc0dec36",
        "ldr.w r2, [r4, #0x140]", "adds r7, #1", "cmp r2, r7", "vstmia r8!, {s14}", "add.w sb, sb, #0x20", "bgt #0xc0debdc")
    ops(0x0035ED9C, "vldr s8, [r2, #0x18]", "vldr s7, [r2, #8]", "vldr s13, [r2, #0x14]", "vldr s9, [r2, #0xc]",
        "vldr s14, [r2, #4]", "vfma.f32 s8, s7, s15", "vmov.f32 s12, s15", "vldr s10, [r2]", "vldr s11, [r2, #0x10]",
        "vfma.f32 s13, s9, s12", "vnmul.f32 s14, s14, s8", "vfms.f32 s13, s8, s10", "vfma.f32 s14, s11, s12",
        "add.w ip, ip, #1", "cmp r1, ip", "add.w r2, r2, #0x20", "vmov.f32 s15, s8", "vstr s8, [r2, #-4]",
        "vstr s13, [r2, #-8]", "vstr s14, [r2, #-0xc]", "bne #0x35ed9c", "adds r3, #1", "cmp r4, r3",
        "vstr s15, [lr, #-4]", "bne #0x35ed8e", "pop {r4, pc}")

    coeff = (-0.25, 0.125, 0.5, 0.25, -0.125)
    pcm16 = (1036, -8134, 15433, -22041, 1776)
    pcm24 = tuple(w*256 for w in pcm16)
    y1, state1, m1 = analysis_band(pcm16, 2**-15, coeff, (-0.25, 0.125, 4.0))
    y2, state2, m2 = analysis_band(pcm24, 2**-23, coeff, (-0.25, 0.125, -3.0))
    expected_y = [0x3E103000, 0xBEA97A00, 0x3D8D9200, 0xBE03FB40, 0xBE7692F0]
    need(list(map(bits, y1)) == list(map(bits, y2)) == expected_y, "two PCM representations and last-state independence")
    need(tuple(map(bits, state1)) == tuple(map(bits, state2)) == (0x3CBF12F0, 0x3D5B4EB0, 0xBE7692F0), "saved DF-II words")
    need(bits(m1) == bits(m2) == 0x3E3A7F09, "per-sample FMA mean")
    total = 0.0
    for y in y1:
        total = rn(total+abs(y))
    need(bits(rn(total/len(y1))) == 0x3E3A7F0A, "sum-then-divide is a different rounding order")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("dynamic-EQ band analyzer signed PCM scaling, recurrence and FMA mean: OK")


if __name__ == "__main__":
    main()
