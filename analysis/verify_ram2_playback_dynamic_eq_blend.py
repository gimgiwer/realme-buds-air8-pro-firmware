#!/usr/bin/env python3
"""Verify the RAM2 dynamic-EQ handoff and ordinary local dry/wet blend."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, RAM2 = 0x0C018000, 0x002B9B20 - 0x00B5A8


def need(ok, what):
    if not ok:
        raise ValueError(what)


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def update(w, target, step):
    if target > f32(0.9):
        return min(target, f32(w + step))
    if target < f32(0.1):
        return max(target, f32(w - step))
    return w


def blend_fixture(dry, wet, w, width):
    """Model the finite examples only, whose fused sum is exact in binary64."""
    mixed = f32(f32(wet * w) + f32(1.0 - w) * f32(dry))
    n = int(abs(mixed) + 0.5)
    n = -n if mixed < 0 else n
    limit = 1 << (width - 1)
    return min(limit - 1, max(-limit, n))


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected, base=XIP):
        off = pc - base
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * len(expected)], pc, count=len(expected)))
        need(got == expected, f"instruction block {pc:#x}")

    def literal(pc, expected, off, value, base=XIP):
        ops(pc, expected, base=base)
        ins = next(cs.disasm(data[pc - base:pc - base + 4], pc, count=1))
        ref = ins.operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - base == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    literal(0x002C4430, "ldr.w r8, [pc, #0x124]", 0x015FE0, 0x200CE13C, base=RAM2)
    literal(0x002C4434, "ldr r7, [pc, #0x104]", 0x015FC4, 0x200CE134, base=RAM2)
    ops(0x002C4436, "ldr.w r1, [r8]", "ldr r3, [r7]", "ldr r0, [r6, #0x10]",
        "cmp r1, r3", "beq #0x2c4450", "cbz r0, #0x2c4450", "bl #0x2c4650",
        "ldr.w r3, [r8]", "ldr r0, [r6, #0x10]", "str r3, [r7]",
        "mov r2, r4", "mov r1, r5", "bl #0x2c4850", base=RAM2)
    literal(0x002C4652, "ldr r0, [pc, #8]", 0x0160E4, 0x0C0DEF05, base=RAM2)
    ops(0x002C4654, "mov ip, r0", "pop {r0}", "bx ip", base=RAM2)
    ops(0x0C0DEF04, "ldr.w r3, [r0, #0x2a0]", "cmp r3, r1", "beq #0xc0def16",
        "cmp r1, #1", "beq #0xc0def18", "movs r3, #0", "str.w r3, [r0, #0x2a4]",
        "bx lr", "mov.w r3, #0x3f800000", "str.w r1, [r0, #0x2a0]",
        "str.w r3, [r0, #0x2a4]", "bx lr")

    ops(0x0C0DE71A, "mov.w r3, #0x3f800000", "ldr r1, [r4, #0x10]",
        "strb.w r2, [r4, #0x29c]", "cmp r1, #0", "str.w r3, [r4, #0x2a4]",
        "ble #0xc0de73e", "movs r3, #0", "movs r0, #0", "add.w r2, r4, #0x2a8",
        "adds r3, #1", "cmp r3, r1", "str r0, [r2], #4", "bne #0xc0de734", "vmov s15, r7")
    literal(0x0C0DE742, "vldr s13, [pc, #0x18]", 0x0C675C, 0x3DCCCCCD)
    ops(0x0C0DE746, "vcvt.f32.s32 s15, s15", "vdiv.f32 s14, s13, s15",
        "vstr s14, [r4, #0x2b0]")
    ops(0x0C0DE820, "sdiv r3, r2, r7", "ldr r1, [r0, #8]", "sub sp, #0x74",
        "cmp r1, r3", "bne.w #0xc0deee6")
    literal(0x0C0DE9D4, "vldr s16, [pc, #0x1a4]", 0x0C6B7C, 0x3F666666)
    literal(0x0C0DE9D8, "vldr s17, [pc, #0x1a4]", 0x0C6B80, 0x3DCCCCCD)
    literal(0x0C0DED0E, "vldr s16, [pc, #-0x194]", 0x0C6B7C, 0x3F666666)
    literal(0x0C0DED12, "vldr s17, [pc, #-0x194]", 0x0C6B80, 0x3DCCCCCD)

    for inc, dec, mix, finish, wd in (
        (0x0C0DEA32, 0x0C0DEAA8, 0x0C0DEA46, 0x0C0DEA7C, 24),
        (0x0C0DED6C, 0x0C0DEDE2, 0x0C0DED80, 0x0C0DEDB6, 16),
    ):
        ops(inc, "vldr s14, [r6]", "vldr s13, [r4, #0x2b0]", "vadd.f32 s14, s14, s13",
            "vminnm.f32 s14, s14, s15", "vstr s14, [r6]")
        ops(dec, "vldr s15, [r4, #0x2a4]", "vcmpe.f32 s15, s16", "vmrs apsr_nzcv, fpscr",
            f"bgt #{inc:#x}", "vcmpe.f32 s15, s17", "vmrs apsr_nzcv, fpscr",
            "vldr s14, [r6]", f"bpl #{mix:#x}", "vldr s13, [r4, #0x2b0]",
            "vsub.f32 s14, s14, s13", "vmaxnm.f32 s14, s14, s15", "vstr s14, [r6]",
            f"b #{mix:#x}")
        read, write = ("ldr.w r3, [r5, ip, lsl #2]", "str.w r3, [r5, ip, lsl #2]") if wd == 24 else (
            "ldrsh.w r3, [r5, ip, lsl #1]", "strh.w r3, [r5, ip, lsl #1]")
        ops(mix, "ldr r3, [r4, #0x10]", "vldmia r1!, {s15}", "mla ip, r3, r2, r7",
            read, "vsub.f32 s12, s11, s14", "vmov s13, r3", "vmul.f32 s15, s15, s14",
            "vcvt.f32.s32 s13, s13", "vfma.f32 s15, s12, s13", "vrinta.f32 s15, s15",
            "vcvt.s32.f32 s15, s15", "vmov r3, s15", f"ssat r3, #{wd:#x}, r3", write)
        ops(finish, "vldr s15, [r4, #0x2b0]", "vldr s14, [r4, #0x2a8]",
            "vcmpe.f32 s14, s15", "vmrs apsr_nzcv, fpscr",
            f"bpl #{finish + 0x24:#x}", "vldr s14, [r4, #0x2ac]", "vcmpe.f32 s15, s14",
            "vmrs apsr_nzcv, fpscr", "it gt", "strgt.w r0, [r4, #0x2a0]")

    step = f32(f32(0.1) / 4)
    w = update(0.0, 1.0, step)
    need(w == step and update(0.99, 1.0, step) == 1.0, "wet increase and cap")
    need(update(step, 0.0, step) == 0.0 and update(0.01, 0.0, step) == 0.0, "release floor")
    need(all(update(0.5, v, step) == 0.5 for v in (f32(0.1), 0.5, f32(0.9))),
         "hold both threshold equalities")
    for width in (16, 24):
        need((blend_fixture(0, 20, w, width), blend_fixture(0, -20, w, width)) == (1, -1),
             f"ties-away fixture {width}")
        maxpos = (1 << (width - 1)) - 1
        need(blend_fixture(0, maxpos + 8, 1, width) == maxpos, f"positive clip fixture {width}")
    clear = lambda left, right: left < step and right < step
    need(clear(0.0, f32(step * 0.5)) and not clear(step, 0.0) and not clear(0.0, step),
         "strict two-word release fixture")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("Playback dynamic EQ: local request, wet update, strict release and 16 data bytes")


if __name__ == "__main__":
    main()
