#!/usr/bin/env python3
"""Verify normal playback dynamic-EQ workspace geometry and finite scale updates."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
LITERALS = (
    (0x0C0DDF00, 0x0C5F0C, 0x200DE274),
    (0x0C0DDF18, 0x0C5F50, 0x200DE274),
    (0x0C0DDF60, 0x0C5F7C, 0x200DE274),
    (0x0C0DE69C, 0x0C6758, 0x41200000),
    (0x0C1A3ADA, 0x18BB30, 0x2C253270),
    (0x0C1A3B52, 0x18BBB4, 0x200CE120),
)
STOPS = (0x0C0DDF4A, 0x0C0DDF76, 0x0C1A3BAA)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def request_sizes(n, lanes):
    """Use only the positive nominal allocation geometry."""
    allocs = (692, 4*n, *(width for _ in range(lanes) for width in (4*24, 4*30)))
    rows = tuple((0x204+12*j, 0x208+12*j, 0x20C+12*j) for j in range(lanes))
    return allocs, rows


def update(old, factors, bands):
    """Replay only the selected ordinary finite prefix."""
    stored = list(old)
    for i, v in enumerate(factors[:bands]):
        if -10 <= v <= 10:
            stored[i] = v
    return stored, int(all(v == 0 for v in stored[:bands]))


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected):
        off = pc-XIP
        insns = list(cs.disasm(d[off:off+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count {pc:#x}")
        for i, exp in zip(insns, expected, strict=True):
            need(f"{i.mnemonic} {i.op_str}" == exp, f"{i.address:#x}: {exp}")

    for site, off, expected in LITERALS:
        at = site-XIP
        i = next(cs.disasm(d[at:at+4], site, count=1), None)
        need(i is not None and i.mnemonic == "ldr", f"word load {site:#x}")
        op = i.operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load {site:#x}")
        need(((site+4) & ~3) + op.mem.disp - XIP == off, f"pool offset {site:#x}")
        need(unpack_from("<I", d, off)[0] == expected, f"exact pool word {off:#x}")
    need(unpack_from("<I", d, 0x23B270+0x10)[0] == 3, "stock preset band count")
    for site in STOPS:
        ops(site, "bl #0xc1b60c0")

    ops(0x0C1A3ADA, "ldr r5, [pc, #0x54]", "mov r3, r7", "str r5, [sp]", "ldr r5, [pc, #0x50]", "mov r2, r6")
    ops(0x0C1A3AEA, "mov r1, r8", "str.w sb, [r5]", "bl #0xc0de610", "str r0, [r4, #0x10]")
    ops(0x0C0DE614, "mov r8, r0", "mov.w r0, #0x2b4", "mov r7, r1", "mov r5, r3", "mov r6, r2",
        "bl #0xc0ddf5c", "movs r1, #0", "mov r4, r0", "lsls r0, r7, #2",
        "strd r8, r7, [r4, #4]", "strd r6, r5, [r4, #0xc]")
    ops(0x0C0DE662, "bl #0xc0ddf5c", "ldr r3, [r4, #0x10]", "str.w r0, [r4, #0x24c]",
        "cmp r3, #0", "ble #0xc0de69a", "mov r5, r4", "movs r6, #0")
    ops(0x0C0DE674, "movs r1, #0x18", "movs r0, #4", "bl #0xc0ddf10", "mov r3, r0", "movs r1, #0x1e",
        "str.w r3, [r5, #0x208]", "movs r0, #4", "bl #0xc0ddf10", "str.w r0, [r5, #0x20c]",
        "ldr r3, [r4, #0x10]", "adds r6, #1", "cmp r3, r6", "add.w r5, r5, #0xc", "bgt #0xc0de674")
    ops(0x0C0DDF14, "mul r4, r1, r4", "ldr r6, [pc, #0x34]", "sub sp, #0x10", "movs r2, #4",
        "mov r1, r4", "ldr r0, [r6]", "bl #0xc1a3594", "cbz r0, #0xc0ddf44",
        "mov r5, r0", "mov r2, r4", "movs r1, #0", "bl #0xc1b5ce0")
    ops(0x0C0DDF5E, "mov r4, r0", "ldr r3, [pc, #0x18]", "movs r2, #4", "mov r1, r4",
        "ldr r0, [r3]", "bl #0xc1a3594", "cbz r0, #0xc0ddf70", "pop {r4, pc}")
    ops(0x0C0DDF00, "ldr r3, [pc, #8]", "mov r1, r0", "ldr r0, [r3]", "b.w #0xc1a35d0")
    ops(0x0C1A3B64, "ldr r0, [r6, #0x10]", "bl #0xc0de760", "ldr r7, [pc, #0x50]",
        "mov r1, r4", "ldr r0, [r5]", "str r4, [r6, #0x10]")
    ops(0x0C0DE762, "mov r6, r0", "ldr.w r0, [r0, #0x24c]", "bl #0xc0ddf00", "ldr r3, [r6, #0x10]",
        "cmp r3, #0", "ble #0xc0de792", "mov r4, r6", "movs r5, #0",
        "ldr.w r0, [r4, #0x208]", "bl #0xc0ddf00", "ldr.w r0, [r4, #0x20c]", "bl #0xc0ddf00",
        "ldr r3, [r6, #0x10]", "adds r5, #1", "cmp r3, r5", "add.w r4, r4, #0xc", "bgt #0xc0de776",
        "mov r0, r6", "bl #0xc0ddf00", "movs r0, #0", "pop {r4, r5, r6, pc}")
    ops(0x0C0DE960, "ldr.w r3, [sl, #0x20c]", "ldr r2, [sp, #0x28]", "add.w r1, r6, r6, lsl #2",
        "add.w r3, r3, r1, lsl #2")
    ops(0x0C0DE9E0, "add.w r8, r4, #0x204")
    ops(0x0C0DEA16, "mov r2, sb", "mov r1, sb", "mov r0, r8", "bl #0xc1b5530")

    for i, off in enumerate(range(0x284, 0x29C, 4)):
        ops(0x0C0DE6A6+4*i, f"str.w r3, [r4, #{off:#x}]")
    ops(0x0C0DE6EA, "bl #0xc0de378", "ldr.w r1, [r4, #0x140]", "cmp r1, r5", "ble #0xc0de718",
        "mov r3, r5", "add.w r2, r4, #0x284", "b #0xc0de702", "cmp r3, r1", "beq #0xc0de718",
        "vldmia r2!, {s15}", "vcmp.f32 s15, #0", "vmrs apsr_nzcv, fpscr", "add.w r3, r3, #1",
        "beq #0xc0de6fe", "movs r2, #0", "b #0xc0de71a", "movs r2, #1", "mov.w r3, #0x3f800000",
        "ldr r1, [r4, #0x10]", "strb.w r2, [r4, #0x29c]")
    ops(0x0C0DE7A0, "ldr.w r4, [r0, #0x140]", "cmp r4, #0", "ble #0xc0de806", "add.w r2, r0, #0x284",
        "mov ip, r2", "vmov.f32 s14, #-1.000000e+01", "vmov.f32 s13, #1.000000e+01", "movs r3, #0")
    ops(0x0C0DE7B8, "vldmia r1!, {s15}", "vcmpe.f32 s15, s14", "vmrs apsr_nzcv, fpscr", "add.w r3, r3, #1",
        "bmi #0xc0de7d8", "vcmpe.f32 s15, s13", "vmrs apsr_nzcv, fpscr", "it le", "vstrle s15, [ip]",
        "cmp r3, r4", "add.w ip, ip, #4", "bne #0xc0de7b8")
    ops(0x0C0DE7E8, "vldmia r2!, {s15}", "vcmp.f32 s15, #0", "vmrs apsr_nzcv, fpscr", "add.w r3, r3, #1",
        "beq #0xc0de7e4", "movs r3, #0", "ldr r4, [sp], #4", "strb.w r3, [r0, #0x29c]", "bx lr",
        "movs r3, #1", "ldr r4, [sp], #4", "strb.w r3, [r0, #0x29c]")
    ops(0x0C0DEB3A, "add.w r6, r4, #0x254", "vldmia sl!, {s0}", "mov r0, r4",
        "bl #0xc0de278", "vldr s13, [r6, #0x30]")

    allocs, rows = request_sizes(240, 2)
    need(allocs == (692, 960, 96, 120, 96, 120) and sum(allocs) == 2084, "synthetic two-lane byte subtotal")
    need(rows == ((0x204, 0x208, 0x20C), (0x210, 0x214, 0x218)), "per-lane descriptor positions")
    initial = [10.0] * 6
    just_high = unpack("<f", pack("<I", 0x41200001))[0]
    state, zero = update(initial, [-10.0, 0.0, 10.0], 3)
    need((state, zero) == ([-10.0, 0.0, 10.0, 10.0, 10.0, 10.0], 0), "inclusive endpoints")
    state, zero = update(state, [0.0, 0.0, just_high], 3)
    need((state, zero) == ([0.0, 0.0, 10.0, 10.0, 10.0, 10.0], 0), "over-edge value leaves old scale")
    state, zero = update(state, [0.0, 0.0, 0.0], 3)
    need((state, zero) == ([0.0, 0.0, 0.0, 10.0, 10.0, 10.0], 1), "only active prefix is read for zero flag")
    need(update(initial, [-just_high, 0.0, 0.0], 3)[0][0] == 10.0, "below lower edge leaves old scale")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("playback dynamic EQ workspaces, scale seed and finite factor update: OK")


if __name__ == "__main__":
    main()
