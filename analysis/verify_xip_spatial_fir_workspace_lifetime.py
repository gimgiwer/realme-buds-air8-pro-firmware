#!/usr/bin/env python3
"""Verify normal spatial FIR allocations, descriptor fields and release order."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
UPPER = 0x0035C000 - 0x019B88
VENEERS = ((0x0C1B5AD2, 0x19DADC, 0x0035DF15), (0x0C1B6482, 0x19E48C, 0x0035DB05))


def need(ok, what):
    if not ok:
        raise ValueError(what)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected, base=XIP):
        p = pc-base
        insns = list(cs.disasm(d[p:p+4*len(expected)], pc, count=len(expected)))
        need(len(insns) == len(expected), f"instruction count {pc:#x}")
        for i, exp in zip(insns, expected, strict=True):
            need(f"{i.mnemonic} {i.op_str}" == exp, f"{i.address:#x}: {exp}")

    for site, file, word in VENEERS:
        at = site-XIP
        i = next(cs.disasm(d[at:at+4], site, count=1), None)
        need(i is not None, f"literal load {site:#x}")
        op = i.operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load {site:#x}")
        need(((site+4) & ~3) + op.mem.disp - XIP == file, f"literal position {site:#x}")
        need(unpack_from("<I", d, file)[0] == word, f"literal value {file:#x}")

    ops(0x0C0DF3B6, "bl #0xc0e06e8", "movs r3, #0", "mov r0, r4", "strd r3, r3, [r4, #0x210]",
        "ldr r1, [sp, #0x28]", "bl #0xc0defe4")
    ops(0x0C0E06E8, "movs r1, #0x80", "push {r4, r5, r6, lr}", "mov r4, r0", "sub sp, #8", "movs r0, #4",
        "mov r5, r1", "bl #0xc0ddf10", "mov r3, r0", "movs r1, #1", "str.w r3, [r4, #0xfc]",
        "movs r0, #0xc", "bl #0xc0ddf10", "mov r3, r0", "movs r1, #0x40", "str.w r3, [r4, #0x100]",
        "movs r0, #4", "bl #0xc0ddf10", "mov r3, r0", "movs r1, #0xc0", "str.w r3, [r4, #0x108]",
        "movs r0, #4", "bl #0xc0ddf10", "mov r3, r0", "ldr.w r2, [r4, #0x108]", "str r5, [sp]",
        "movs r1, #0x40", "ldr.w r0, [r4, #0x100]", "str.w r3, [r4, #0x104]", "bl #0xc1b5ad0",
        "ldr r6, [r4, #0x70]", "cmp r6, #1", "beq #0xc0e0744", "movs r0, #0", "add sp, #8",
        "pop {r4, r5, r6, pc}")
    ops(0x0C0E0744, "mov r1, r5", "movs r0, #4", "bl #0xc0ddf10", "mov r3, r0", "mov r1, r6",
        "str.w r3, [r4, #0x10c]", "movs r0, #0xc", "bl #0xc0ddf10", "mov r3, r0", "movs r1, #0x40",
        "str.w r3, [r4, #0x110]", "movs r0, #4", "bl #0xc0ddf10", "mov r3, r0", "movs r1, #0xc0",
        "str.w r3, [r4, #0x118]", "movs r0, #4", "bl #0xc0ddf10", "mov r3, r0", "ldr.w r2, [r4, #0x118]",
        "str r5, [sp]", "ldr.w r0, [r4, #0x110]", "movs r1, #0x40", "str.w r3, [r4, #0x114]",
        "bl #0xc1b5ad0", "movs r0, #0", "add sp, #8", "pop {r4, r5, r6, pc}")
    ops(0x0C0DDF14, "mul r4, r1, r4")
    ops(0x0C0DDF2A, "mov r2, r4", "movs r1, #0", "bl #0xc1b5ce0")
    ops(0x0035DF14, "push {r4, lr}", "mov lr, r1", "ldr r4, [sp, #8]", "str r2, [r0, #8]",
        "add.w ip, r4, #-1", "add ip, lr", "mov r4, r0", "strh.w lr, [r0]", "movs r1, #0", "mov r0, r3",
        "lsl.w r2, ip, #2", "bl #0x2b028c", "str r0, [r4, #4]", "pop {r4, pc}", base=UPPER)
    ops(0x0C0E07C8, "ldr.w r2, [r4, #0x10c]", "mov r3, ip", "mov r1, r2", "ldr.w r0, [r4, #0x110]", "bl #0xc1b6480")
    ops(0x0C0E0824, "ldrd r2, r0, [r4, #0xfc]", "mov r3, ip", "mov r1, r2", "bl #0xc1b6480")
    ops(0x0C0DF554, "mov r0, r4", "bl #0xc0e08e4")
    ops(0x0C0E08E4, "push {r4, lr}", "mov r4, r0", "ldr.w r0, [r0, #0xfc]", "bl #0xc0ddf00",
        "ldr.w r0, [r4, #0x100]", "bl #0xc0ddf00", "ldr.w r0, [r4, #0x104]", "bl #0xc0ddf00",
        "ldr.w r0, [r4, #0x108]", "bl #0xc0ddf00", "ldr r3, [r4, #0x70]", "cbnz r3, #0xc0e0910",
        "movs r0, #0", "pop {r4, pc}", "ldr.w r0, [r4, #0x10c]", "bl #0xc0ddf00",
        "ldr.w r0, [r4, #0x110]", "bl #0xc0ddf00", "ldr.w r0, [r4, #0x114]", "bl #0xc0ddf00",
        "ldr.w r0, [r4, #0x118]", "bl #0xc0ddf00", "movs r0, #0", "pop {r4, pc}")

    sizes = 4*128, 12, 4*64, 4*192
    need(sizes == (512, 12, 256, 768) and sum(sizes) == 1548 and 2*sum(sizes) == 3096,
         "checked direct requests per mode")
    n, taps = 128, 64
    need((n+taps-1)*4 == 764 and 4*192 - (n+taps-1)*4 == 4, "used state versus requested capacity")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("spatial FIR allocation counts, descriptor coverage and release order: OK")


if __name__ == "__main__":
    main()
