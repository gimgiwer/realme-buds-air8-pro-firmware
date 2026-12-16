#!/usr/bin/env python3
"""Verify ordinary signed-16 capture ring setup, append and reset in upper RAM."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UPPER = 0x0C018000, 0x0035C000 - 0x019B88


def need(ok, what):
    if not ok:
        raise ValueError(what)


def append_nominal(ring, buf, source):
    """Use only ordinary already-allocated, even PCM16 byte counts and state."""
    r, w, cap, unread = ring
    n = len(source)
    replaced = 0
    if cap-unread < n:
        # The checked capture caller passes a null optional callback.
        r = (r+n)%cap
        unread -= n
        replaced = 1
    head = min(n, cap-w)
    buf[w:w+head] = source[:head]
    buf[:n-head] = source[head:]
    return (r, (w+n)%cap, cap, unread+n), replaced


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
        (0x0C1B6322, 0x19E32C, 0x0035E39D),
        (0x0C1B5D62, 0x19DD6C, 0x0035E4D5),
        (0x0C1B5952, 0x19D95C, 0x0035E67D),
        (0x0C1381AE, 0x1202B8, 0x2010F168),
        (0x0C1381BA, 0x1202BC, 0x2010F170),
        (0x0C1379E6, 0x11FADC, 0x2010F170),
        (0x0C137FF8, 0x120074, 0x2010F170),
    ):
        q = pc-XIP
        ins = next(dis.disasm(data[q:q+4], pc, count=1), None)
        need(ins is not None, f"literal load at {pc:#x}")
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and ((pc+4)&~3)+op.mem.disp-XIP == off,
             f"literal operand at {pc:#x}")
        need(unpack_from("<I", data, off)[0] == expected, f"image word at {off:#x}")
    for stub in (0x0C1B6320, 0x0C1B5D60, 0x0C1B5950):
        ops(stub, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x0C1381AE, "ldr r6, [pc, #0x108]", "ldr r2, [r6]", "cmp r2, #0", "beq #0xc138276", "mov.w r1, #0x7d00",
        "ldr r0, [pc, #0x100]", "bl #0xc1b6320")
    ops(0x0C1379E0, "mov r1, r7", "movs r3, #0", "mov r2, r6", "ldr r0, [pc, #0xf4]", "bl #0xc1b5d60")
    ops(0x0C137FF8, "ldr r0, [pc, #0x78]", "bl #0xc1b5950")
    ops(0x0035E39C, "push {r4}", "movs r4, #0", "str r1, [r0, #8]", "strd r4, r2, [r0, #0xc]", "cbz r2, #0x35e3b6",
        "mov r3, r0", "strd r4, r4, [r3]", "mov r0, r4", "ldr r4, [sp], #4", "bx lr")
    ops(0x0035E67C, "movs r3, #0", "strd r3, r3, [r0]", "str r3, [r0, #0xc]", "bx lr")
    ops(0x0035E3CC, "ldr r0, [r0, #0xc]", "bx lr", "ldrd r2, r0, [r0, #8]", "subs r0, r2, r0", "bx lr")
    ops(0x0035E4D4, "push {r3, r4, r5, r6, r7, lr}", "mov r5, r2", "mov r4, r0", "mov r7, r1", "mov r6, r3", "bl #0x35e3d0",
        "cmp r0, r5", "bhs #0x35e510", "cbz r6, #0x35e520")
    ops(0x0035E500, "movs r6, #1", "mov r2, r5", "mov r1, r7", "mov r0, r4", "bl #0x35e3d8", "mov r0, r6", "pop {r3, r4, r5, r6, r7, pc}",
        "movs r6, #0", "mov r2, r5", "mov r1, r7", "mov r0, r4", "bl #0x35e3d8", "mov r0, r6", "pop {r3, r4, r5, r6, r7, pc}",
        "mov r2, r5", "mov r1, r6", "mov r0, r4", "bl #0x35e45c", "b #0x35e500")
    ops(0x0035E45C, "push {r3, r4, r5, r6, r7, lr}", "mov r4, r2", "mov r5, r0", "mov r7, r1", "bl #0x35e3cc",
        "cmp r0, r4", "blo #0x35e494", "ldr r3, [r5, #0xc]", "subs r3, r3, r4", "str r3, [r5, #0xc]", "cbz r7, #0x35e4b6")
    ops(0x0035E4B6, "ldr r3, [r5, #8]", "cmp r3, #0", "ble #0x35e4ce", "ldr r2, [r5]", "mov r0, r7", "add r4, r2",
        "udiv r2, r4, r3", "mls r4, r3, r2, r4", "str r4, [r5]", "pop {r3, r4, r5, r6, r7, pc}")
    ops(0x0035E3D8, "push {r3, r4, r5, r6, r7, lr}", "mov r5, r2", "mov r4, r0", "mov r6, r1", "bl #0x35e3d0",
        "cmp r0, r5", "blo #0x35e430", "ldr r2, [r4, #4]", "ldr r7, [r4, #8]", "ldr r3, [r4, #0xc]", "subs r7, r7, r2",
        "add r3, r5", "cmp r5, r7", "str r3, [r4, #0xc]", "bhs #0x35e410")
    ops(0x0035E3FA, "ldr r0, [r4, #0x10]", "mov r1, r6", "add r0, r2", "mov r2, r5", "bl #0x2b0298", "ldr r2, [r4, #4]",
        "add r2, r5", "str r2, [r4, #4]")
    ops(0x0035E410, "subs r5, r5, r7", "cbz r6, #0x35e42a", "ldr r0, [r4, #0x10]", "mov r1, r6", "add r0, r2", "mov r2, r7",
        "bl #0x2b0298", "mov r2, r5", "ldr r0, [r4, #0x10]", "adds r1, r6, r7", "bl #0x2b0298", "str r5, [r4, #4]")

    buf = bytearray(32000)
    incoming = pack("<320h", *range(-160, 160))
    r, status = append_nominal((30760, 31800, 32000, 1040), buf, incoming)
    need((r, status) == ((30760, 440, 32000, 1680), 0), "nominal write wraps using 200 and 440 bytes")
    need(buf[31800:] == incoming[:200] and buf[:440] == incoming[200:] and buf[440:31800] == bytes(31360), "two PCM16 copies")
    other = bytearray(32000)
    r, status = append_nominal((500, 310, 32000, 31810), other, incoming)
    need((r, status) == ((1140, 950, 32000, 31810), 1), "null-callback replacement is request-sized")
    need(other[310:950] == incoming and other[950:] == bytes(31050), "ordinary contiguous PCM16 copy")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("ordinary PCM16 ring setup, null-callback append and cursor reset: OK")


if __name__ == "__main__":
    main()
