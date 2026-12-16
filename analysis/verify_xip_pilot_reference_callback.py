#!/usr/bin/env python3
"""Verify the local pilot reference callback, gates and count/rate arguments."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000


def need(ok, what):
    if not ok:
        raise ValueError(what)


def grouping(byte_length, rate):
    count = byte_length >> 2
    stride = (rate * 0x10624DD3) >> 41
    return count, stride, count // stride, count % stride


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    cs.detail = True

    def ops(pc, *expected):
        off = pc - XIP
        got = tuple(f"{op.mnemonic} {op.op_str}"
                    for op in cs.disasm(data[off:off + 4 * len(expected)], pc, count=len(expected)))
        need(got == expected, f"instruction block {pc:#x}")

    def literal(pc, expected, off, value):
        ops(pc, expected)
        ins = next(cs.disasm(data[pc - XIP:pc - XIP + 4], pc, count=1))
        ref = ins.operands[1]
        need(ref.type == ARM_OP_MEM and ref.mem.base == ARM_REG_PC, f"PC-relative {pc:#x}")
        need(((pc + 4) & ~3) + ref.mem.disp - XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", data, off)[0] == value, f"literal value {off:#x}")

    literal(0x0C0F5B0A, "ldr r5, [pc, #0x7c]", 0x0DDB88, 0x200CA854)
    extent_off = 0x23E104 + 0x200CA854 - 0x200C8180
    need(extent_off == 0x2407D8 and unpack_from("<I", data, extent_off)[0] == 8640,
         "stored descriptor extent")
    ops(0x0C0F5B20, "mov.w r1, #0x10e0", "ldr r0, [r4]", "str r3, [r6]", "bl #0xc1b5920")
    ops(0x0C0F5B2E, "ldr r3, [r5]", "movs r5, #1", "str r3, [sp, #0x24]",
        "ldr r3, [r6]", "movs r1, #0x10", "str r3, [sp, #0x20]", "movw r3, #0xbb80")
    literal(0x0C0F5B3E, "ldr r2, [pc, #0x54]", 0x0DDB94, 0x200E7B10)
    ops(0x0C0F5B40, "movs r4, #0", "str r0, [r2]", "movw r0, #0x1801",
        "strd r3, r5, [sp, #8]")
    literal(0x0C0F5B52, "ldr r1, [pc, #0x44]", 0x0DDB98, 0x0C0F5725)
    ops(0x0C0F5B54, "strd r4, r4, [sp, #0x10]", "add r2, sp, #4", "str r1, [sp, #0x1c]",
        "strh.w r0, [sp, #0x10]")
    ops(0x0C0F5B6E, "bl #0xc1a4dc4")
    ops(0x0C0F5B82, "bl #0xc0f575c")
    ops(0x0C0F5762, "bl #0xc1b60c0")

    literal(0x0C0F5726, "ldr r7, [pc, #0x30]", 0x0DD758, 0x200E7B10)
    ops(0x0C0F5728, "lsrs r5, r1, #2", "mov r4, r0", "mov r6, r1", "ldr r0, [r7]",
        "mov r1, r5", "bl #0xc0f7138", "cbz r5, #0xc0f5754", "ldr r3, [r7]",
        "subs r0, r4, #4", "add.w r2, r3, r5, lsl #2", "vldmia r3!, {s15}",
        "vcvt.s32.f32 s15, s15", "vmov r1, s15", "cmp r3, r2", "str r1, [r0, #4]!",
        "bne #0xc0f5740", "mov r0, r6", "pop {r3, r4, r5, r6, r7, pc}")

    ops(0x0C0F6EC2, "movs r3, #0x78", "str r1, [r2]", "mov.w r0, #0x3e80",
        "movs r2, #4", "movs r1, #0x18", "bl #0xc1b49c4")
    literal(0x0C0F6ED2, "ldr r4, [pc, #0x38]", 0x0DEF0C, 0x200F102C)
    ops(0x0C0F6ED4, "str r0, [r4]", "bl #0xc0f6374", "mov r1, r0", "ldr r0, [r4]",
        "bl #0xc0e24d4")
    ops(0x0C0F6374, "movw r0, #0xbb80", "bx lr")
    ops(0x0C0E24D6, "ldr r3, [r0, #0x2c]", "cmp r3, #1", "beq #0xc0e24e0",
        "movs r0, #0", "pop {r3, pc}", "ldr.w r0, [r0, #0x648]", "cmp r0, #0",
        "beq #0xc0e24dc", "bl #0xc0e3558")
    ops(0x0C0E3558, "mov r3, r0", "movs r0, #0", "str.w r1, [r3, #0xb5c]", "bx lr")
    ops(0x0C0E34D2, "movw r2, #0xbb80")
    ops(0x0C0E34EA, "str.w r2, [r4, #0xb5c]")

    literal(0x0C0F7138, "ldr r3, [pc, #0x10]", 0x0DF14C, 0x200F102C)
    ops(0x0C0F713A, "mov r2, r1", "ldr r3, [r3]", "cbz r3, #0xc0f7148",
        "mov r1, r0", "mov r0, r3", "b.w #0xc0e24f0", "bx lr")
    ops(0x0C0E24F2, "ldr r3, [r0, #0x2c]", "mov r4, r0", "mov r6, r1", "mov r5, r2",
        "cbz r3, #0xc0e250e", "ldr.w r0, [r4, #0x648]", "cbz r0, #0xc0e2516",
        "mov r2, r5", "mov r1, r6", "bl #0xc0e3564", "movs r0, #0", "pop {r4, r5, r6, pc}",
        "bl #0xc0e3c60", "cmp r0, #0", "bne #0xc0e24fc",
        "lsls r2, r5, #2", "movs r1, #0", "mov r0, r6", "bl #0xc1b5ce0",
        "movs r2, #0", "ldr r3, [pc, #8]", "movs r0, #0", "strb r2, [r3]")
    literal(0x0C0E3C60, "ldr r3, [pc, #4]", 0x0CBC68, 0x200DEABC)
    ops(0x0C0E3C62, "ldrb r0, [r3]", "bx lr")
    ops(0x0C0E3564, "push {r3, lr}", "mov r3, r2", "ldr.w r2, [r0, #0xb5c]",
        "mov r0, r1", "mov r1, r3", "bl #0xc0e3c6c")
    literal(0x0C0E3C6C, "ldr r3, [pc, #0x32c]", 0x0CBF9C, 0x10624DD3)
    ops(0x0C0E3C72, "umull r3, r2, r3, r2", "lsr.w ip, r2, #9", "udiv lr, r1, ip",
        "vpush {d8, d9, d10, d11, d12}", "mls r2, ip, lr, r1",
        "sub sp, #0x24", "cmp r2, #0")
    need(grouping(4320, 48000) == (1080, 6, 180, 0), "reference count fixture")
    need(grouping(0, 48000) == (0, 6, 0, 0), "zero-count fixture")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence mismatch: {error}\n")
    print("Pilot reference: registered callback, byte count, stored worker rate and 12 data bytes")


if __name__ == "__main__":
    main()
