#!/usr/bin/env python3
"""Verify finite signed-16 capture admission, gain and the local PCM cursor helpers."""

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


def admission(count, n):
    next_count = count + 1
    return (next_count, True) if next_count < 16000//n else (0, False)


def scale_sample(w):
    return min(32767, max(-32768, 12*w))


def avail(write, cursor, cap):
    return (write-cursor) % cap


def keep_margin(write, cursor, cap):
    n = avail(write, cursor, cap)
    if n+512 > cap:
        return (cursor+512-cap+n)%cap
    return cursor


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
        (0x0C137936, 0x11F968, 0x2010F184),
        (0x0C137942, 0x11F96C, 0x2010F170),
        (0x0C137978, 0x11FAC8, 0x200CDAFC),
        (0x0C137984, 0x11FACC, 0x2010B950),
        (0x0C137996, 0x11FAD0, 0x2010B94C),
        (0x0C1379AA, 0x11FAD4, 0x2010B954),
        (0x0C137A82, 0x11FADC, 0x2010F170),
        (0x0C137A90, 0x11FAE4, 0x2010F16C),
        (0x0C13824E, 0x1202D4, 0x2010B950),
        (0x0C138262, 0x1202D8, 0x2010B94C),
        (0x0C1B5902, 0x19D90C, 0x0035E449),
        (0x0C1B59A2, 0x19D9AC, 0x0035E5DD),
    ):
        q = pc-XIP
        ins = next(dis.disasm(data[q:q+4], pc, count=1), None)
        need(ins is not None, f"literal load at {pc:#x}")
        op = ins.operands[-1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and ((pc+4)&~3)+op.mem.disp-XIP == off,
             f"literal operand at {pc:#x}")
        need(unpack_from("<I", data, off)[0] == expected, f"image word at {off:#x}")
    ops(0x0C138244, "movs r1, #1", "bl #0xc1a524c", "movs r0, #1", "ldrb r3, [r4]", "ldr r1, [pc, #0x84]", "cmp r3, #2",
        "it ne", "movne r3, #2", "mov.w r2, #0", "strb r0, [r1]", "mov r0, r5", "it ne", "strbne r3, [r4]",
        "ldr r3, [pc, #0x74]", "str r2, [r3]")
    ops(0x0C13797C, "ldrb r3, [r5, #0x11]", "cmp r3, #3", "beq.w #0xc137ab8", "ldr r2, [pc, #0x144]", "mov r7, r0",
        "ldrb r3, [r2]", "mov r6, r1", "cbz r3, #0xc1379aa", "mov.w r1, #0x3e80", "udiv r1, r1, r6", "ldr r0, [pc, #0x138]",
        "ldr r3, [r0]", "adds r3, #1", "cmp r3, r1", "str r3, [r0]", "blo.w #0xc137ac0", "movs r3, #0", "strb r3, [r2]", "str r3, [r0]")
    ops(0x0C137AC0, "mov r0, r6", "add sp, #0x14", "pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}")
    ops(0x0C1379AA, "ldr r3, [pc, #0x128]", "ldr r3, [r3]", "cbz r3, #0xc1379b6", "mov r1, r6", "mov r0, r7", "blx r3")
    ops(0x0C1379B6, "lsrs r4, r6, #1", "beq #0xc1379d4", "subs r2, r7, #2", "add.w r4, r2, r4, lsl #1",
        "ldrsh r3, [r2, #2]!", "add.w r3, r3, r3, lsl #1", "lsls r3, r3, #2", "ssat r3, #0x10, r3", "cmp r2, r4",
        "strh r3, [r2]", "bne #0xc1379c0")
    ops(0x0C1379E0, "mov r1, r7", "movs r3, #0", "mov r2, r6", "ldr r0, [pc, #0xf4]", "bl #0xc1b5d60")
    ops(0x0C137A54, "ldrb r3, [r5, #2]", "cbnz r3, #0xc137a7c")
    ops(0x0C137A7C, "ldr r0, [r5, #8]", "bl #0xc13792c", "ldr r3, [pc, #0x58]", "ldr r2, [r3, #8]", "add.w r3, r0, #0x200",
        "cmp r3, r2", "bls #0xc137a58", "ldr r3, [r5, #8]", "ldr r7, [pc, #0x50]", "add.w r4, r3, #0x200", "subs r4, r4, r2",
        "add r4, r0", "mov.w r1, #-1", "ldr r0, [r7]", "bl #0xc1acb04", "ldr r3, [r5, #0xc]", "ldr r0, [r7]", "udiv r2, r4, r3",
        "mls r4, r3, r2, r4", "str r4, [r5, #8]")
    ops(0x0C137942, "ldr r0, [pc, #0x28]", "bl #0xc1b5900", "cmp r4, r0", "itet hi", "rsbhi.w r4, r4, #0x7d00",
        "subls r4, r0, r4", "addhi r4, r4, r0")
    ops(0x0C137B0E, "mov r3, r7", "mov r2, r5", "mov r1, r4", "ldr r0, [pc, #0x28]", "bl #0xc1b59a0")
    for stub in (0x0C1B5900, 0x0C1B59A0):
        ops(stub, "push {r0}", "ldr r0, [pc, #8]", "mov ip, r0", "pop {r0}", "bx ip")
    ops(0x0035E448, "cbz r0, #0x35e44e", "ldr r0, [r0, #4]", "bx lr")
    ops(0x0035E5E6, "ldr r1, [r0, #4]", "mov lr, r2", "cmp r1, r3", "mov ip, r3", "bhi #0x35e61e", "blo #0x35e638")
    ops(0x0035E5FA, "sub.w r6, r3, ip", "cmp r6, lr", "blo #0x35e630")
    ops(0x0035E608, "mov r2, r6", "mov r0, r4", "bl #0x2b0298", "mov r2, r5", "mov r1, r7", "adds r0, r4, r6", "bl #0x2b0298",
        "movs r0, #0", "pop {r3, r4, r5, r6, r7, pc}")
    ops(0x0035E630, "add ip, lr", "sub.w r5, ip, r3", "b #0x35e608")
    ops(0x0035E638, "ldr r3, [r0, #8]", "add.w r5, ip, lr", "cmp r3, r5", "bhs #0x35e648", "subs r5, r5, r3", "cmp r1, r5",
        "blo #0x35e660", "ldr r7, [r0, #0x10]", "add.w r1, r7, ip", "b #0x35e5fa")

    for n, first in ((640, 25), (1920, 8)):
        count, gate = 0, True
        for k in range(1, first+1):
            count, gate = admission(count, n)
            need(gate == (k < first), f"crossing callback itself performs work: {n} bytes")
        need((count, gate) == (0, False), "admission state reset")
    need([scale_sample(x) for x in (-2731, -2730, 0, 2730, 2731)] == [-32768, -32760, 0, 32760, 32767], "signed16 saturation")
    need((avail(630, 1000, 32000), keep_margin(630, 1000, 32000), avail(630, 1142, 32000)) == (31630, 1142, 31488),
         "nominal local cursor adjustment")
    need(keep_margin(1800, 800, 32000) == 800, "cursor unchanged when margin is available")
    sink = bytearray(32000)
    ring = pack("<16000h", *range(-8000, 8000))
    n, i = 640, 31800
    a = min(n, len(ring)-i)
    sink[:a] = ring[i:i+a]
    sink[a:n] = ring[:n-a]
    need(a == 200 and sink[:n] == pack("<320h", *range(7900, 8000), *range(-8000, -7780)) and i == 31800,
         "ordinary signed16 split peek retains its input offset")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print("ordinary PCM16 admission, signed gain, cursor margin and split peek: OK")


if __name__ == "__main__":
    main()
