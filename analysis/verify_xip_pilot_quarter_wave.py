#!/usr/bin/env python3
"""Check the ordinary local quarter-wave lookup; do not generate or play audio."""
from argparse import ArgumentParser
from hashlib import sha256
from math import pi, sin
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

XIP = 0x0C018000


def need(test, message):
    if not test:
        raise ValueError(message)


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256 mismatch")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(addr, opcode, args=None):
        ins = next(md.disasm(d[addr-XIP:addr-XIP+4], addr, 1), None)
        need(ins and ins.mnemonic.removesuffix(".w") == opcode, f"{opcode} at {addr:#x}")
        if args is not None:
            need(ins.op_str == args, f"{addr:#x} expected {args}, got {ins.op_str}")
        return ins

    def seq(addr, ops):
        for text in ops.split("; "):
            op, _, args = text.partition(" ")
            addr += insn(addr, op, args).size
        return addr

    def word(addr, dest, off, expected, opcode="ldr"):
        ins = insn(addr, opcode)
        op = ins.operands[1]
        need(ins.reg_name(ins.operands[0].reg) == dest, f"destination at {addr:#x}")
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal at {addr:#x}")
        need(((addr+4) & ~3)+op.mem.disp-XIP == off, f"literal offset {off:#x}")
        need(unpack_from("<I", d, off)[0] == expected, f"literal value at {off:#x}")

    word(0x0C0F7138, "r3", 0x0DF14C, 0x200F102C)
    seq(0x0C0F713A, "mov r2, r1; ldr r3, [r3]; cbz r3, #0xc0f7148; mov r1, r0; mov r0, r3; b #0xc0e24f0; bx lr")
    seq(0x0C0E24F2, "ldr r3, [r0, #0x2c]; mov r4, r0; mov r6, r1; mov r5, r2; cbz r3, #0xc0e250e")
    seq(0x0C0E24FC, "ldr r0, [r4, #0x648]; cbz r0, #0xc0e2516; mov r2, r5; mov r1, r6; bl #0xc0e3564")
    seq(0x0C0E250E, "bl #0xc0e3c60; cmp r0, #0; bne #0xc0e24fc; lsls r2, r5, #2; movs r1, #0; mov r0, r6; bl #0xc1b5ce0")
    word(0x0C0E2522, "r3", 0x0CA52C, 0x200F6CB8)
    seq(0x0C0E2520, "movs r2, #0")
    seq(0x0C0E2524, "movs r0, #0; strb r2, [r3]")
    seq(0x0C0E3566, "mov r3, r2; ldr r2, [r0, #0xb5c]; mov r0, r1; mov r1, r3; bl #0xc0e3c6c")
    word(0x0C0E3C60, "r3", 0x0CBC68, 0x200DEABC)
    seq(0x0C0E3C62, "ldrb r0, [r3]; bx lr")

    insn(0x0C0E3BB6, "movs", "r0, #0")
    word(0x0C0E3BCA, "r4", 0x0CBC24, 0x200DEAC0)
    insn(0x0C0E3BCC, "str", "r0, [r4]")
    word(0x0C0E3BD8, "r4", 0x0CBC30, 0x200CA778)
    insn(0x0C0E3BDA, "vstr", "s0, [r4]")
    word(0x0C0E3C94, "r3", 0x0CBFA0, 0x200CA784)
    word(0x0C0E3CB4, "s3", 0x0CBFAC, 0x38D1B717, "vldr")
    word(0x0C0E3CD6, "r3", 0x0CBFC4, 0x200DEAB8)
    word(0x0C0E3CDE, "r3", 0x0CBFCC, 0x200CA780)
    word(0x0C0E3CE6, "r3", 0x0CBFD0, 0x200CA778)
    word(0x0C0E3CF0, "r3", 0x0CBFD4, 0x200CA774)
    for addr, dest in ((0x0C0E3C9A, "s4"), (0x0C0E3CDA, "s2"), (0x0C0E3CE2, "s10"),
                       (0x0C0E3CEC, "s5"), (0x0C0E3CF4, "s6")):
        insn(addr, "vldr", dest + ", [r3]")
    word(0x0C0E3D2A, "r3", 0x0CBFF8, 0x200DEAC0)
    word(0x0C0E3D2C, "r6", 0x0CBFFC, 0x200DEABC)
    insn(0x0C0E3D2E, "ldr", "r3, [r3]")
    word(0x0C0E3D30, "r8", 0x0CC004, 0x2C21C368)
    need(0x2C21C368-0x2C018000 == 0x204368, "flash alias")

    seq(0x0C0E3D6C, "cmp r3, #0x176; ble #0xc0e3f5a; rsb r1, r3, #0x1f4; ldr r1, [r8, r1, lsl #2]")
    seq(0x0C0E3D7C, "adds r3, #1; rsbs r1, r1, #0; vmov s15, r1; vcvt.f32.s32 s15, s15; cmp r3, #0x1f4")
    insn(0x0C0E3D8C, "it", "ge")
    need(d[0x0CBD8E:0x0CBD90] == bytes.fromhex("0023"), "phase reset immediate")
    seq(0x0C0E3D90, "vmul.f32 s15, s5, s15; cbz r5, #0xc0e3dd0")
    seq(0x0C0E3F5A, "cmp r3, #0xf9; ble #0xc0e3f7e; sub r1, r3, #0xfa; ldr r1, [r8, r1, lsl #2]")
    seq(0x0C0E3F66, "rsbs r1, r1, #0; vmov s15, r1; vcvt.f32.s32 s15, s15; vmul.f32 s15, s5, s15; adds r3, #1; b #0xc0e3d94")
    seq(0x0C0E3F7E, "cmp r3, #0x7c; ble #0xc0e410c; rsb r1, r3, #0xfa; add r1, r8, r1, lsl #2; vldr s15, [r1]; vcvt.f32.s32 s15, s15; b #0xc0e3f70")
    seq(0x0C0E410C, "ldr r1, [r8, r3, lsl #2]; vmov s15, r1; vcvt.f32.s32 s15, s15; b #0xc0e3f70")
    insn(0x0C0E3D9E, "ldrsh", "r1, [sl, r4, lsl #1]")
    insn(0x0C0E3DAC, "vadd.f32", "s15, s15, s11")
    seq(0x0C0E3DD0, "vmul.f32 s11, s6, s10; cmp ip, #1; vmul.f32 s15, s11, s15")
    seq(0x0C0E3EE8, "adds r2, #1; cmp lr, r2; add r0, r7; bhi #0xc0e3d3e")
    word(0x0C0E3F10, "r2", 0x0CBFF8, 0x200DEAC0)
    insn(0x0C0E3F12, "str", "r3, [r2]")
    for addr in (0x0C0E4260, 0x0C0E427A):
        insn(addr, "bl", "#0xc1b60c0")

    table = unpack_from("<126i", d, 0x204368)
    need(table == tuple(round((0.014*2**23)*sin(i*pi/250)) for i in range(126)), "all 126 table words")
    used, values = set(), []
    for p in range(500):
        index = p if p < 125 else 250-p if p < 250 else p-250 if p < 375 else 500-p
        used.add(index)
        values.append(table[index] if p < 250 else -table[index])
    need(used == set(range(126)), "lookup extent")
    need(values[:250] == [-x for x in values[250:]], "opposite half periods")
    need(values[::125] == [0, 117441, 0, -117441] and values[-1] == -1476, "quadrant boundaries")
    print("Verified 126 stored table values and 500 local phase positions; no playback claim.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    try:
        verify(parser.parse_args().image.read_bytes())
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
