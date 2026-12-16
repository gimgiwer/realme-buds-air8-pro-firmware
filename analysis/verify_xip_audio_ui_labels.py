#!/usr/bin/env python3
"""Verify local audio label references and the separate playback volume starter."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
DATA = 0x2C018000
RAM1 = 0x002B0200 - 0x0020B0
RAM2 = 0x002B9B20 - 0x00B5A8

NAMES = (
    (0x1A0C28, b"audio_process_vol_start_impl", 0x18B824, 0x0C1A37E6),
    (0x1A0C48, b"audio_process_close", 0x18BBC0, 0x0C1A3BA6),
    (0x1A0C5C, b"audio_eq_set_cfg_full", 0x18B9D0, 0x0C1A39C8),
    (0x1A0C74, b"audio_process_iir_eq_mix", 0x18B8B8, 0x0C1A38AA),
    (0x1A0C90, b"audio_process_run", 0x015FD4, 0x002C452A),
    (0x1A0CA4, b"load_audio_cfg_from_audio_section", 0x18BC6C, 0x0C1A3C4E),
    (0x1A0CC8, b"af_stream_sw_gain_init", 0x18BCB8, 0x0C1A3CA6),
    (0x1A0CE0, b"af_stream_setup_internal", 0x18CD68, 0x0C1A4D36),
    (0x1A0CFC, b"af_stream_update_dma_buffer", 0x18C720, 0x0C1A46FE),
    (0x1A0D18, b"af_dma_irq_handler", 0x18C854, 0x0C1A4808),
)
ENTRIES = (
    (0x1A14EC, b"SPATIALON", 0x204EE8, 0x0C0EDC98),
    (0x1A14F8, b"SPATIALOFF", 0x204EF8, 0x0C0EDC9C),
    (0x1A1504, b"LOWEQON", 0x204F08, 0x0C0EDCA0),
    (0x1A150C, b"LOWEQOFF", 0x204F18, 0x0C0EDCA4),
)
OPS = """
0c12cfb4 b.w #0xc1a3830
0c1a3832 ldrb r3, [r0]
0c1a3834 cbz r3, #0xc1a383a
0c1a3836 movs r0, #0
0c1a3838 pop {r3, pc}
0c1a383a vldr s0, [r0, #4]
0c1a383e ldr r0, [r0, #8]
0c1a3840 bl #0xc1a3710
0c1a3844 movs r0, #0
0c1a3846 pop {r3, pc}
0c1a3710 vmov.f32 s15, #1.000000e+00
0c1a3714 vcmpe.f32 s0, s15
0c1a3718 vmrs apsr_nzcv, fpscr
0c1a371e bhi #0xc1a37da
0c1a3720 vcmpe.f32 s0, #0
0c1a3724 vmrs apsr_nzcv, fpscr
0c1a3728 blt #0xc1a37da
0c1a372a cmp r0, #0
0c1a372c beq #0xc1a37f2
0c1a3730 vldr s15, [r2]
0c1a3734 vsub.f32 s15, s0, s15
0c1a3738 vcmpe.f32 s15, #0
0c1a373c vmrs apsr_nzcv, fpscr
0c1a3740 bmi #0xc1a37c6
0c1a3746 vcmpe.f32 s15, s14
0c1a374a vmrs apsr_nzcv, fpscr
0c1a374e bmi #0xc1a37d4
0c1a375e ldr r3, [r3]
0c1a3760 movs r5, #0
0c1a3762 umull r4, r3, r4, r3
0c1a3766 lsrs r3, r3, #6
0c1a3768 mul r3, r0, r3
0c1a376c vmov s15, r3
0c1a3772 vcvt.f32.u32 s15, s15
0c1a3776 vldr s13, [r3]
0c1a377a vsub.f32 s14, s0, s13
0c1a377e vcmpe.f32 s14, #0
0c1a3782 vmrs apsr_nzcv, fpscr
0c1a3786 vcmpe.f32 s13, s0
0c1a378a it mi
0c1a378c vneg.f32 s14, s14
0c1a3790 vmrs apsr_nzcv, fpscr
0c1a3794 vmul.f32 s14, s15, s14
0c1a3798 ite mi
0c1a379a vmov.f32 s13, #1.000000e+00
0c1a379e vmov.f32 s13, #-1.000000e+00
0c1a37a2 vcvt.u32.f32 s14, s14
0c1a37aa vstr s14, [r3]
0c1a37ae vdiv.f32 s14, s13, s15
0c1a37b4 str r5, [r4]
0c1a37b6 vstr s0, [r2]
0c1a37ba vstr s14, [r3]
0c1a37c2 movs r0, #0
0c1a37ca vcmpe.f32 s15, s14
0c1a37ce vmrs apsr_nzcv, fpscr
0c1a37d2 ble #0xc1a3750
0c1a37d4 mov.w r0, #-1
0c1a37ee bl #0xc1b60c0
0c1a37f8 bl #0xc1b60c0
0c1b60c4 mov ip, r0
0c1b60c8 bx ip
002b4a96 bl #0x2b547c
002b55c8 b #0x2b55c8
0c1a4996 ldrb r3, [r5]
0c1a4998 cbz r3, #0xc1a49fe
0c1a499a bl #0xc1a3c74
0c1a3c78 mov.w r5, #0x3f800000
0c1a3c82 str r5, [r4, #8]
0c1a3c84 str r5, [r4, #0x10]
0c1a3c86 str r5, [r4, #0xc]
0c1a3c8c str r0, [r4, #0x2c]
0c1a3c8e cbz r0, #0xc1a3ca2
0c1a3c90 adds r6, #1
0c1a3c92 cmp r6, #5
0c1a3c94 str r5, [r4, #0x38]
0c1a3c96 str r5, [r4, #0x40]
0c1a3c98 str r5, [r4, #0x3c]
0c1a3c9a add.w r4, r4, #0x60
0c1a3c9e bne #0xc1a3c80
0c1a3ca0 pop {r3, r4, r5, r6, r7, pc}
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def decode(addr):
        base = XIP if addr >= XIP else RAM2 if addr >= 0x002B9B20 else RAM1
        p = addr - base
        return next(md.disasm(data[p:p+4], addr, count=1), None)

    def inst(addr, mnemonic, operands):
        i = decode(addr)
        need(i is not None and (i.mnemonic, i.op_str) == (mnemonic, operands), f"{addr:#x} {mnemonic} {operands}")

    def literal(load, p, expected):
        i = decode(load)
        need(i is not None and i.mnemonic.split(".")[0] in ("ldr", "vldr"), f"{load:#x} LDR")
        op = i.operands[1]
        base = XIP if load >= XIP else RAM2
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
             and ((load+4)&~3)+op.mem.disp-base == p, f"{load:#x} literal reference")
        need(unpack_from("<I", data, p)[0] == expected, f"{p:#x} literal data")

    for line in OPS.strip().splitlines():
        p, mnemonic, operands = line.split(maxsplit=2)
        inst(int(p, 16), mnemonic, operands)

    def name_at(p, name):
        need(data[p:p+len(name)+1] == name+b"\0", f"{p:#x} NUL-terminated label")

    for p, name, pool, load in NAMES:
        name_at(p, name)
        literal(load, pool, DATA+p)
    for p, name, row, leaf in ENTRIES:
        name_at(p, name)
        label_a, label_b = unpack_from("<2I", data, row)
        need(label_a == label_b == DATA+p and unpack_from("<I", data, row+12)[0] == leaf+1, f"{row:#x} label/leaf")
        inst(leaf, "movs", "r0, #1")
        inst(leaf+2, "bx", "lr")

    for load, pool, word in (
        (0x0C1A372E, 0x18B7FC, 0x200CE11C),
        (0x0C1A3742, 0x18B800, 0x358637BD),
        (0x0C1A375A, 0x18B804, 0x200CE118),
        (0x0C1A375C, 0x18B808, 0x10624DD3),
        (0x0C1A3770, 0x18B80C, 0x200CE114),
        (0x0C1A37A6, 0x18B810, 0x20135964),
        (0x0C1A37A8, 0x18B814, 0x20135960),
        (0x0C1A37B2, 0x18B818, 0x20135968),
        (0x0C1A37C6, 0x18B81C, 0xB58637BD),
        (0x0C1A3C7C, 0x18BCB0, 0x201364B4),
        (0x0C1B60C2, 0x19E0CC, 0x002B4A49),
    ):
        literal(load, pool, word)

    def f32(n):
        return unpack("<f", pack("<f", n))[0]

    for rate in (0, 999, 1000, 44100, 48000, 95999, 96000, 0xFFFFFFFF):
        need(rate*0x10624DD3 >> 38 == rate//1000, f"rate division at {rate}")
    k = (44100*0x10624DD3 >> 38)*50
    need(k == 2200 and int(f32(k*abs(0.75-0.5))) == 550, "finite ramp length example")
    need(f32(1/k) == unpack("<f", bytes.fromhex("0f50ee39"))[0], "finite ramp step example")
    need(sum(len(row[1])+1 for row in NAMES+ENTRIES)+64 == 345, "typed byte total")
    print("Audio labels, inert local leaves, volume starter and 345 typed bytes verified")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
