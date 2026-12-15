#!/usr/bin/env python3
"""Read-only 1.1.0.90 call-audio checks. No target execution or device access."""
import argparse
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_REG_PC, ARM_OP_IMM, ARM_OP_MEM

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"


def require(condition, label):
    if not condition:
        raise ValueError(f"Mismatch: {label}")


def offset(va):
    # XIP, flash data, RAM text/data, CP overlay slot 0 (text only).
    for start, stop, base in (
        (0x0C018000, 0x0C25C65C, 0),
        (0x2C018000, 0x2C25C65C, 0),
        (0x002B0200, 0x002B96F8, 0x20B0),
        (0x200B0200, 0x200B96F8, 0x20B0),
        (0x00200B80, 0x0020E290, 0x1DCA8),
    ):
        if start <= va < stop:
            return base + va - start
    raise ValueError(f"Unmapped address {va:#x}")


def verify(image):
    require(hashlib.sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def op(va, name, args=None):
        p = offset(va)
        ins = next(md.disasm(image[p:p + 4], va, count=1), None)
        require(ins is not None and ins.mnemonic.split(".")[0] == name, f"{va:#x} {name}")
        if args is not None:
            require(ins.op_str == args, f"{va:#x} {args} vs {ins.op_str}")
        return ins

    def imm(va, mnemonic, value):
        operand = op(va, mnemonic).operands[-1]
        require(operand.type == ARM_OP_IMM and operand.imm == value, f"{va:#x} immediate")

    def literal(va, value):
        m = op(va, "ldr").operands[1]
        require(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{va:#x} LDR literal")
        dest = offset((va & ~3) + 4 + m.mem.disp)
        word, = struct.unpack_from("<I", image, dest)
        if isinstance(value, bytes):
            require(image.startswith(value, offset(word)), f"{va:#x} name {value!r}")
        else:
            require(word == value, f"{va:#x} literal {word:#x}")

    # Stream 0 opens, callbacks, rate options and two initialization sites.
    literal(0x0C1A5040, b"af_stream_open\0")
    literal(0x0C1A94A2, 0x0C1A7949)
    literal(0x0C1A9520, 0x0C1A7ED9)
    for va in (0x0C1A94CC, 0x0C1A954A):
        imm(va, "bl", 0x0C1A4DC4)
    for va in (0x0C1A94AE, 0x0C1A9526):
        op(va, "str", "r3, [sp, #0x24]")
    for va, n in ((0x0C1A948A, 32000), (0x0C1A9490, 16), (0x0C1A951A, 24),
                  (0x0C1A95CE, 16000), (0x0C1A97C2, 8000), (0x0C1A97FC, 32000),
                  (0x0C1A97B4, 480), (0x0C1A9500, 960), (0x0C1A950E, 3840),
                  (0x0C1A95E0, 4), (0x0C1A95E2, 32000), (0x0C1A95EA, 16000),
                  (0x0C1A97D4, 4), (0x0C1A97DA, 16000), (0x0C1A97DE, 32000)):
        imm(va, "movs" if va in (0x0C1A9490, 0x0C1A951A, 0x0C1A95E0, 0x0C1A97D4) else "mov", n)
    op(0x0C1A949A, "rsb", "r1, r1, r1, lsl #4")
    imm(0x0C1A94A4, "lsls", 7)
    imm(0x0C1A97BE, "lsls", 1)
    for va in (0x0C1A94F0, 0x0C1A97AA):
        literal(va, 0x2013BF78)
    op(0x0C1A95E6, "strd", "r3, r2, [sp]")
    op(0x0C1A97E2, "str", "r0, [sp]")
    for va in (0x0C1A95F0, 0x0C1A97E4):
        imm(va, "bl", 0x0C0FFE88)
    literal(0x0C1000AA, b"voicebtpcm_pcm_audio_init\0")

    # ID 1/2 only in this dispatch, with a default of 1 for a zero selector.
    imm(0x0C1A93E8, "beq", 0x0C1A9798)
    imm(0x0C1A9798, "movs", 1)
    for va in (0x0C1A93EC, 0x0C1A979A, 0x0C1A9AC8):
        literal(va, 0x2013BEF8)
    imm(0x0C0FFFC2, "bl", 0x0C1A9AC8)
    imm(0x0C0FFFC6, "cmp", 1)
    imm(0x0C0FFFC8, "beq", 0x0C1000A2)
    imm(0x0C0FFFCA, "cmp", 2)
    imm(0x0C0FFFCC, "bne", 0x0C1000B2)
    literal(0x0C1000B6, b"[%s] %x is invalid sco codec type!")
    for ref, table, funcs in (
        (0x0C1000A2, 0x2C21E0C4, (0x0C100E00, 0x0C100E34, 0x0C100E54, 0x0C100E90)),
        (0x0C0FFFCE, 0x2C21E0B0, (0x0C100870, 0x0C100950, 0x0C1009A8, 0x0C100A50)),
    ):
        literal(ref, table)
        require(struct.unpack_from("<4I", image, offset(table)) == tuple(a | 1 for a in funcs),
                f"{table:#x} Thumb pointers")
    for va, name in ((0x0C100A30, b"msbc_encoder"), (0x0C100DDA, b"msbc_decoder"),
                     (0x0C100E7A, b"cvsd_encoder"), (0x0C100F46, b"cvsd_decoder")):
        literal(va, b"bt_sco_codec_" + name + b"\0")
    word, = struct.unpack_from("<I", image, offset(0x2C1A7EC4))
    require(word == 0x2C1C5328 and image.startswith(b"adjust_btpcm_msbc_tx\0", offset(word)),
            "literal, not a function")
    for va in (0x0C0FFFB6, 0x0C100122, 0x0C0FFDAC, 0x0C0FFB8E):
        literal(va, 0x200FE300)
    for va, args, call, reg in (
        (0x0C0FFFD6, "r3, [r3]", 0x0C0FFFDA, "r3"),
        (0x0C100126, "r3, [r3, #4]", 0x0C100128, "r3"),
        (0x0C0FFDBC, "r4, [r5, #8]", 0x0C0FFDBE, "r4"),
        (0x0C0FFB94, "r7, [r2, #0xc]", 0x0C0FFB9A, "r7"),
    ):
        op(va, "ldr", args)
        op(call, "blx", reg)
    for va in (0x0C1A7B58, 0x0C1A7D28):
        imm(va, "bl", 0x0C0FFC5C)
    imm(0x0C1A7F9A, "bl", 0x0C0FFB68)
    literal(0x0C0FFE32, b"process_uplink_bt_voice_frames\0")
    literal(0x0C0FFC24, b"process_downlink_bt_voice_frames\0")

    # Compute lengths from the multiply/shift sequences, not durations in log strings.
    literal(0x0C0FFE94, 0x10624DD3)
    op(0x0C0FFEC0, "smull", "r6, lr, ip, r0")
    op(0x0C0FFED6, "rsb", "r2, r2, lr, asr #6")
    op(0x0C0FFEDA, "rsb", "r2, r2, r2, lsl #4")
    literal(0x0C0FFED4, 0x200FE2FC)
    literal(0x0C0FFB76, 0x200FE2FC)
    for va in (0x0C0FFDBA, 0x0C0FFB96):
        op(va, "lsls", "r3, r3, #1")
    for va, rate, size, shift in (
        (0x0C100E58, 8000, 120, 6), (0x0C100E96, 8000, 120, 6),
        (0x0C1009AC, 16000, 240, 7), (0x0C100A56, 16000, 240, 7),
    ):
        literal(va, 0x88888889)
        mul = va + (6 if va == 0x0C100E58 else 4)
        require(op(mul, "umull").op_str.endswith(", r3"), "PCM length operand")
        imm(mul + 8, "lsrs", shift)
        samples = ((rate * 0x10624DD3) >> 38) * 15
        require(samples == size and (2 * samples * 0x88888889) >> (32 + shift) == 2,
                f"{rate} Hz block and unit count")
    imm(0x0C100A1A, "add", 240)
    imm(0x0C100F1C, "adds", 120)

    # All three duration arguments are 15, leading to two zero resize flags.
    imm(0x0C0FFF5C, "movs", 15)
    op(0x0C0FFF62, "mov", "r2, r3")
    op(0x0C0FFF68, "str", "r3, [sp]")
    imm(0x0C0FFF6A, "bl", 0x0C1002B8)
    op(0x0C10031A, "ldr", "r3, [sp, #0x40]")
    op(0x0C10031C, "cmp", "fp, r3")
    imm(0x0C10031E, "beq", 0x0C1003E2)
    op(0x0C1003E2, "cmp", "r6, fp")
    imm(0x0C1003E4, "mov", 0)
    imm(0x0C1003E8, "beq", 0x0C100418)
    for store, read, flag, call, direct in (
        (0x0C100418, 0x0C1004E6, 0x200FF318, 0x0C1004EC, 0x0C1001A0),
        (0x0C10041C, 0x0C100512, 0x200FF310, 0x0C100522, 0x0C0E1CF4),
    ):
        literal(store, flag)
        op(store + 2, "strb", "r3, [r2]")
        literal(read, flag)
        imm(call, "bl", direct)
    table = struct.unpack_from("<52I", image, 0x1C1414)
    require((table[26], table[39]) == (0x2C035CA8, 0x2C0433B8), "slot 0 text limits")
    imm(0x0C1A9430, "bl", 0x0C1A362C)
    imm(0x0C100500, "bl", 0x0C1B5BF0)
    imm(0x0C100530, "bl", 0x0C1B5770)
    literal(0x0C1B5BF2, 0x00209839)
    literal(0x0C1B5772, 0x002098F1)
    literal(0x002098CC, b"frame_resize_process_capture\0")
    literal(0x00209946, b"frame_resize_process_playback\0")

    # Signed 4-to-3+1 compaction, then separate inputs to Elevoc.
    imm(0x0C0FFC84, "lsrs", 1)
    imm(0x0C0FFCC0, "lsrs", 2)
    literal(0x0C0FFCBE, 0x200FE6FC)
    for va, disp in ((0x0C0FFCD0, -8), (0x0C0FFCDA, -14), (0x0C0FFCE4, -12), (0x0C0FFCEC, -10)):
        require(op(va, "ldrsh").operands[1].mem.disp == disp, "lane read")
    imm(0x0C0FFCD4, "adds", 8)
    imm(0x0C0FFCDE, "adds", 6)
    op(0x0C0FFCF0, "strh", "ip, [r1], #2")
    imm(0x0C0FFCF6, "bne", 0x0C0FFCD0)
    for va in (0x0C0FFD1E, 0x0C0FFE06):
        imm(va, "bl", 0x0C1004E4)
    for va in (0x0C0FFCA0, 0x0C0FFD94, 0x0C0FFBC0, 0x0C0FFC02):
        imm(va, "bl", 0x0C1B58D0)
    literal(0x0C1001A4, 0x55555556)
    literal(0x0C1001BA, 0x200FF31C)
    for va, dest in ((0x0C1001DA, 0x200FE904), (0x0C1001DE, 0x200FE704),
                     (0x0C1001E2, 0x200FEF04), (0x0C1001E6, 0x200FF104),
                     (0x0C1001E8, 0x200FED04)):
        literal(va, dest)
    literal(0x0C1001C0, 0x200D12D0)
    op(0x0C1001C4, "ldrh", "r0, [lr, r3, lsl #2]")
    literal(0x0C10022A, 0x2C21E0A0)
    require(struct.unpack_from("<4I", image, 0x2060A0) ==
            (0x200FE904, 0x200FE704, 0x200FEF04, 0x200FF104), "input order")
    literal(0x0C100228, 0x200FED04)
    literal(0x0C10022C, 0x200FEB04)
    imm(0x0C100250, "bl", 0x0C1B5710)
    imm(0x0C10026C, "bl", 0x0C1B5710)
    op(0x0C100256, "str", "r4, [r6]")
    literal(0x0C100268, 0x200FEF04)
    imm(0x0C1003AC, "bl", 0x0C1B5B80)
    literal(0x0C1B5B82, 0x002B2E61)
    literal(0x002B2E68, b"eve_plugin_xtm_ecns_dc\0")
    imm(0x002B2E8E, "bl", 0x002B2C58)
    literal(0x002B2C96, 0x20101754)
    op(0x002B2D2C, "str", "r0, [r6, #0xc]")
    literal(0x002B2D4A, b"elevoc_vocplus_initial  vocplus_ctl.algo_core->p_plugin_vtbl->process=%p")
    op(0x002B2D4C, "ldr", "r1, [r2, #8]")
    imm(0x0C100246, "bl", 0x0C1B57A0)
    literal(0x0C1B57A2, 0x002B2F71)
    literal(0x002B2F7A, 0x20101754)
    op(0x002B2F7E, "ldr", "r0, [r2, #0xc]")
    op(0x002B2F88, "ldr", "r4, [r4, #8]")
    op(0x002B2F8A, "blx", "r4")
    imm(0x0C0FFBDE, "bl", 0x0C0E109C)
    op(0x0C0E10C0, "ldrsh")
    imm(0x0C0E10C6, "lsls", 8)
    op(0x0C0E10C8, "str", "r4, [r3, #0x20]")
    imm(0x0C0FFBE6, "bl", 0x0C100510)
    op(0x0C0E1D74, "ssat", "r3, #0x18, r3")
    print("OK: CVSD/mSBC dispatch, 15 ms PCM, stream rates, resize flags, Elevoc and playback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
