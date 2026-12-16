#!/usr/bin/env python3
"""Read-only proof of ordinary MCU/CP audio labels in one XIP region."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE, FLASH, CP_TEXT, CP = 0x0C018000, 0x2C018000, 0x01DCA8, 0x00200B80
SPANS = (
    (0x19EA2C, 0x19EA3F, "iir-hardware-generator-diagnostic-name"),
    (0x19EB68, 0x19EBBD, "spatial-and-frame-resize-diagnostic-names"),
    (0x19ECC0, 0x19ECD4, "anc-assist-init-diagnostic-name"),
    (0x19ECF8, 0x19ED16, "anc-assist-worker-diagnostic-name"),
    (0x19EDA8, 0x19EDCF, "anc-fir-leak-callback-diagnostic-name"),
    (0x19EE10, 0x19EE38, "anc-custom-leak-callback-diagnostic-name"),
    (0x19F07A, 0x19F091, "multi-eq-setter-diagnostic-name"),
    (0x1A18D0, 0x1A18E8, "anc-thread-names-with-shared-module-key"),
    (0x1A19A8, 0x1A19B1, "battery-prompt-repeat-timer-name"),
    (0x1A1AAC, 0x1A1AC9, "app-and-audio-worker-thread-names"),
)
TEXT = (
    (0x19EA2C, b"iir_coefs_generate", (0x0C0AD922,)),
    (0x19EB68, b"stereo_surround_init", (0x0C0DF49A,)),
    (0x19EB80, b"frame_resize_process_playback", (0x00209946,)),
    (0x19EBA0, b"frame_resize_process_capture", (0x002098CC,)),
    (0x19ECC0, b"app_anc_assist_init", (0x0C0F6128, 0x0C0F6130, 0x0C0F613A)),
    (0x19ECF8, b"app_anc_assist_thread_handler", (0x0C0F5EBA,)),
    (0x19EDA8, b"voice_assist_fir_anc_open_leak_peocess", (0x0C0F7B00,)),
    (0x19EE10, b"voice_assist_custom_leak_detect_peocess", (0x0C0F7EF2,)),
    (0x19F07A, b"ele_multi_eq_set_param", (0x0C10715E,)),
    (0x1A18D0, b"app_anc_assist", ()),
    (0x1A18E0, b"app_anc", ()),
    (0x1A19A8, b"QC_AMING", ()),
    (0x1A1AAC, b"app_thread", ()),
    (0x1A1AB8, b"app_audio_thread", ()),
)


def verify(d):
    def check(v, label):
        if not v:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        return addr-BASE if addr >= BASE else addr-CP+CP_TEXT

    def inst(a, mnemonic=None, imm=None, operand=None):
        p = off(a)
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        check(i is not None, f"decode at {a:#x}")
        if mnemonic is not None:
            check(i.mnemonic.split(".")[0] == mnemonic, f"{mnemonic} at {a:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {a:#x}")
        if operand is not None:
            check(i.op_str == operand, f"operands at {a:#x}")
        return i

    def lit(a, register=None):
        i = inst(a, "ldr")
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load {a:#x}")
        if register is not None:
            check(i.reg_name(i.operands[0].reg) == register, f"literal register at {a:#x}")
        return unpack_from("<I", d, off(((a+4)&~3)+op.mem.disp))[0]

    previous = 0x19E64A
    for start, end, name in SPANS:
        check(previous <= start < end <= 0x1A1BC0, f"disjoint extent for {name}")
        previous = end
        p = start
        rows = [(off, text, refs) for off, text, refs in TEXT if start <= off < end]
        check(rows, name)
        for i, (offset, text, refs) in enumerate(rows):
            text += b"\0"
            check(p == offset and d[p:p+len(text)] == text, f"NUL string at {offset:#x}")
            p += len(text)
            if i+1 < len(rows):
                aligned = (p+3)&~3
                check(not any(d[p:aligned]), f"internal alignment at {p:#x}")
                p = aligned
            for a in refs:
                check(lit(a, "r1") == FLASH+offset, f"diagnostic argument at {a:#x}")
        check(p == end, f"exact end of {name}")

    inst(0x0C0AD858, "cmp", 5)
    inst(0x0C0AD85A, "bne", 0x0C0AD920)
    inst(0x0C0AD926, "bl", 0x0C1B60C0)
    inst(0x0C107160, "bl", 0x0C1B54B0)
    inst(0x0C107164, "cmp", 0x238)
    inst(0x0C0DF25C, "ldrd", operand="sb, r5, [sp, #0x20]")
    inst(0x0C0DF260, "cmp", 1)
    inst(0x0C0DF26C, "bne", 0x0C0DF3D2)
    inst(0x0C0DF270, "cmp", 2)
    inst(0x0C0DF272, "beq", 0x0C0DF49A)
    inst(0x0C0DF49E, "bl", 0x0C1B60C0)
    inst(0x002098D2, "bl", 0x002B4A48)
    inst(0x0020994A, "bl", 0x002B4A48)
    for a in (0x0C0F612C, 0x0C0F6134, 0x0C0F613E, 0x0C0F5EBE,
              0x0C0F7B04, 0x0C0F7EF6):
        inst(a, "bl", 0x0C1B60C0)

    # "anc" is a second, overlapping pointer target, not a second stored string.
    check(d[0x1A18E4:0x1A18E8] == b"anc\0", "shared ANC suffix")
    for a, register in ((0x0C0F719E, "r4"), (0x0C0F7AF2, "r0"), (0x0C0F7DE2, "r0")):
        check(lit(a, register) == FLASH+0x1A18E4, f"shared key at {a:#x}")
    inst(0x0C0F71A4, "mov", operand="r0, r4")
    inst(0x0C0F71AC, "bl", 0x0C0F621C)
    inst(0x0C0F6224, "str", operand="r0, [r4, r3, lsl #3]")
    inst(0x0C0F7AF4, "bl", 0x0C0F61C4)
    inst(0x0C0F7DE8, "bl", 0x0C0F61C4)
    check(lit(0x0C0F61CA) == lit(0x0C0F6220) == 0x200E7204, "same registry array")
    inst(0x0C0F61D6, "ldr", operand="r0, [r6, r4, lsl #3]")
    inst(0x0C0F61DA, "bl", 0x0C1B5B60)
    inst(0x0C0F61E0, "bne", 0x0C0F61CE)
    inst(0x0C0F61E6, "ldr", operand="r0, [r4, #4]")

    for load, call, file, entry, name in (
        (0x0C0F6110, 0x0C0F6112, 0x205854, 0x0C0F5E51, 0x1A18D0),
        (0x0C0F8C1C, 0x0C0F8C1E, 0x205A50, 0x0C0F8739, 0x1A18E0),
        (0x0C0FF2A6, 0x0C0FF2A8, 0x206008, 0x0C0FF1DD, 0x1A1AAC),
        (0x0C101042, 0x0C101044, 0x206520, 0x0C100F75, 0x1A1AB8),
    ):
        check(lit(load, "r0") == FLASH+file, f"thread descriptor at {file:#x}")
        inst(call, "bl", 0x0C1ACC3C)
        check(unpack_from("<2I", d, file) == (entry, FLASH+name), f"thread entry and name at {file:#x}")
    inst(0x0C1ACC40, "ldr", operand="r0, [r2], #4")
    inst(0x0C1ACC44, "b", 0x0C1AEE1C)
    check(lit(0x0C0FC920, "r0") == FLASH+0x205E64, "battery-prompt timer descriptor")
    inst(0x0C0FC922, "bl", 0x0C1ACCD8)
    check(unpack_from("<5I", d, 0x205E64) == (0x0C0FC93D, FLASH+0x1A19A8, 0, 0, 0),
          "timer entry and name")
    inst(0x0C0FC946, "mov", 2000)
    inst(0x0C0FC94A, "bl", 0x0C0FC8FC)
    inst(0x0C0FC954, "movs", 0x4A)
    inst(0x0C0FC956, "b", 0x0C1AB140)

    for start, end, name in SPANS:
        print(f"{start:06x}..{end:06x} {end-start:3} {name}")
    print(f"{sum(b-a for a,b,_ in SPANS)} bytes, {len(TEXT)} strings and one shared suffix verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
