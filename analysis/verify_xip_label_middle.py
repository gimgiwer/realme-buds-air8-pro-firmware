#!/usr/bin/env python3
"""Verify audio/voice labels in one main-XIP gap without executing firmware."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH, CP_TEXT, CP = 0x0C018000, 0x2C018000, 0x01DCA8, 0x00200B80
SPANS = (
    (0x1A296C, 0x1A298C, "cp-vmul-single-element-diagnostic"),
    (0x1A2994, 0x1A29A5, "capsensor-thread-name"),
    (0x1A3FAC, 0x1A400C, "voice-thread-and-timeout-names"),
)
TEXT = (
    (0x1A296C, b"op_vmul_run: input 0 size = 1!\n"),
    (0x1A2994, b"capsensor_thread"),
    (0x1A3FAC, b"ai_thread"),
    (0x1A3FB8, b"APP_AI_VOICE_MIC_TIMEOUT"),
    (0x1A3FD4, b"ai_voice"),
    (0x1A3FE0, b"APP_AI_REV_QUEUE_RESET_TIMEOUT"),
    (0x1A4000, b"voice_share"),
)


def verify(d):
    def check(v, label):
        if not v:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        return addr-XIP if addr >= XIP else addr-CP+CP_TEXT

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

    def lit(a):
        op = inst(a, "ldr").operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load at {a:#x}")
        return unpack_from("<I", d, off(((a+4)&~3)+op.mem.disp))[0]

    for start, end, name in SPANS:
        rows = [(p, text) for p, text in TEXT if start <= p < end]
        check(rows and rows[0][0] == start, name)
        p = start
        for idx, (offset, text) in enumerate(rows):
            text += b"\0"
            check(p == offset and d[p:p+len(text)] == text, f"known string at {offset:#x}")
            p += len(text)
            if idx+1 < len(rows):
                aligned = (p+3)&~3
                check(not any(d[p:aligned]), f"internal alignment at {p:#x}")
                p = aligned
        check(p == end, f"exact end of {name}")

    # CP0 loads an MCU-flash C string on an equality check and rejoins the zero return.
    inst(0x002096C2, "ldr", operand="r3, [r4, #0x18]")
    inst(0x002096C6, "ldrh", operand="r3, [r3, #0xc]")
    inst(0x002096C8, "cmp", 1)
    inst(0x002096CA, "beq", 0x002096D2)
    check(lit(0x002096D2) == FLASH+0x1A296C, "CP-to-XIP diagnostic text")
    inst(0x002096D4, "bl", 0x002B2A70)
    for a in (0x002096CC, 0x002096D8):
        inst(a, "movs", 0, "r0, #0")
        inst(a+4, "pop", operand="{r4, r5, pc}")

    # RTOS thread and timer wrapper reads the odd entry first, then passes attributes.
    for load, call, file, entry, name, stack, size, priority in (
        (0x0C10B8EE, 0x0C10B8F0, 0x207444, 0x0C10B725, 0x1A2994, 0x20102108, 0x800, 40),
        (0x0C136B32, 0x0C136B36, 0x208C48, 0x0C136A29, 0x1A3FAC, 0x2010A938, 0x1000, 32),
        (0x0C1378CC, 0x0C1378CE, 0x208D44, 0x0C1382E9, 0x1A3FD4, 0x2010B968, 0x3800, 32),
        (0x0C1390C8, 0x0C1390CA, 0x208E1C, 0x0C139429, 0x1A4000, 0x201109E0, 0xC00, 32),
    ):
        check(lit(load) == FLASH+file, f"thread descriptor load at {load:#x}")
        inst(call, "bl", 0x0C1ACC3C)
        check(unpack_from("<8I", d, file) == (entry, FLASH+name, 0, 0, 0, stack, size, priority),
              f"thread descriptor at {file:#x}")
    inst(0x0C1ACC40, "ldr", operand="r0, [r2], #4")
    inst(0x0C1ACC44, "b", 0x0C1AEE1C)
    for load, call, file, entry, name in (
        (0x0C136B44, 0x0C136B46, 0x208C70, 0x0C1369E1, 0x1A3FB8),
        (0x0C138668, 0x0C13866A, 0x208DA4, 0x0C1385E9, 0x1A3FE0),
    ):
        check(lit(load) == FLASH+file, f"timer descriptor load at {load:#x}")
        inst(call, "bl", 0x0C1ACCD8)
        check(unpack_from("<5I", d, file) == (entry, FLASH+name, 0, 0, 0),
              f"timer descriptor at {file:#x}")
    inst(0x0C1ACCDC, "ldr", operand="r0, [r3], #4")
    inst(0x0C1ACCE0, "b", 0x0C1AD36C)

    # Type-2 worker branch restarts the mic timer, but expiry dispatches rather than closes capture.
    check(lit(0x0C136AF4) == lit(0x0C136A36) == 0x2010A930, "same mic timer handle")
    inst(0x0C136B4A, "str", operand="r0, [r4]")
    inst(0x0C136A76, "cmp", 2)
    inst(0x0C136A80, "ldrb", operand="r2, [r3, #0x32]")
    inst(0x0C136A86, "beq", 0x0C136A8C)
    inst(0x0C136A88, "ldrb", operand="r3, [r3, #7]")
    inst(0x0C136A8A, "cbz", 0x0C136AAC)
    inst(0x0C136A9C, "bl", 0x0C1AD3BC)
    inst(0x0C136AA0, "movw", 15000)
    inst(0x0C136AA8, "bl", 0x0C1AD398)
    inst(0x0C1369E8, "cmp", 1)
    inst(0x0C1369EA, "bhi", 0x0C136A18)
    inst(0x0C136A0E, "movs", 0x17)
    inst(0x0C136A14, "bl", 0x0C136794)
    inst(0x0C1367DE, "cmp", operand="r1, r7")
    inst(0x0C1367E6, "ldr", operand="r3, [r3, #4]")
    inst(0x0C1367F0, "blx", operand="r3")

    # The other callback clears and reinitializes the same buffer as its own setup.
    inst(0x0C1385EA, "mov", 4096)
    check(lit(0x0C1385EE) == lit(0x0C138624) == lit(0x0C13862A) == 0x2010F598,
          "queue backing address")
    inst(0x0C1385F2, "movs", 0)
    inst(0x0C1385F6, "bl", 0x0C1B5CE0)
    check(lit(0x0C138602) == lit(0x0C138630) == 0x20110598, "queue descriptor address")
    inst(0x0C138604, "b", 0x0C1B6320)
    inst(0x0C138632, "bl", 0x0C1B6320)
    check(lit(0x0C1379E6) == 0x2010F170, "separate PCM ring")

    for start, end, name in SPANS:
        print(f"{start:06x}..{end:06x} {end-start:3} {name}")
    print(f"{sum(b-a for a,b,_ in SPANS)} bytes and {len(TEXT)} strings verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
