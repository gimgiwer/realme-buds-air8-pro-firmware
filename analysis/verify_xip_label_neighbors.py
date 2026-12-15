#!/usr/bin/env python3
"""Verify seven main-XIP audio and sensor text spans without target execution."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE, FLASH = 0x0C018000, 0x2C018000
SPANS = (
    (0x1A632C, 0x1A6393, "xip-ecd-version-labels"),
    (0x1A85F8, 0x1A8615, "xip-anc-sync-index-diagnostic"),
    (0x1A86B0, 0x1A86CC, "xip-anc-null-result-diagnostic"),
    (0x1A86D4, 0x1A86E6, "xip-anc-fir-leak-registration-name"),
    (0x1A8710, 0x1A8723, "xip-anc-custom-leak-registration-name"),
    (0x1A99E4, 0x1A9A2E, "xip-capsensor-sdm-range-diagnostic"),
    (0x1A9A30, 0x1A9B0C, "xip-mcpp-startup-diagnostics"),
)

# Each exact string and its verified XIP LDR consumers.
LABELS = (
    (0x1A632C, b"OPLUS_REALME_AEQ_V2.2.12@2024-11-25-11-00!", (0x0C093D1A,)),
    (0x1A6358, b"[OPPO_AEQ_LOG] The algorithm(aeq_ecd_init) version is %s \n", (0x0C093D1C,)),
    (0x1A85F8, b"[%s] user (%d) not suppotted", (0x0C0F6260,)),
    (0x1A86B0, b"[%s] anc_assist_res is NULL", (0x0C0F7B02, 0x0C0F7EF4)),
    (0x1A86D4, b"fir_anc_open_leak", (0x0C0F7B18,)),
    (0x1A8710, b"custom_leak_detect", (0x0C0F7F38,)),
    (0x1A99E4, b"sdm initial val:%d too small or too big, exit calib_baseline_position !!!",
     (0x0C10F5CE, 0x0C10F5D6)),
    (0x1A9A30, b"[%s]:dsp_server:%d is error",
     (0x0C10F9EE, 0x0C10FA0A, 0x0C10FA26, 0x0C10FA46, 0x0C10FA5E)),
    (0x1A9A4C, b"[%s]:mutex init error", (0x0C10FAB0,)),
    (0x1A9A64, b"[%s] Error: The initialization parameters are inconsistent.", (0x0C10FC06,)),
    (0x1A9AA0, b"[%s]:mcpp client was not successfully initialized!", (0x0C10FCBE,)),
    (0x1A9AD4, b"%s: capture server is hung", (0x0C10FCAE,)),
    (0x1A9AF0, b"%s: playback server is hung", (0x0C10FCB6,)),
)


def verify(d):
    def check(value, label):
        if not value:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, mnemonic, imm=None, operands=None):
        p = a - BASE
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == mnemonic, f"{mnemonic} at {a:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {a:#x}")
        if operands is not None:
            check(i.op_str == operands, f"operands at {a:#x}")
        return i

    def literal(a):
        op = ins(a, "ldr").operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"PC-relative load at {a:#x}")
        return unpack_from("<I", d, ((a+4)&~3) + op.mem.disp - BASE)[0]

    for start, label, loads in LABELS:
        check(d[start:start+len(label)+1] == label + b"\0", f"text at {start:#x}")
        for a in loads:
            check(literal(a) == FLASH + start, f"label reference at {a:#x}")

    previous = 0x1A6329
    for start, end, name in SPANS:
        check(previous <= start < end <= 0x1ABC64, f"disjoint extent for {name}")
        previous = end
        p = start
        group = [(offset, text) for offset, text, _ in LABELS if start <= offset < end]
        check(group, f"text group for {name}")
        for i, (offset, text) in enumerate(group):
            check(p == offset, f"next text start in {name}")
            p += len(text) + 1
            check(p <= end, f"NUL within {name}")
            if i + 1 < len(group):
                aligned = (p+3)&~3
                check(aligned <= end and not any(d[p:aligned]), f"internal alignment in {name}")
                p = aligned
        check(p == end, f"exact end for {name}")

    # The ECD application calls the initializer, and the initializer passes the banner with the format.
    ins(0x0C0928CC, "bl", 0x0C093D18)
    ins(0x0C093D1A, "ldr", operands="r1, [pc, #0xc8]")
    ins(0x0C093D1C, "ldr", operands="r0, [pc, #0xc8]")
    ins(0x0C093D1E, "bl", 0x0C1B6260)

    # ANC assist: bound check, two shared null-result diagnostics, two names stored in the registrar.
    ins(0x0C0F624C, "cmp", 31)
    ins(0x0C0F6250, "bhi", 0x0C0F625C)
    ins(0x0C0F6254, "ldr", operands="r3, [r3, r0, lsl #2]")
    ins(0x0C0F6258, "ldr", operands="r0, [r3, #8]")
    ins(0x0C0F7AF8, "ldr", operands="r3, [r0, #4]")
    ins(0x0C0F7AFA, "cbz", 0x0C0F7B00)
    ins(0x0C0F7DEC, "ldr", operands="r3, [r0, #4]")
    ins(0x0C0F7DF0, "beq", 0x0C0F7EF2)
    ins(0x0C0F7B04, "bl", 0x0C1B60C0)
    ins(0x0C0F7EF6, "bl", 0x0C1B60C0)
    for a in (0x0C0F7B1E, 0x0C0F7F3E):
        ins(a, "mov", operands="r0, r4")
        ins(a+2, "bl", 0x0C0F621C)
    check(literal(0x0C0F6220) == 0x200E7204, "registration array")
    ins(0x0C0F6224, "str", operands="r0, [r4, r3, lsl #3]")
    ins(0x0C0F622C, "str", operands="r2, [r4, #4]")

    # Two strict calibration comparisons converge on the same text.
    for a, op, dest in (
        (0x0C10F4FE, "ble", 0x0C10F5D4), (0x0C10F50C, "bpl", 0x0C10F5D4),
        (0x0C10F558, "ble", 0x0C10F5CC), (0x0C10F566, "bpl", 0x0C10F5CC),
        (0x0C10F5D0, "bl", 0x0C1B60C0), (0x0C10F5D8, "bl", 0x0C1B60C0),
    ):
        ins(a, op, dest)

    # The audio setup initializes the client, installs its result callback and then checks readiness.
    ins(0x0C110516, "bl", 0x0C10FAD4)
    check(literal(0x0C11051A) == 0x0C1103F5, "result callback")
    ins(0x0C110522, "bl", 0x0C10FC28)
    for a in (0x0C10FB04, 0x0C10FB0E, 0x0C10FB18, 0x0C10FB22):
        ins(a, "bne", 0x0C10FC04)
    ins(0x0C10FAAC, "bne", 0x0C10FAA0)
    ins(0x0C10FC3A, "beq", 0x0C10FCBC)
    for a, dst in ((0x0C10FC54, 0x0C10FCAC), (0x0C10FC8C, 0x0C10FCB4)):
        ins(a, "movs", 1)
        ins(a+2, "bl", 0x0C1AD004)
        ins(a+6, "movw", 3002)
        ins(a+10, "adds", 1)
        ins(a+12, "cmp", operands="r4, r3")
        ins(a+14, "beq", dst)
    for a in (
        0x0C0F6262, 0x0C10F9F0, 0x0C10FA0C, 0x0C10FA28, 0x0C10FA48,
        0x0C10FA60, 0x0C10FAB2, 0x0C10FC08, 0x0C10FCB0, 0x0C10FCB8, 0x0C10FCC0,
    ):
        ins(a, "bl", 0x0C1B60C0)

    for start, end, name in SPANS:
        print(f"{start:06x}..{end:06x} {end-start:3} {name}")
    total = sum(end-start for start, end, _ in SPANS)
    print(f"{total} bytes and {len(LABELS)} referenced strings verified")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
