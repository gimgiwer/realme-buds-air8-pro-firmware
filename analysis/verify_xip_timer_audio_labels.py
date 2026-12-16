#!/usr/bin/env python3
"""Check bounded XIP timer and audio diagnostics without running firmware."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE, FLASH, CP_TEXT, CP = 0x0C018000, 0x2C018000, 0x01DCA8, 0x00200B80
SPANS = (
    (0x1A6394, 0x1A6516, "hwtimer-lifecycle-diagnostic-formats"),
    (0x1A6714, 0x1A6737, "key-debounce-allocation-diagnostic"),
    (0x1A76CC, 0x1A774F, "opus-wrapper-diagnostic-labels"),
    (0x1A79E4, 0x1A7A77, "dynamic-eq-and-spatial-diagnostics"),
    (0x1A7AA4, 0x1A7B1F, "cp-pcm-reblocking-diagnostic-formats"),
)

# Exact bytes and confirmed load destinations. These are diagnostic arguments.
TEXT = (
    (0x1A6394, b"HWTIMER collapsed: irq when active is null", ((0x0C094B9A, "r0"),)),
    (0x1A63C0, b"HWTIMER collapsed: irq occurred too early", ((0x0C094BB4, "r0"),)),
    (0x1A63EC, b"HWTIMER-START collapsed: cur=%u active=%u", ((0x0C094C80, "r0"),)),
    (0x1A6418, b"HWTIMER-ALLOC: Invalid state: %d", ((0x0C094D18, "r0"),)),
    (0x1A643C, b"HWTIMER-STOP collapsed: cur=%u active=%u", ((0x0C094F24, "r0"),)),
    (0x1A6468, b"HWTIMER-STOP collapsed: elapsed=%u active=%u", ((0x0C094F1C, "r0"),)),
    (0x1A6498, b"HWTIMER-STOP collapsed: active timer 0x%08x not in list 0x%08x", ((0x0C094E4E, "r0"),)),
    (0x1A64D8, b"HWTIMER-STOP collapsed: fired timer 0x%08x not in list 0x%08x", ((0x0C094E92, "r0"),)),
    (0x1A6714, b"Failed to alloc key debounce timer", ((0x0C0968D4, "r0"),)),
    (0x1A76CC, b"opus_encoder_run_no_head", ((0x0C0B3FFC, "r1"),)),
    (0x1A76E8, b"[%s](%d)enc fail, %d, (%p,%p,%d,%p,%d)", ((0x0C0B3FFA, "r0"), (0x0C0B40A8, "r0"))),
    (0x1A7710, b"opus_encoder_run_with_head", ((0x0C0B4084, "r1"), (0x0C0B40B6, "r1"))),
    (0x1A772C, b"[%s](%d)outByte not enough (%d,%d)", ((0x0C0B4086, "r0"),)),
    (0x1A79E4, b"st->frame_size (%d) != pcm_len (%d) / sw_ch_num (%d)", ((0x0C0DEEE8, "r0"),)),
    (0x1A7A1C, b"dynamic_eq_process", ((0x0C0DEEDE, "r1"),)),
    (0x1A7A30, b"[%s] %d bits is not supported", ((0x0C0DEEE0, "r0"),)),
    (0x1A7A50, b"%s not support ap+cp under stereo mode", ((0x0C0DF49C, "r0"),)),
    (0x1A7AA4, b"[%s] pcm_len(%d) != frame_size(%d) * channel(%d)", ((0x002098CE, "r0"),)),
    (0x1A7AD8, b"[%s] capture resize not enabled.", ((0x002098D8, "r0"),)),
    (0x1A7AFC, b"[%s] pcm_len(%d) != frame_size(%d)", ((0x00209948, "r0"),)),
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
            check(i.reg_name(i.operands[0].reg) == register, f"literal destination at {a:#x}")
        return unpack_from("<I", d, off(((a+4)&~3)+op.mem.disp))[0]

    previous = 0x1A6393
    for start, end, name in SPANS:
        check(previous <= start < end <= 0x1A85F8, name)
        previous = end
        p = start
        rows = [(o, t, refs) for o, t, refs in TEXT if start <= o < end]
        check(rows, name)
        for i, (offset, text, refs) in enumerate(rows):
            text += b"\0"
            check(p == offset and d[p:p+len(text)] == text, f"exact text at {offset:#x}")
            p += len(text)
            if i+1 < len(rows):
                aligned = (p+3)&~3
                check(not any(d[p:aligned]), f"internal alignment at {p:#x}")
                p = aligned
            for addr, reg in refs:
                check(lit(addr, reg) == FLASH+offset, f"literal argument at {addr:#x}")
        check(p == end, f"exact NUL end of {name}")

    # The timer setup links slots, terminates the list, and initializes separate queues.
    inst(0x0C094944, "bl", 0x0C094C90)
    init_second = lit(0x0C094C9A, "r3")
    base = lit(0x0C094CB2, "r3")
    check(base == 0x200D831C and init_second-base == 20, "timer pool base and second record")
    inst(0x0C094CA0, "add", 0x118)
    inst(0x0C094CA4, "strb", operand="r2, [r3, #-0x14]")
    inst(0x0C094CA8, "str", operand="r3, [r3, #-0x10]")
    inst(0x0C094CAC, "adds", 20)
    inst(0x0C094CB0, "bne", 0x0C094CA4)
    check(0x118//20+1 == 15, "14 links followed by one terminal record")
    inst(0x0C094CB8, "str", operand="r2, [r3, #0x11c]")
    inst(0x0C094CBC, "strd", operand="r3, r2, [r3, #0x12c]")
    inst(0x0C094CC0, "str", operand="r2, [r3, #0x134]")
    check(lit(0x0C094CB6, "r1") == 0x0C094AC1, "timer IRQ callback pointer")
    inst(0x0C094CC4, "b", 0x0C09875C)
    inst(0x0C094CEE, "cbz", 0x0C094D10)
    inst(0x0C094CFE, "cbnz", 0x0C094D16)
    inst(0x0C094D04, "strd", operand="r3, r1, [r0, #0xc]")
    inst(0x0C094D0A, "strb", operand="ip, [r0]")
    for a in (0x0C094B9C, 0x0C094BB6, 0x0C094C82, 0x0C094D1A,
              0x0C094F26, 0x0C094F1E, 0x0C094E50, 0x0C094E94):
        inst(a, "bl", 0x0C1B60C0)

    # Startup and normal debounce handlers occupy the same callback slot/handle.
    inst(0x0C0FCC90, "b", 0x0C096820)
    check(lit(0x0C096826, "r5") == 0x200D85FC, "application key receiver slot")
    inst(0x0C096832, "str", operand="r1, [r5]")
    inst(0x0C09683E, "cbz", 0x0C096894)
    check(lit(0x0C096868, "r0") == 0x0C09667D, "startup callback")
    inst(0x0C09686A, "bl", 0x0C094CDC)
    check(lit(0x0C0968A6, "r0") == lit(0x0C0966AE, "r1") == 0x0C096329, "normal callback")
    inst(0x0C0968A8, "bl", 0x0C094CDC)
    for a in (0x0C09686E, 0x0C0968AE, 0x0C0966A8):
        check(lit(a) == 0x200D85F8, "shared debounce handle")
    inst(0x0C096870, "str", operand="r0, [r5]")
    inst(0x0C0968B2, "str", operand="r3, [r5]")
    inst(0x0C0968BC, "cbz", 0x0C0968D4)
    inst(0x0C0968D6, "bl", 0x0C1B60C0)
    inst(0x0C0966B0, "bl", 0x0C094DA0)
    inst(0x0C094DD4, "strd", operand="r1, r2, [r3, #0xc]")

    # Two local Opus wrappers call one encoder, but only one reserves its own prefix.
    inst(0x0C0B3FCE, "bl", 0x0C0B8F30)
    inst(0x0C0B4032, "bl", 0x0C0B8F30)
    inst(0x0C0B4024, "subs", 8)
    inst(0x0C0B402C, "adds", 8)
    inst(0x0C0B4040, "strb", operand="r3, [r4]")
    inst(0x0C0B404A, "strb", operand="r5, [r4, #3]")
    inst(0x0C0B4060, "adds", 8)
    inst(0x0C0B4070, "str", operand="r5, [r7]")
    inst(0x0C0B3FFE, "blx", operand="r4")
    inst(0x0C0B408A, "blx", operand="r4")

    inst(0x0C0DE832, "cmp", 16)
    inst(0x0C0DE838, "cmp", 24)
    inst(0x0C0DEEE2, "bl", 0x0C1B60C0)
    inst(0x0C0DEEEA, "bl", 0x0C1B60C0)
    inst(0x0C0DF272, "beq", 0x0C0DF49A)
    inst(0x0C0DF49E, "bl", 0x0C1B60C0)
    for a in (0x002098D2, 0x002098DA, 0x0020994A):
        inst(a, "bl", 0x002B4A48)

    for a, b, label in SPANS:
        print(f"{a:06x}..{b:06x} {b-a:3} {label}")
    print(f"{sum(b-a for a,b,_ in SPANS)} bytes and {len(TEXT)} diagnostic strings verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
