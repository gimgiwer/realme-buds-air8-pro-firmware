#!/usr/bin/env python3
"""Verify local playback timer and AudioFlinger worker names without firmware execution."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE, FLASH = 0x0C018000, 0x2C018000
SPANS = (
    (0x1A4514, 0x1A4556, "a2dp-slot-2-playback-timer-names"),
    (0x1A4638, 0x1A467A, "a2dp-slot-1-playback-timer-names"),
    (0x1A46DC, 0x1A471E, "a2dp-slot-0-playback-timer-names"),
    (0x1A5844, 0x1A5866, "audio-flinger-rtos-worker-names"),
    (0x1A58E4, 0x1A58F9, "multipoint-playback-window-timer-name"),
)
# slot, delay label, recheck label, delay constructor load, recheck constructor load
DEV_TIMERS = (
    (0, 0x1A46DC, 0x1A46FC, 0x0C14C072, 0x0C14C064),
    (1, 0x1A4638, 0x1A4658, 0x0C14C0DA, 0x0C14C0CC),
    (2, 0x1A4514, 0x1A4534, 0x0C14C006, 0x0C14BFF8),
)
FLINGER = (
    (0x1A5844, b"audio_flinger_cap", 0x20BA3C, 0x0C1A5B25, 0x20136D70, 40, 0x0C1A4A52),
    (0x1A5858, b"audio_flinger", 0x20BA64, 0x0C1A5AE5, 0x20139570, 48, 0x0C1A4A2E),
)


def verify(d):
    def check(v, label):
        if not v:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(a, mnemonic=None, imm=None, operand=None):
        p = a-BASE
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
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load at {a:#x}")
        if register is not None:
            check(i.reg_name(i.operands[0].reg) == register, f"literal destination at {a:#x}")
        return unpack_from("<I", d, ((a+4)&~3)+op.mem.disp-BASE)[0]

    text_by_offset = {i: name for i, name, *_ in FLINGER}
    text_by_offset[0x1A58E4] = b"APP_MULTIPOINT_TIMER"
    for slot, delay, recheck, a0, a1 in DEV_TIMERS:
        text_by_offset[delay] = f"APP_A2DP_DELAY_PLAY_A2DP_TIMER{slot}".encode()
        text_by_offset[recheck] = f"APP_CHECK_A2DP_RESTERAMING_TIMER{slot}".encode()
        for a, record, callback, label, field in (
            (a0, 0x209C98+slot*20, 0x0C1A2CF1, delay, 0x160),
            (a1, 0x209CD4+slot*20, 0x0C1A0BA5, recheck, 0x158),
        ):
            check(lit(a, "r0") == FLASH+record, f"timer descriptor bound at {a:#x}")
            check(unpack_from("<5I", d, record) == (callback, FLASH+label, 0, 0, 0),
                  f"full timer descriptor at {record:#x}")
            inst(a+2, "bl", 0x0C1ACCD8)
            store = a+(6 if slot != 2 and field == 0x160 else 8)
            inst(store, "str", operand=f"r0, [r4, #{field:#x}]")
    for a in (0x0C14C05C, 0x0C14C06A, 0x0C14C0C4, 0x0C14C0D2, 0x0C14BFF0, 0x0C14BFFE):
        inst(a, "mov", operand="r2, r4")
    inst(0x0C1ACCDC, "ldr", operand="r0, [r3], #4")
    inst(0x0C1ACCE0, "b", 0x0C1AD36C)
    inst(0x0C1A2826, "mov", 2000)
    inst(0x0C1A282C, "bl", 0x0C1A1D50)
    inst(0x0C1A1CDA, "movw", 3000)
    inst(0x0C1A1CE6, "b", 0x0C1A19C4)
    inst(0x0C1A2D46, "bl", 0x0C1A1A04)
    inst(0x0C1A0BCE, "ldrb", operand="r2, [r4, #0x4d]")

    for label, _, descriptor, callback, stack, prio, a in FLINGER:
        check(lit(a, "r0") == FLASH+descriptor, f"thread descriptor bound at {a:#x}")
        check(unpack_from("<8I", d, descriptor) == (callback, FLASH+label, 0, 0, 0, stack, 0x2800, prio),
              f"thread entry and attributes at {descriptor:#x}")
        inst(a+2, "bl", 0x0C1ACC3C)
    inst(0x0C1ACC40, "ldr", operand="r0, [r2], #4")
    check(lit(0x0C1A49E6) == lit(0x0C1A4834) == 0x20136D1C, "general flinger handle")
    check(lit(0x0C1A49EC) == lit(0x0C1A47A8) == 0x20136D18, "capture flinger handle")
    inst(0x0C1A4A34, "str", operand="r0, [r5]")
    inst(0x0C1A4A58, "str", operand="r0, [r5]")

    # Actual stream-side callback pointers, signal indices, and common worker.
    for a in (0x0C1A4EC4, 0x0C1A4FD2):
        check(lit(a) == 0x0C1A47D9, f"general stream callback at {a:#x}")
    for a in (0x0C1A4EFA, 0x0C1A5056):
        check(lit(a) == 0x0C1A475D, f"capture stream callback at {a:#x}")
    inst(0x0C1A4832, "movs", 1, "r1, #1")
    inst(0x0C1A4836, "lsls", operand="r4, r1")
    inst(0x0C1A483A, "lsls", operand="r1, r4")
    inst(0x0C1A4842, "b", 0x0C1ACC4C)
    inst(0x0C1A47A6, "movs", 1, "r1, #1")
    inst(0x0C1A47AA, "lsls", operand="r4, r1")
    inst(0x0C1A47AC, "add", operand="r4, r1")
    inst(0x0C1A47B0, "lsls", operand="r1, r4")
    inst(0x0C1A47B6, "b", 0x0C1ACC4C)
    for wait, ready, loop, direction, slot, worker in (
        (0x0C1A5AF6, 0x0C1A5AFC, 0x0C1A5B06, 0x0C1A5B18, 0x0C1A5B1C, 0x0C1A5B1E),
        (0x0C1A5B32, 0x0C1A5B38, 0x0C1A5B42, 0x0C1A5B54, 0x0C1A5B58, 0x0C1A5B5A),
    ):
        inst(wait, "bl", 0x0C1ACC80)
        inst(ready, "cmp", 8)
        inst(loop, "cmp", 10)
        inst(direction, "and", 1)
        inst(slot, "lsrs", 1)
        inst(worker, "bl", 0x0C1A57E4)
    inst(0x0C1A57EE, "cmp", 0)
    inst(0x0C1A57F0, "beq", 0x0C1A5932)

    # A separate timer only opens a local playback timing window.
    check(lit(0x0C1A982A, "r0") == FLASH+0x20BD30, "multipoint descriptor use")
    inst(0x0C1A982C, "bl", 0x0C1ACCD8)
    check(unpack_from("<5I", d, 0x20BD30) == (0x0C1A785D, FLASH+0x1A58E4, 0, 0, 0),
          "multipoint descriptor")
    check(lit(0x0C1A9818) == lit(0x0C1A785E) == 0x2013BF98, "same timing-window flag")
    inst(0x0C1A981A, "movw", 1500)
    inst(0x0C1A9820, "bl", 0x0C1AD398)
    inst(0x0C1A785C, "movs", 0)
    inst(0x0C1A7860, "strb", operand="r2, [r3]")
    inst(0x0C1A7862, "bx", operand="lr")

    seen = set()
    previous = 0x1A2960
    for start, end, name in SPANS:
        check(previous <= start < end <= 0x1A6394, f"disjoint extent for {name}")
        previous = end
        p = start
        pairs = [(o, t) for o, t in sorted(text_by_offset.items()) if start <= o < end]
        check(pairs, name)
        for i, (offset, t) in enumerate(pairs):
            t += b"\0"
            check(p == offset and d[p:p+len(t)] == t, f"exact NUL string at {offset:#x}")
            seen.add(offset)
            p += len(t)
            if i+1 < len(pairs):
                aligned = (p+3)&~3
                check(not any(d[p:aligned]), f"internal alignment at {p:#x}")
                p = aligned
        check(p == end, f"exact last NUL and span end {name}")
        print(f"{start:06x}..{end:06x} {end-start:3} {name}")
    check(seen == text_by_offset.keys(), "each referenced name is within a span")
    print(f"{sum(b-a for a,b,_ in SPANS)} bytes and {len(seen)} timer/worker names verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    try:
        verify(p.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
