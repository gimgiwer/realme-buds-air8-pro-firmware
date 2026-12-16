#!/usr/bin/env python3
"""Read-only checks of ordinary SBC/AAC overlay PCM and arena wrappers."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT, FLASH = 0x00200B80, 0x2C018000
# Execution alias roots grounded by the AAC arena callback vector.
AAC_ROOTS = (0x00200BF0, 0x00200C00)
# Exact unconditional SBC diagnostic site, walker alias 0x20001496.
SBC_TERMINAL = 0x00201496

# slot, physical half-open span, label, (one PC-relative load per word, expected value).
POOLS = (
    (1, 0x02B6AC, 0x02B6B4, "sbc-audio-work-context-literals",
     ((0x00200CDA, 0x20100418), (0x00200CC2, 0x2010040C))),
    (1, 0x02B8C0, 0x02B8C4, "sbc-host-channel-selector-literal",
     ((0x00201046, 0x20100409),)),
    (1, 0x02BCD4, 0x02BCE0, "sbc-cp-output-worker-literals",
     ((0x002011FE, 0x20100408), (0x0020120C, 0x20100410), (0x00201242, 0x2010040C))),
    (1, 0x02BCFC, 0x02BD00, "sbc-cp-channel-selector-literal",
     ((0x00201264, 0x20100409),)),
    (4, 0x02C114, 0x02C118, "aac-release-arena-literal",
     ((0x00200BF0, 0x2010046C),)),
    (4, 0x02C140, 0x02C144, "aac-allocate-arena-literal",
     ((0x00200C04, 0x2010046C),)),
    (4, 0x02C798, 0x02C79C, "aac-zero-allocation-arena-literal",
     ((0x00201246, 0x2010046C),)),
    (4, 0x02CA7C, 0x02CA8C, "aac-cp-output-worker-literals", (
        (0x00201288, 0x20100470), (0x00201292, 0x20100468),
        (0x00201414, 0x20100474), (0x0020152E, 0x2010045C))),
    (4, 0x02CE38, 0x02CE40, "aac-local-copy-fill-callback-literals",
     ((0x002018FA, 0x002B0299), (0x00201908, 0x002B028D))),
)
ANNOTATIONS = tuple((start, end, tag) for _, start, end, tag, _ in POOLS)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image")
    t = unpack_from("<52I", d, 0x1C1414)
    spans = {slot: (t[26 + slot] - FLASH, t[39 + slot] - FLASH) for slot in (1, 4)}
    need(spans == {1: (0x02B3B8, 0x02C090), 4: (0x02C098, 0x02D138)}, "overlay directory")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(slot, a):
        if slot is None and 0x002B0200 <= a < 0x002B96F8:
            return 0x0020B0 + a - 0x002B0200
        start, end = spans[slot]
        f = start + a - TEXT
        need(start <= f <= end - 4, f"slot {slot} instruction alias {a:#x}")
        return f

    def ins(slot, a, op, args=None):
        f = off(slot, a)
        i = next(md.disasm(d[f:f + 4], a, count=1), None)
        need(i and i.mnemonic.split(".")[0] == op, f"slot {slot} {a:#x} {op}")
        if isinstance(args, int):
            operand = i.operands[-1]
            need(operand.type == ARM_OP_IMM and operand.imm == args, f"{a:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{a:#x} operands {args}")
        return i

    def lit(slot, a, value, f=None):
        m = ins(slot, a, "ldr").operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"PC literal @ {a:#x}")
        p = off(slot, ((a + 4) & ~3) + m.mem.disp)
        need((f is None or f == p) and unpack_from("<I", d, p)[0] == value, f"literal @ {a:#x}")

    lit(1, 0x00201156, 0x002011F9)
    ins(1, 0x0020115A, "bl", 0x002017E8)
    lit(4, 0x00201106, 0x00201285)
    ins(4, 0x0020110A, "bl", 0x00201BA0)
    # Both workers acquire resident output locally, then call their ordinary PCM backend bridges.
    ins(1, 0x0020121C, "bl", 0x002009A0)
    ins(1, 0x002012A6, "bl", 0x0035E83C)
    ins(4, 0x002012A2, "bl", 0x002009A0)
    ins(4, 0x00201386, "bl", 0x00201A58)
    ins(4, 0x0020140A, "bl", 0x00201A24)

    # SBC's physically present output width gates; there are two backward loops.
    for a, slot_dest in ((0x00201386, 0x002013FE), (0x002013C8, 0x002013F4),
                         (0x002013A8, 0x0020142C)):
        ins(1, a, "ldrb")
        ins(1, a + 2, "cmp", 24)
        ins(1, a + 4, "beq", slot_dest)
    for a, exit_to in ((0x002013F4, 0x002013CE), (0x002013FE, 0x0020138C),
                       (0x0020142C, 0x002013AE)):
        need(ins(1, a, "ldrb").operands[1].mem.disp == 0x2D, "SBC stream width byte")
        ins(1, a + 4, "cmp", 24)
        ins(1, a + 6, "bne", exit_to)
    for start, source, dest, end in ((0x00201414, "r1", "r0", 0x00201420),
                                     (0x00201444, "r2", "r1", 0x00201450)):
        ins(1, start, "ldrsh", f"r3, [{source}, #-0x2]!")
        ins(1, start + 4, "lsls", 8)
        ins(1, start + 8, "str", f"r3, [{dest}, #-0x4]!")
        ins(1, end, "bne", start)
    ins(1, 0x00201424, "lsls", 1)
    ins(1, 0x00201428, "strh", "r2, [r7, #6]")
    ins(1, 0x00201454, "lsls", 1)
    ins(1, 0x00201458, "strh", "r2, [r7, #6]")
    ins(1, 0x002013D4, "strh", "r2, [r4, #0x16]")
    ins(1, 0x00201392, "bl", 0x002009FC)
    # Last local output diagnostic, then referenced literals, not fall-through.
    ins(1, SBC_TERMINAL, "bl", 0x002B4A48)
    ins(None, 0x002B4A96, "bl", 0x002B547C)
    ins(None, 0x002B55C8, "b", 0x002B55C8)

    ins(4, 0x00201420, "mul", "r2, r1, r2")
    ins(4, 0x00201424, "ldrb", "lr, [r0, #5]")
    ins(4, 0x00201428, "lsls", 1)
    ins(4, 0x0020142A, "cmp", 24)
    ins(4, 0x0020142E, "beq", 0x002014EA)
    ins(4, 0x002014EA, "ldrb", "r0, [r0, #0x2d]")
    ins(4, 0x002014EE, "cmp", 24)
    ins(4, 0x002014F0, "bne", 0x00201430)
    ins(4, 0x002014F2, "ldr", "r0, [sp, #0x34]")
    ins(4, 0x002014FA, "add", "ip, r0, lr, lsl #1")
    ins(4, 0x002014FE, "add", "lr, r0, lr, lsl #2")
    ins(4, 0x00201502, "ldrsh", "r3, [ip, #-0x2]!")
    ins(4, 0x00201506, "lsls", 8)
    ins(4, 0x0020150A, "str", "r3, [lr, #-0x4]!")
    ins(4, 0x0020150E, "bne", 0x00201502)
    ins(4, 0x00201514, "lsls", 2)
    ins(4, 0x00201438, "add", "r7, r3")
    ins(4, 0x002014D0, "strh", "r7, [r4, #0x12]")
    ins(4, 0x00201478, "bl", 0x002009FC)

    # AAC arena wrappers are installed as a local three-pointer record.
    lit(4, 0x002010F0, 0x2010045C)
    for load, store, cp, args in (
        (0x002010F2, 0x002010F6, 0x00200C01, "r4, [r3]"),
        (0x002010F8, 0x002010FC, 0x00200BF1, "r4, [r3, #4]"),
        (0x002010FE, 0x00201102, 0x00201241, "r4, [r3, #8]"),
    ):
        lit(4, load, cp)
        ins(4, store, "str", args)
    ins(4, 0x0020153E, "ldm", "r2, {r0, r1, r2}")
    ins(4, 0x00201540, "bl", 0x00201964)
    ins(4, 0x00201974, "ldr", "r3, [sp, #4]")
    ins(4, 0x00201976, "blx", "r3")
    ins(4, 0x002019CE, "ldr", "r3, [sp, #8]")
    ins(4, 0x002019D0, "blx", "r3")
    ins(4, 0x00201A18, "ldr", "r3, [r4, #8]")
    ins(4, 0x00201A1C, "blx", "r3")
    ins(4, 0x00200BF6, "b", 0x002BB20C)
    ins(4, 0x00200C1A, "bl", 0x002BB054)
    ins(4, 0x0020124A, "mul", "r4, r2, r4")
    ins(4, 0x00201260, "bl", 0x002BB054)
    ins(4, 0x0020126A, "movs", 0)
    ins(4, 0x0020126C, "bl", 0x002B028C)
    ins(4, 0x00201916, "bl", 0x0035C058)  # Stop at the existing backend veneer.

    prev = 0x02B3B8
    for slot, start, end, tag, refs in POOLS:
        lo, hi = spans[slot]
        need(lo <= start < end <= hi and prev <= start and end - start == 4 * len(refs), tag)
        for j, (src, value) in enumerate(refs):
            lit(slot, src, value, start + 4 * j)
        prev = end
    need(sum(end - start for start, end, _ in ANNOTATIONS) == 64, "typed byte total")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
    print("OK: 3 local PCM widening loops, 2 AAC arena roots and 64 slot-text literal bytes")
