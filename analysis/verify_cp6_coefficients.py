#!/usr/bin/env python3
"""Check static LLAC selector and MDCT coefficient reads without decoding data."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, TEXT, RAM = 0x2C018000, 0x00200B80, 0x20010300
ANNOTATIONS = (
    (0x058894, 0x0588AC, "llac-mdct-window-selector-row"),
    (0x0588C4, 0x058F54, "llac-mdct-window-240-addressed"),
    (0x059044, 0x059648, "llac-mdct-window-220-addressed"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image")
    layout = unpack_from("<52I", d, 0x1C1414)
    a, b, p, q = (layout[i] - FLASH for i in (32, 45, 6, 19))
    need((a, b, p, q) == (0x02D13C, 0x039884, 0x050F24, 0x05A4C8), "slot 6 ranges")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        f = a + addr - TEXT
        need(a <= f <= b - 4, f"slot 6 instruction alias {addr:#x}")
        return f

    def ins(addr, mnemonic, args=None):
        f = off(addr)
        i = next(md.disasm(d[f:f + 4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    def ref(addr, data_f):
        m = ins(addr, "ldr").operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"PC-relative LDR {addr:#x}")
        f = off(((addr + 4) & ~3) + m.mem.disp)
        need(unpack_from("<I", d, f)[0] == RAM + data_f - p, f"literal at {addr:#x}")

    def mem(addr, base, disp):
        m = ins(addr, "ldr").operands[1]
        need(m.type == ARM_OP_MEM and md.reg_name(m.mem.base) == base and m.mem.disp == disp,
             f"{addr:#x} load [{base}, {disp:#x}]")

    # The same public-facing codec path reaches the MDCT call. No data are decoded here.
    ins(0x00208CE6, "bl", 0x00209A70)
    ins(0x00209DB0, "bl", 0x00208AA4)
    ins(0x00208BCC, "bl", 0x00200FD8)
    ins(0x00201048, "bl", 0x00200B84)
    ins(0x00208588, "movw", 44100)
    ins(0x0020858E, "beq", 0x002085CE)
    ins(0x00208590, "movw", 49999)
    ins(0x00208598, "smull", "r3, r2, r2, r7")
    ins(0x002085A0, "rsb", "r3, r3, r2, asr #12")
    ins(0x002085A8, "str", "r3, [r6, #0x1c]")
    ins(0x002085AA, "ble", 0x002085FC)
    ins(0x00208382, "smull", "r1, r2, r2, r3")
    ins(0x00208388, "rsb", "r3, r3, r2, asr #5")
    need(unpack_from("<I", d, off(0x0020863C))[0] == 0x68DB8BAD, "rate-index multiplier")
    need(unpack_from("<I", d, off(0x00208504))[0] == 0x51EB851F, "block-length multiplier")
    need((48000 * 0x68DB8BAD) >> 44 == 4 and (48000 * 0x51EB851F) >> 37 == 480,
         "ordinary 48 kHz integer arithmetic")
    ins(0x002085CE, "movw", 48000)
    ins(0x002085D2, "movs", 4)
    ins(0x002085E6, "str", "r2, [r6, #0x1c]")
    ins(0x0020846C, "ldr", "r1, [r4, #0x1c]")
    ins(0x00208474, "cmp", 0)
    ins(0x00208476, "bne", 0x002084EC)
    ref(0x0020848C, 0x058894)
    ins(0x0020848E, "add", "r2, r2, r2, lsl #1")
    ins(0x00208492, "add", "r2, r1, r2, lsl #1")
    ins(0x00208496, "ldr", "r3, [r3, r2, lsl #2]")
    ins(0x0020849E, "str", "r3, [r4, #0x48]")
    need(unpack_from("<6I", d, 0x058894) == (0, 0, 0, 0, RAM + 0x0588C4 - p, 0), "six selector words")
    ins(0x00208390, "movw", 44100)
    ins(0x002083A0, "cmp", "r0, r5")
    ins(0x002083A2, "it", "eq")
    ins(0x002083A4, "mov", 440)
    ins(0x002083AC, "itt", "eq")
    ins(0x002083B0, "str", "r2, [r4, #0x20]")
    ins(0x00208462, "asrs", "r3, r3, #1")
    ins(0x00208466, "str", "r3, [r4, #0x20]")
    ins(0x0020849A, "movw", 44100)
    ins(0x002084B2, "cmp", "r0, r5")
    ins(0x002084B8, "bne", 0x002083F6)
    ref(0x002084BA, 0x059044)
    ins(0x002084BC, "str", "r1, [r4, #0x48]")
    ins(0x00200BFC, "ldr", "r2, [r5, #0x48]")
    ins(0x00200BFE, "ldr", "r1, [r5, #0x20]")
    ins(0x00200C00, "bl", 0x002064D0)
    ins(0x002064DE, "mov", "r8, r2")
    ins(0x002064EA, "cmp", 220)
    ins(0x002064EC, "beq", 0x00206760)
    ins(0x002064F0, "cmp", 240)
    ins(0x002064F2, "beq", 0x002064FA)
    ins(0x00206526, "vfma")
    ins(0x002065AA, "vfms")
    ins(0x0020678C, "vfma")
    ins(0x00206866, "vfms")

    # The model below is arithmetic on offsets, not instruction execution.
    # Each lane is a 32-bit read; only accesses from the coefficient base are included.
    def quad(base, displacement, lane_sites, lane_base, lane_offsets,
             count_pixels, stride_site, stride_op, branch, expected_branch):
        if base:
            ins(base, "add" if base != 0x0020676E else "addw", displacement)
        for site, lane_offset in zip(lane_sites, lane_offsets):
            mem(site, lane_base, lane_offset)
        ins(stride_site, stride_op, 16)
        ins(branch, "bne", expected_branch)
        need(count_pixels % 16 == 0, "word groups divide loop bound")
        return {displacement + x - j * 16 for x in lane_offsets for j in range(count_pixels // 16)}

    # 240: loop limits come from independent sample pointers moving 16 B per iteration.
    ins(0x00206510, "add", "fp, r6, #0xf0")
    ins(0x0020657A, "cmp", "fp, r4")
    ins(0x00206594, "sub", "sl, r6, #0x1e0")
    ins(0x002065FE, "cmp", "sl, r4")
    ins(0x00206610, "mov", "r7, r8")
    ins(0x00206614, "sub", "lr, r6, #0xf0")
    ins(0x0020666C, "subs", "r4, #0x10")
    ins(0x0020666E, "cmp", "lr, r4")
    ins(0x0020667E, "mov", "r4, r8")
    ins(0x00206680, "sub", "r7, r8, #0xf0")
    ins(0x002066DA, "cmp", "r7, r4")
    ins(0x0020660E, "mov", "r2, r8")
    ins(0x002066EA, "sub", "r8, r8, #0x1e0")
    ins(0x00206744, "cmp", "r8, r2")
    hi = set()
    for spec in (
        (0x206508, 0x680, (0x206514, 0x20652E, 0x206548, 0x206562), "lr", (12, 8, 4, 0), 0xF0, 0x206578, "adds", 0x206588, 0x206514),
        (0x206590, 0x590, (0x206598, 0x2065B2, 0x2065CC, 0x2065E6), "lr", (12, 8, 4, 0), 0x1E0, 0x2065FC, "subs", 0x20660C, 0x206598),
        (None, 0, (0x206618, 0x20662E, 0x206644, 0x20665A), "r7", (0x3BC, 0x3B8, 0x3B4, 0x3B0), 0xF0, 0x206674, "sub", 0x20667C, 0x206618),
        (None, 0, (0x206684, 0x20669A, 0x2066B0, 0x2066C6), "r4", (0x2CC, 0x2C8, 0x2C4, 0x2C0), 0xF0, 0x2066D8, "subs", 0x2066E8, 0x206684),
        (None, 0, (0x2066EE, 0x206704, 0x20671A, 0x206730), "r2", (0x1DC, 0x1D8, 0x1D4, 0x1D0), 0x1E0, 0x206742, "subs", 0x206752, 0x2066EE),
    ):
        hi.update(quad(*spec))
    ins(0x206562, "ldr", "r2, [lr], #-0x10")
    ins(0x2065E6, "ldr", "r2, [lr], #-0x10")

    # 220: likewise, but with 13 extra scalar reads around 4-lane runs.
    ins(0x00206776, "add", "fp, r6, #0xd0")
    ins(0x002067E0, "cmp", "fp, r4")
    ins(0x0020680A, "sub", "r7, r6, #0x1b0")
    ins(0x0020680E, "str", "r7, [sp, #4]")
    ins(0x002068BE, "ldr", "r7, [sp, #4]")
    ins(0x002068C2, "cmp", "r7, r2")
    ins(0x00206904, "mov", "lr, r8")
    ins(0x0020690C, "sub", "r7, r6, #0xd0")
    ins(0x00206964, "subs", "r4, #0x10")
    ins(0x00206966, "cmp", "r7, r4")
    ins(0x002069B6, "mov", "ip, r8")
    ins(0x002069BE, "sub", "r5, r8, #0xd0")
    ins(0x00206A1A, "cmp", "r5, ip")
    ins(0x00206902, "mov", "r2, r8")
    ins(0x00206A6C, "sub", "r5, r8, #0x1b0")
    ins(0x00206AC6, "cmp", "r5, r2")
    lo = set()
    for spec in (
        (0x20676E, 0x5F4, (0x20677A, 0x206794, 0x2067AE, 0x2067C8), "lr", (12, 8, 4, 0), 0xD0, 0x2067DE, "adds", 0x2067EE, 0x20677A),
        (0x20684E, 0x518, (0x206852, 0x20686E, 0x20688A, 0x2068A6), "lr", (12, 8, 4, 0), 0x1B0, 0x2068C0, "subs", 0x2068D0, 0x206852),
        (None, 0, (0x206910, 0x206926, 0x20693C, 0x206952), "lr", (0x36C, 0x368, 0x364, 0x360), 0xD0, 0x20696C, "sub", 0x206974, 0x206910),
        (None, 0, (0x2069C2, 0x2069D8, 0x2069EE, 0x206A04), "ip", (0x290, 0x28C, 0x288, 0x284), 0xD0, 0x206A16, "sub", 0x206A28, 0x2069C2),
        (None, 0, (0x206A70, 0x206A86, 0x206A9C, 0x206AB2), "r2", (0x1B4, 0x1B0, 0x1AC, 0x1A8), 0x1B0, 0x206AC4, "subs", 0x206AD4, 0x206A70),
    ):
        lo.update(quad(*spec))
    ins(0x2067C8, "ldr", "r2, [lr], #-0x10")
    ins(0x2068A6, "ldr", "fp, [lr], #-0x10")
    for addr, offset in (
        (0x2067F0, 0x530), (0x206810, 0x52C), (0x20682C, 0x528),
        (0x2068D2, 0x374), (0x2068EC, 0x370),
        (0x206976, 0x29C), (0x20698C, 0x298), (0x2069A2, 0x294),
        (0x206A2A, 0x1C0), (0x206A40, 0x1BC), (0x206A56, 0x1B8),
        (0x206AD6, 4), (0x206AEC, 0),
    ):
        mem(addr, "r8", offset)
        lo.add(offset)

    need(hi == set(range(0, 0x690, 4)), "240-size MDCT coefficient bounds")
    need(lo == set(range(0, 0x604, 4)), "220-size MDCT coefficient bounds")
    need((max(hi) + 4, max(lo) + 4) ==
         tuple(end - start for start, end, _ in ANNOTATIONS[1:]), "annotation endpoints")
    need(sum(end - start for start, end, _ in ANNOTATIONS) == 3244, "typed byte total")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.error(str(err))
    print("OK: 6 selector words and 420 + 385 addressed LLAC MDCT coefficient words (3,244 bytes)")
