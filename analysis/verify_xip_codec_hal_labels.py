#!/usr/bin/env python3
"""Check file boundaries and Thumb uses of ordinary codec HAL diagnostic labels."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
EXEC = 0x0C018000
FLASH = 0x2C018000
DIAG = 0x0C1B60C0
SPANS = (
    (0x19E76C, 0x19E785, "codec-dac-volume-diagnostic-name"),
    (0x19E788, 0x19E7A5, "codec-input-path-diagnostic-name"),
    (0x19E7F0, 0x19E807, "codec-main-stream-setup-diagnostic-name"),
    (0x19E808, 0x19E81F, "codec-capture-channel-volume-diagnostic-name"),
    (0x19E868, 0x19E8A9, "codec-resampler-and-fir-clock-diagnostic-names"),
    (0x19E8AC, 0x19E8D9, "codec-iir-and-iir-eq-clock-diagnostic-names"),
    (0x19E8DC, 0x19E8F8, "codec-dac2-stream-setup-diagnostic-name"),
    (0x19E954, 0x19E963, "codec-anc-open-diagnostic-name"),
    (0x19E964, 0x19E972, "codec-hw-open-diagnostic-name"),
    (0x19E974, 0x19E991, "codec-int-stream-reset-diagnostic-name"),
    (0x19E994, 0x19E9C3, "codec2-stream-close-and-open-diagnostic-names"),
    (0x19EA14, 0x19EA29, "codec-iir-config-diagnostic-name"),
)
# File offset, stored name, (name-load instruction, diagnostic BL) pairs.
LABELS = (
    (0x19E76C, b"hal_codec_get_dac_volume", ((0x0C097576, 0x0C09757A),)),
    (0x19E788, b"hal_codec_get_input_path_cfg", ((0x0C0974B6, 0x0C0974BA), (0x0C097502, 0x0C097506))),
    (0x19E7F0, b"hal_codec_setup_stream", ((0x0C09E562, 0x0C09E566), (0x0C09EC06, 0x0C09EC0A), (0x0C09EC64, 0x0C09EC68))),
    (0x19E808, b"hal_codec_set_chan_vol", ((0x0C09E1BA, 0x0C09E1BE), (0x0C09E1C2, 0x0C09E1C6))),
    (0x19E868, b"hal_codec_rs_adc_enable", ((0x0C09CCDC, 0x0C09CCE0),)),
    (0x19E880, b"hal_codec_rs_enable", ((0x0C09C4E4, 0x0C09C4E8),)),
    (0x19E894, b"hal_codec_fir_enable", ((0x0C09CB3A, 0x0C09CB3E),)),
    (0x19E8AC, b"hal_codec_iir_eq_enable", ((0x0C09CA0A, 0x0C09CA0E),)),
    (0x19E8C4, b"hal_codec_iir_enable", ((0x0C09C8E0, 0x0C09C8E4),)),
    (0x19E8DC, b"hal_codec_dac2_setup_stream", ((0x0C09EF98, 0x0C09EF9C), (0x0C09EFCA, 0x0C09EFCE))),
    (0x19E954, b"codec_anc_open", ((0x0C0A56DC, 0x0C0A56E0), (0x0C0A56E8, 0x0C0A56EC))),
    (0x19E964, b"codec_hw_open", ((0x0C0A50E8, 0x0C0A50EE),)),
    (0x19E974, b"codec_int_stream_reset_state", ((0x0C0A5488, 0x0C0A548C),)),
    (0x19E994, b"codec2_int_stream_close", ((0x0C0A5A30, 0x0C0A5A34),)),
    (0x19E9AC, b"codec2_int_stream_open", ((0x0C0A59CE, 0x0C0A59D2),)),
    (0x19EA14, b"hw_codec_iir_get_cfg", ((0x0C0ADC36, 0x0C0ADC3A),)),
)


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(d):
    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def inst(addr, mnemonic, imm=None, operands=None, it_start=None):
        base = addr if it_start is None else it_start
        p = base - EXEC
        seq = md.disasm(d[p:addr-EXEC+4], base)
        i = next((x for x in seq if x.address >= addr), None)
        check(i is not None and i.address == addr, f"instruction boundary at {addr:#x}")
        check(i is not None and i.mnemonic.split(".")[0] == mnemonic, f"{mnemonic} at {addr:#x}")
        if imm is not None:
            op = i.operands[-1]
            check(op.type == ARM_OP_IMM and op.imm == imm, f"immediate at {addr:#x}")
        if operands is not None:
            check(i.op_str == operands, f"operands at {addr:#x}")
        return i

    def lit(addr, value, register=None):
        i = inst(addr, "ldr")
        op = i.operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal load at {addr:#x}")
        if register is not None:
            check(i.reg_name(i.operands[0].reg) == register, f"literal register at {addr:#x}")
        pos = ((addr+4) & ~3) + op.mem.disp - EXEC
        check(unpack_from("<I", d, pos)[0] == value, f"literal value at {addr:#x}")

    def cstring(offset, text):
        check(d[offset:offset+len(text)+1] == text+b"\0", f"NUL string at {offset:#x}")

    prev = 0x19E64A
    seen = 0
    for start, end, label in SPANS:
        check(prev <= start < end <= 0x19EA2C, f"disjoint extent for {label}")
        prev = end
        p = start
        for offset, text, refs in LABELS:
            if not start <= offset < end:
                continue
            check(p == offset, f"no filler before {offset:#x}")
            cstring(offset, text)
            p += len(text)+1
            seen += 1
            for load, call in refs:
                lit(load, FLASH+offset, "r1")
                inst(call, "bl", DIAG)
        check(p == end, f"exact end of {label}")
    check(seen == len(LABELS), "every diagnostic label included once")

    # Two input-path consumers use the same seven rows.
    for load, key, stop, value in ((0x0C0974A0, 0x0C0974A2, 0x0C0974B0, 0x0C0974BE),
                                   (0x0C0974EC, 0x0C0974EE, 0x0C0974FC, 0x0C09750A)):
        lit(load, 0x200CE334, "r1")
        inst(key, "ldrb", operands="ip, [r1, r3, lsl #3]")
        inst(stop, "cmp", 7)
        inst(value, "ldr", operands="r0, [r2, #4]")
    inst(0x0C09750E, "ubfx", operands="r0, r0, #0, #0x14")
    inst(0x0C097518, "addmi", 1, it_start=0x0C097516)
    inst(0x0C09751A, "lsrs", 1)
    inst(0x0C0F6866, "movs", 8)
    inst(0x0C0F6868, "bl", 0x0C09749C)
    inst(0x0C0F6874, "ubfx", operands="r3, r3, #0, #0x14")
    inst(0x0C0F6878, "movs", 8)
    inst(0x0C0F687E, "bl", 0x0C0974E8)

    # Signed volume table, separate normal capture gain, and separate playback sinks.
    lit(0x0C09755E, 0x200C8DA4, "r3")
    inst(0x0C097562, "cbz", 0x0C097576)
    lit(0x0C097564, 0x200C8DA0, "r2")
    inst(0x0C097568, "cmp", operands="r2, r0")
    inst(0x0C09756C, "addls", operands="r3, r3, r2", it_start=0x0C09756A)
    inst(0x0C09756E, "ldrsbhi", operands="r0, [r3, r0]", it_start=0x0C09756A)
    inst(0x0C097570, "ldrsbls", operands="r0, [r3, #-0x1]", it_start=0x0C09756A)
    inst(0x0C09E174, "cbz", 0x0C09E1C2)
    inst(0x0C09E17A, "bl", 0x0C097590)
    inst(0x0C09E17E, "bics", 0xC0000)
    inst(0x0C09E18A, "bl", 0x0C0B3AAC)
    inst(0x0C0B3AAC, "rbit", operands="r0, r0")
    inst(0x0C0B3AB0, "clz", operands="r0, r0")
    inst(0x0C09E198, "bl", 0x0C09C2E8)
    inst(0x0C09E19E, "cmp", 4)
    inst(0x0C09E1A0, "bhi", 0x0C09E1B6)
    inst(0x0C09E1A4, "lsl", operands="r0, r6, r0")
    inst(0x0C09E1A8, "bl", 0x0C09C514)
    lit(0x0C09E1C4, 0x2C1BED80, "r0")
    cstring(0x2C1BED80-FLASH, b"%s: Cannot set play chan vol with AUDIO_OUTPUT_SW_GAIN")
    inst(0x0C09E37A, "tst", 0x40000)
    inst(0x0C09E380, "orrne", 0x20, it_start=0x0C09E37E)
    inst(0x0C09E390, "tst", 0x80000)
    inst(0x0C09E396, "orr", 0x40)
    for start, call in ((0x0C09E9A4, 0x0C09E9A8), (0x0C09EF0A, 0x0C09EF0E)):
        inst(start, "ldrb", operands="r0, [r5, #0x10]")
        inst(start+2, "lsrs", 1)
        inst(call, "bl", 0x0C09755C)
    inst(0x0C09E9AC, "bl", 0x0C09C728)
    inst(0x0C09C72E, "strb", operands="r0, [r2]")
    inst(0x0C09C73C, "bx", operands="r3")
    inst(0x0C09EF14, "movs", 3)
    inst(0x0C09EF16, "bl", 0x0C09C654)
    inst(0x0C09C656, "ands", 1)
    inst(0x0C09C660, "ands", 2)

    # Config flags, distinct tables and nominal sizes. No register modifications are performed.
    inst(0x0C09E214, "cmp", 0)
    inst(0x0C09E21A, "ldr", operands="r3, [r2, #0x14]")
    inst(0x0C09ECE0, "ldr", operands="r3, [r1, #0x14]")
    for a in (0x0C09E21C, 0x0C09ECE4):
        inst(a, "tst", 0xC)
    for a in (0x0C09E224, 0x0C09ED26):
        inst(a, "lsls", 31)
    for a in (0x0C09E24C, 0x0C09E500, 0x0C09ED4E):
        inst(a, "lsls", 30)
    for a in (0x0C09E5AE, 0x0C09E718, 0x0C09EEFA):
        inst(a, "lsls", 27)
    for addr, value in ((0x0C09E22A, 16), (0x0C09E230, 24), (0x0C09E236, 32),
                        (0x0C09ED2C, 16), (0x0C09ED32, 24), (0x0C09ED38, 32)):
        inst(addr, "cmp", value)
    lit(0x0C09E50C, 0x2C1D9610, "r2")
    inst(0x0C09E550, "ldr", operands="r3, [r2, #0xc]!")
    inst(0x0C09E55C, "cmp", 16)
    inst(0x0C09E74A, "bl", 0x0C09E170)
    for a in (0x0C09EC08, 0x0C09EF9A):
        lit(a, 0x2C1BEE10, "r0")
    for a in (0x0C09EC66, 0x0C09EFCC):
        lit(a, 0x2C1BF010, "r0")
    cstring(0x2C1BEE10-FLASH, b"%s: Bad play bits: %u")
    cstring(0x2C1BF010-FLASH, b"%s: Invalid playback sample rate: %u")
    lit(0x0C09ED54, 0x2C1D96E0, "r7")
    inst(0x0C09ED64, "cmp", 18)
    inst(0x0C09ED6A, "ldr", operands="r3, [r0, #0x10]!")
    inst(0x0C09ED6E, "cmp", operands="r6, r3")

    # All five names reach the same typed under-speed diagnostic via separate veneers.
    for cmp_addr, branch, fmt_load, operands, good in (
        (0x0C09CCD6, 0x0C09CCD8, 0x0C09CCDE, "r3, r4", 0x0C09CC5E),
        (0x0C09C4DC, 0x0C09C4DE, 0x0C09C4E6, "r0, r4", 0x0C09C448),
        (0x0C09CB2E, 0x0C09CB34, 0x0C09CB3C, "r0, r4", 0x0C09CAA0),
        (0x0C09C9FE, 0x0C09CA04, 0x0C09CA0C, "r0, r5", 0x0C09C968),
        (0x0C09C8DA, 0x0C09C8DC, 0x0C09C8E2, "r3, r4", 0x0C09C862),
    ):
        inst(cmp_addr, "cmp", operands=operands)
        inst(branch, "bhs", good)
        lit(fmt_load, 0x2C1BECA4, "r0")
    cstring(0x2C1BECA4-FLASH, b"%s: speed %u should <= cfg_speed %u")

    # Normal lifecycle state anchors.
    inst(0x0C0A50B0, "orr", operands="r2, r5, r4")
    inst(0x0C0A50B8, "ldrb", operands="r3, [r3, #1]")
    inst(0x0C0A553C, "bl", 0x0C09F2A8)
    inst(0x0C0A5544, "bl", 0x0C09F2A8)
    inst(0x0C0A554A, "bne", 0x0C0A56D8)
    inst(0x0C09F2B8, "udiv", operands="r3, r2, r4")
    inst(0x0C0A5474, "rsb", operands="r2, r0, r0, lsl #3")
    inst(0x0C0A5478, "add", operands="r3, r3, r2, lsl #2")
    inst(0x0C0A547C, "ldrb", operands="r2, [r3, #9]")
    inst(0x0C0A547E, "cbnz", 0x0C0A5486)
    inst(0x0C0A5480, "str", operands="r2, [r3, #0x10]")
    inst(0x0C0A59AC, "cmp", 1)
    inst(0x0C0A59C0, "strb", operands="r1, [r2, #0x40]")
    inst(0x0C0A59E4, "cmp", 1)
    inst(0x0C0A5A06, "strb", operands="r5, [r4, #0x40]")
    inst(0x0C0A5A1E, "movs", 0x10)
    lit(0x0C0A5A22, 0x200D8EA0, "r1")
    inst(0x0C0A5A26, "str", operands="r3, [r4, #0x58]")
    inst(0x0C0A5A28, "bl", 0x0C09ECD8)
    inst(0x0C0AD956, "ldr", operands="r2, [r1, #8]")
    inst(0x0C0AD958, "cmp", 40)
    inst(0x0C0AD95A, "bgt", 0x0C0ADC34)

    for start, end, tag in SPANS:
        print(f"{start:06x}..{end:06x} {end-start:3} {tag}")
    print(f"{sum(b-a for a,b,_ in SPANS)} bytes, {len(LABELS)} labels and their Thumb consumers verified")


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("unpacked_image", type=Path)
    args = p.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (OSError, ValueError) as e:
        p.exit(2, f"{e}\n")
