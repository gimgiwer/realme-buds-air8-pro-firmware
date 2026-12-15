#!/usr/bin/env python3
"""Check hearing tone, compensation, and ear-scan evidence in unpacked 1.1.0.90."""
import argparse
from hashlib import sha256
from math import cos, isfinite, pi
from pathlib import Path
from struct import pack, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, FLASH, inventory

XIP = 0x0C018000


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    ram, end, _, base = next(row for row in inventory(data) if row[2] == "Main initialized data")

    def off(addr):
        if FLASH <= addr < FLASH + len(data):
            return addr - FLASH
        if XIP <= addr < XIP + len(data):
            return addr - XIP
        if base <= addr < base + end - ram:
            return ram + addr - base
        raise ValueError(f"Unmapped address {addr:#x}")

    def string(addr):
        p = off(addr)
        return data[p:data.index(b"\0", p, p+100)].decode("ascii")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr, op, imm=None):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == op, f"{op} at {addr:#x}")
        if imm is not None:
            check(i.operands[-1].type == ARM_OP_IMM and i.operands[-1].imm == imm,
                  f"operand at {addr:#x}")
        return i

    def literal(addr, op="ldr"):
        m = ins(addr, op).operands[1].mem
        check(m.base == ARM_REG_PC, f"literal at {addr:#x}")
        return unpack_from("<I", data, off(((addr+4) & ~3) + m.disp))[0]

    for name, entry, site, load, version in (
        ("hd", 0x0C0933F4, 0x0C0937D2, 0x0C0933FC, "HD_V2.6.5"),
        ("hc", 0x0C0937F0, 0x0C08AD02, 0x0C093814, "HC_V2.6.5"),
        ("ecd", 0x0C093D18, 0x0C0928CC, 0x0C093D1A, "AEQ_V2.2.12"),
    ):
        ins(site, "bl", entry)
        ins(entry, "push")
        banner = string(literal(load))
        check(banner == "OPLUS_REALME_" + version + "@2024-11-25-11-00!", "banner")
        check(f"(aeq_{name}_init)" in string(literal(load+2)), "diagnostic name")
        ins(load+4, "bl", 0x0C1B6260)
        print(f"{entry:#010x} file={off(entry):#x}: {banner}")
    check(ins(0x0C093F3E, "sub").size == 4, "former HD address inside instruction")
    ins(0x0C094420, "strh")

    ins(0x0C0931E0, "movw", 48000)
    check(literal(0x0C0931FC) == 0x0C0930B1, "tone callback")
    ins(0x0C0930B6, "bl", 0x0C093630)
    ins(0x0C093606, "mov", 1152)
    for site, op, hz, step_site in (
        (0x0C09344A, "cmp", 500, 0x0C093450), (0x0C093410, "cmp", 1000, 0x0C093458),
        (0x0C093416, "cmp", 2000, 0x0C09341C), (0x0C093408, "cmp", 4000, 0x0C09345C),
        (0x0C09342E, "movw", 6000, 0x0C093454), (0x0C093436, "cmp", 8000, 0x0C09343C),
    ):
        ins(site, op, hz)
        ins(step_site, "movs", hz // 500)
    wave = literal(0x0C0936A0)
    check(wave == 0x2C1D9220, "tone table")
    values = unpack_from("<96h", data, off(wave))
    check(all(v == round(32768 * 0.707 * cos(2*pi*i/96)) for i, v in enumerate(values)),
          "96 cosine samples")
    print("HD: 96/96 tone samples; 500, 1000, 2000, 4000, 6000, 8000 Hz")

    for site in (0x0C08AD02, 0x0C08AD0C, 0x0C08ADEE, 0x0C08ADF8, 0x0C08EBCE, 0x0C08EBD8):
        ins(site, "bl", 0x0C0937F0)
    ins(0x0C08ACFC, "movs", 6)
    ins(0x0C08AD06, "movs", 6)
    inputs = (17, 13, 7, 3, -5, -11, -19, -25, -35, -41, -49, -55)
    tests = (0x846, 0x84A, 0x84E, 0x852, 0x858, 0x85E, 0x866, 0x86E, 0x876, 0x87E, 0x886, 0x88E)
    for n, (value, delta) in enumerate(zip(inputs, tests)):
        addr = 0x0C093000 + delta
        i = ins(addr, "cmp" if value > 0 else "adds" if value == -5 else "cmn", abs(value))
        branch = ins(addr + i.size, "beq" if value != -55 else "bne")
        target = branch.operands[0].imm if value != -55 else branch.address + branch.size
        ins(target, "movs", 11 - n)
    for addr in (0x0C0938CA, 0x0C09391E, 0x0C09396A, 0x0C093994):
        ins(addr, "cmp", 11)
    check(literal(0x0C093A8C) == literal(0x0C0937E4) == 0x200D6C70, "HC result")
    ins(0x0C093A92, "strh")
    for addr, expected in ((0x0C093970, 0x200C8CDC), (0x0C0938C4, 0x200C8D0C),
                           (0x0C0938DA, 0x200C8D3C), (0x0C09399A, 0x200C8D6C)):
        check(literal(addr) == expected, "HC lookup table")
        print(f"HC {expected:#x}:", unpack_from("<12f", data, off(expected)))
    template = literal(0x0C08AD12)
    bands = [unpack_from("<I3f", data, off(template) + i*16) for i in range(5)]
    check([x[2] for x in bands] == [600, 1200, 2400, 4800, 8000], "HC template")
    print("HC template:", bands)

    for addr, op, value in (
        (0x0C0929D2, "mov", 32000), (0x0C092992, "mov", 256),
        (0x0C09237E, "bl", 0x0C1B5600), (0x0C0923B8, "sub", 200),
        (0x0C0923BE, "cmp", 500), (0x0C0923C4, "blo", 0x0C092504),
        (0x0C0923C8, "subw", 1075), (0x0C0923CC, "cmp", 500),
        (0x0C0923D0, "blo", 0x0C0924F0), (0x0C0923D4, "cmp", 1576),
        (0x0C092510, "bl", 0x0C093E3C), (0x0C0924FC, "bl", 0x0C093E3C),
        (0x0C092444, "cmp", 516), (0x0C092468, "bl", 0x0C093EDC),
        (0x0C093D22, "movs", 7), (0x0C093D24, "movs", 84),
        (0x0C094512, "cmp", 6), (0x0C094530, "bl", 0x0C093C70),
    ):
        ins(addr, op, value)
    check(literal(0x0C0929D8) == 0x0C09257D and literal(0x0C092A04) == 0x0C092299,
          "ear scan callbacks")
    check(string(literal(0x0C09277A)) == "ear_scan_decode_sbc_frame", "SBC diagnostic")
    check(literal(0x0C092FA8) == literal(0x0C092466) == 0x200D5D2C, "reference buffer")
    ref = unpack_from("<129f", data, off(literal(0x0C092F9A)))
    check(all(map(isfinite, ref[:-1])) and ref[-1] == float("-inf"), "reference endpoint")
    window = unpack_from("<255d", data, off(literal(0x0C09230E)))
    for i, value in enumerate(window, 1):
        model = 0.5 * (1 - cos(2*pi*i/255))
        check(value == unpack_from("<f", pack("<f", model))[0], f"Hann sample {i}")
    for addr, value in ((0x0C093E84, 0.015), (0x0C093E88, 0.985), (0x0C094160, 0.15),
                        (0x0C094332, -0.15), (0x0C094554, 32000), (0x0C094558, 1/256),
                        (0x0C0945B2, 500), (0x0C0945B8, 12000)):
        check(literal(addr, "vldr") == unpack_from("<I", pack("<f", value))[0], "float")
    print("ECD: 255/255 stored Hann samples; two 500-update windows; 129 bins")

    for n, (suffix, send, receive, target) in enumerate((
        ("CHECK_CMD", 0x0C0F26DC, 0x0C0F2774, 0x0C092EDC),
        ("START", 0x0C0F26BC, 0x0C0F276C, 0x0C092EFC),
        ("RESULT_CMD", 0x0C0F269C, 0x0C0F2694, 0x0C092F30),
    )):
        code, name, tx, rx = unpack_from("<4I", data, 0x2054A9 + n*33)
        check(code == 0x8112+n and (tx, rx) == (send+1, receive+1), "IBRT entry")
        check(string(name) == "APP_IBRT_HEARID_EAR_SCAN_" + suffix, "IBRT name")
        ins(send + 0x16, "movw", code)
        ins(receive + (0, 2, 4)[n], "b", target)
        print(f"{code:#x} {string(name)}: {receive:#x} -> {target:#x}")
    for a, op, value in (
        (0x0C0924E0, "movs", 72), (0x0C0924E6, "movw", 0x8114),
        (0x0C092526, "movw", 0x8114), (0x0C092CFC, "movs", 72),
        (0x0C092D06, "movs", 72), (0x0C092D12, "movs", 144),
        (0x0C092D16, "bl", 0x0C08BDEC), (0x0C08BDEE, "cmp", 144),
        (0x0C08BE56, "add", 192), (0x0C08BE60, "adds", 12), (0x0C08BE68, "adds", 16),
    ):
        ins(a, op, value)
    print("Result: 2 x 72 bytes -> 12 x 16-byte entries")

    for addr, tag in ((0x0C0F7B00, "fir_anc_open_leak"), (0x0C0F7EF2, "custom_leak_detect")):
        check(string(literal(addr)) == f"voice_assist_{tag}_peocess", "leak callback")
    for addr, op, value in (
        (0x0C0F7AF4, "bl", 0x0C0F61C4), (0x0C0F7AFA, "cbz", 0x0C0F7B00),
        (0x0C0F7AFC, "movs", 0), (0x0C0F7AFE, "pop", None),
        (0x0C0F7DF6, "cbz", 0x0C0F7E52), (0x0C0F7DF8, "cmp", 3),
        (0x0C0F7E06, "cmp", 25), (0x0C0F7E0A, "beq", 0x0C0F7EC4),
        (0x0C0F7E10, "cmp", 9), (0x0C0F7E12, "ble", 0x0C0F7E4E),
        (0x0C0F7E1A, "add", 40), (0x0C0F7E28, "bne", 0x0C0F7E1E),
        (0x0C0F7E34, "vdiv", None), (0x0C0F7E3E, "cmp", 2),
        (0x0C0F7E4E, "cmp", 2), (0x0C0F7E50, "beq", 0x0C0F7E5A),
        (0x0C0F7E8E, "cmp", 1), (0x0C0F7E98, "bne", 0x0C0F7E52),
        (0x0C0F7EAA, "vcvt", None), (0x0C0F7EAE, "movw", 39999),
        (0x0C0F7EB6, "cmp", None), (0x0C0F7EBE, "bl", 0x0C07446C),
    ):
        ins(addr, op, value)
    for addr, op, disp in ((0x0C0F7DF2, "ldrb", 0xB0), (0x0C0F7DFE, "vldr", 0xAC),
                           (0x0C0F7E60, "vldr", 4), (0x0C0F7E64, "vldr", 8)):
        check(ins(addr, op).operands[1].mem.disp == disp, "leak data offset")
    check(literal(0x0C0F7EC8, "vldr") == 0x47C35000, "100000.0f")
    check(literal(0x0C0F7E30) == literal(0x0C0F7E5A) == 0x200F6D00, "block means")
    check(ins(0x0C0F7E2A, "vmov").operands[1].fp == 10, "block divisor")
    check(ins(0x0C0F7E6C, "vmov").operands[1].fp == 0.5, "two-slot mean")
    check(ins(0x0C0F7EB8, "ite").op_str == "gt", "strict signed comparison")
    print("Leak: 25 eligible calls/sample, 10 samples/block, int(mean of slots 1 and 2) > 39999")
    for addr, op, value in (
        (0x0C07446C, "cmp", 1), (0x0C074470, "cbz", 0x0C074474),
        (0x0C074474, "b", 0x0C08A0C8), (0x0C081792, "b", 0x0C08A074),
        (0x0C08A080, "cmp", 7),
        (0x0C08A088, "cmp", 7), (0x0C08A0D8, "cmp", 7),
        (0x0C08A0E0, "cmp", 7), (0x0C08A14C, "movs", 7),
        (0x0C08A09E, "bl", 0x0C08B770), (0x0C08A0FC, "b", 0x0C08B770),
        (0x0C08A136, "b", 0x0C08B770), (0x0C08B7B0, "movs", 10),
        (0x0C08B7C0, "bl", 0x0C08C880),
    ):
        ins(addr, op, value)
    check(literal(0x0C08A076) == literal(0x0C08A0CA) == 0x200D39D0, "local result")
    check(literal(0x0C08A078) == literal(0x0C08A0DC) == 0x200D39CC, "second result")
    check(literal(0x0C07F78C) == 0x200D21D6, "GPIO side selector")
    for addr, offset in ((0x0C08A084, 1), (0x0C08A0CE, 1), (0x0C08A16A, 1),
                         (0x0C08A16C, 1), (0x0C08B78E, 13), (0x0C08B792, 11)):
        check(ins(addr, "strb").operands[1].mem.disp == offset, "report byte offset")
    print("Leak report: two slots with sentinel 7, GPIO-selected order, 10-byte result")



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
