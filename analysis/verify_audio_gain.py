#!/usr/bin/env python3
"""Read-only static checks for volume selection, PCM and Elevoc DRC (1.1.0.90)."""
import argparse
import hashlib
import math
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_REG_PC, ARM_OP_IMM, ARM_OP_MEM

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH = 0x2C018000
XIP = 0x0C018000
RAM1 = 0x200B0200 - 0x20B0
RAM1_CODE = 0x002B0200 - 0x20B0
RAM2_CODE = 0x002B9B20 - 0xB5A8


def require(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def verify(image):
    require(hashlib.sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def read(offset, fmt="I"):
        return struct.unpack_from("<" + fmt, image, offset)

    def decode(va, name, delta=XIP):
        off = va - delta
        ins = next(md.disasm(image[off:off+4], va, count=1))
        require(ins.mnemonic == name, f"{va:#x} {name}")
        return ins

    def literal(va, delta=XIP, name="ldr"):
        src = decode(va, name, delta).operands[-1]
        require(src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"literal {va:#x}")
        return read((va & ~3) + 4 + src.mem.disp - delta)[0]

    def immediate(va, name, value, delta=XIP):
        operands = decode(va, name, delta).operands
        require(any(op.type == ARM_OP_IMM and op.imm == value for op in operands), f"{va:#x} immediate")

    require(read(0x23ED24, "2I") == (18, 0x2C255CB8), "boot table")
    require(literal(0x0C097540) == 0x2C255CB8, "default restore")
    for slot, select, load, size in [
        (1, 0x0C1A88D6, 0x0C1A88F2, 0x0C1A88EE),
        (4, 0x0C1A8D78, 0x0C1A8D94, 0x0C1A8D90),
        (6, 0x0C1A8D08, 0x0C1A8D24, 0x0C1A8D20),
        (8, 0x0C1A8F66, 0x0C1A8F82, 0x0C1A8F7E),
    ]:
        immediate(select-2, "movs", slot)
        immediate(select, "bl", 0x0C1A362C)
        require(literal(load) == 0x2C255C90, f"slot {slot} table")
        immediate(size, "movs", 18)
        immediate(load+4, "bl", 0x0C097530)
    require(literal(0x0C1A9462) == 0x2C255CA4, "alternate table")
    immediate(0x0C1A9460, "movs", 18)
    immediate(0x0C1A9464, "bl", 0x0C097530)
    for name, pos in [("A2DP", 0x23DC90), ("alternate", 0x23DCA4), ("default", 0x23DCB8)]:
        print(f"{name} {pos:#08x}: {read(pos, '18b')}")
    immediate(0x0C09E9A6, "lsrs", 1)
    immediate(0x0C09E9A8, "bl", 0x0C09755C)
    immediate(0x0C09E9AC, "bl", 0x0C09C728)
    immediate(0x0C09C744, "cmn.w", 98)
    immediate(0x0C09C75A, "bl", 0x0C0B3924)
    for coefficient, db in zip(read(0x0C0B3A84-XIP, "5f"), (-0.1, -0.5, -1, -3, -9)):
        require(math.isclose(coefficient, 10**(db/20), rel_tol=2e-6), f"{db} dB coefficient")

    for va in (0x002C43B2, 0x002C4506):
        immediate(va, "asrs", 2, RAM2_CODE)
    for site, bridge, target in [(0x002C43CA, 0x002C4600, 0x0C1A4110),
                                 (0x002C43FC, 0x002C4760, 0x0C0DF690),
                                 (0x002C4454, 0x002C4850, 0x0C0DE814)]:
        immediate(site, "bl", bridge, RAM2_CODE)
        require(literal(bridge+2, RAM2_CODE) == target+1, "PCM veneer")
    for va, width in [(0x0C0DF730, 24), (0x0C0DF74C, 24), (0x0C0DEA74, 24), (0x0C0DEDAE, 16)]:
        immediate(va, "ssat", width)
    print("PCM: right shifts, three call bridges and four signed saturation sites OK")

    name = literal(0x002B2E68, RAM1_CODE)
    require(image.startswith(b"eve_plugin_xtm_ecns_dc\0", name-RAM1), "ECNS plugin name")
    anchor = literal(0x002B2E98, RAM1_CODE, "ldr.w")
    count, records = read(anchor-RAM1, "2I")
    require((count, records) == (6, 0x200B84C0), "ECNS parameter table")
    immediate(0x002B2EDC, "adds", 12, RAM1_CODE)
    decode(0x002B2EDE, "blx", RAM1_CODE)
    rows = [read(records-RAM1+i*12, "3I") for i in range(count)]
    print("ECNS module IDs:", [hex(row[2]) for row in rows])
    vtable, module = read(0x206EF0, "2I")
    require((vtable, module) == (0x2C21EB40, 0x10800), "DRC registration")
    require(read(vtable-FLASH, "3I") == (0x0C10524D, 0x0C105311, 0x0C105109), "DRC methods")
    require(literal(0x0C1052AA) == vtable, "DRC instance")
    require(image.startswith(b"drc\0", literal(0x0C105252)-FLASH), "DRC name")
    [(pointer, size, _)] = [row for row in rows if row[2] == module]
    require((pointer, size) == (0x200B8240, 48), "preset address and size")
    immediate(0x0C10510E, "cmp", size)
    immediate(0x0C105120, "bl", 0x0C10544C)
    immediate(0x0C105376, "bl", 0x0C105698)
    require(image.startswith(b"drc compress_thresh", literal(0x0C105658)-FLASH), "threshold log")
    preset = read(pointer-RAM1, "IffIIffIIffI")
    require(preset == (1, -13, 12, 2, 100, -120, 0.25, 10, 100, 10, 0, 0), "DRC preset fields")
    print(f"Elevoc DRC preset {pointer-RAM1:#08x}:", preset)
    for coeff, expected in zip(read(0xED900, "4f"), (1e-8, 20/math.log(10), 0.05, math.log(10))):
        require(math.isclose(coeff, expected, rel_tol=2e-6), "peak/gain constants")
    for site, state in [(0x0C10553E, 8), (0x0C105628, 12), (0x0C10565A, 0x6C), (0x0C1057BA, 0x64)]:
        require(decode(site, "vstr").operands[1].mem.disp == state, "DRC state")
    print("DRC: threshold, gain and smoothing anchors OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
