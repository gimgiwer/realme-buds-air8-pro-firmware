#!/usr/bin/env python3
"""Check A2DP descriptor, callback and queue references in unpacked 1.1.0.90. No target execution."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_REG_PC, ARM_OP_IMM, ARM_OP_MEM

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
TEXT = 0x00200B80
DATA = 0x20010300
# Slot: codec, XIP descriptor load, r0 and r1 setup, registration BL,
#       output acquire, input peek, input consume, output publish, queue setup.
SITES = {
    1: ("SBC",     0x0C102B72, 0x201156, 0x201158, 0x20115A, 0x20121C, 0x201304, 0x2012EC, 0x201392, 0x200CFE),
    4: ("AAC",     0x0C1029CE, 0x201106, 0x201100, 0x20110A, 0x2012A2, 0x2012F2, 0x2013CA, 0x201478, 0x200DC0),
    6: ("LHDC",    0x0C102B78, 0x209622, 0x209620, 0x209626, 0x208C94, 0x208D26, 0x208CF0, 0x208D7E, 0x208ED0),
    8: ("LHDC v5", 0x0C1029EA, 0x201248, 0x201246, 0x20124A, 0x200B98, 0x200C34, 0x200BFC, 0x200C82, 0x200DE4),
}


def require(ok, label):
    if not ok:
        raise ValueError(f"Mismatch: {label}")


def verify(image):
    require(sha256(image).hexdigest() == DIGEST, "expected the unpacked 1.1.0.90 image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    table = [n - 0x2C018000 for n in unpack_from("<52I", image, 0x1C1414)]

    def insn(at, delta):
        f = at - delta
        return next(md.disasm(image[f:f+4], at, count=1))

    def literal(at, delta, reg):
        ins = insn(at, delta)
        dest, src = ins.operands
        require(ins.mnemonic.startswith("ldr") and ins.reg_name(dest.reg) == reg and
                src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC, f"literal load {at:#x}")
        address = (at & ~3) + 4 + src.mem.disp
        return unpack_from("<I", image, address - delta)[0]

    def call(at, delta):
        ins = insn(at, delta)
        require(ins.mnemonic == "bl" and ins.operands[0].type == ARM_OP_IMM, f"BL {at:#x}")
        return ins.operands[0].imm

    cp = 0x00200000 - 0x1D0C8
    mcu = 0x002B9B20 - 0xB5A8
    require(literal(0x0C1029F2, XIP, "r6") == 0x20100300, "active record")
    require(image[0xEAA0A:0xEAA0E] == bytes.fromhex("23 6d 98 47"), "ldr r3,[r4,#0x50]; blx r3")
    require(literal(0x0C1038B8, XIP, "r2") == literal(0x2008C8, cp, "r4") == 0x2010163C,
            "shared callback pointer")
    require(literal(0x0C1038D0, XIP, "r1") == 0x200C5F60 and
            unpack_from("<I", image, 0x179EC)[0] == 0x002008C1, "resident dispatcher")
    require(insn(0x2008DA, cp).mnemonic == "blx", "indirect callback")
    require(call(0x2C3E6C, mcu) == 0x200850, "queue initialization")
    for pos, reg, address in [(0x2C3E2C, "r3", 0x200102EC), (0x2C3E38, "r7", 0x200102F0),
                              (0x2C3E46, "r3", 0x200102F4), (0x2C3E54, "r3", 0x200102F8)]:
        require(literal(pos, mcu, reg) == address, f"queue at {address:#x}")

    for slot, sites in SITES.items():
        name, load, cb_load, mode, register, acquire, peek, consume, publish, setup = sites
        delta = TEXT - table[26+slot]
        descriptor = literal(load, XIP, "r5" if slot in (1, 4) else "r1")
        offset = table[slot] + descriptor - DATA
        require(table[slot] <= offset and offset + 0x70 <= table[13+slot], "descriptor bounds")
        fields = unpack_from("<IBB", image, offset)
        require(fields == ((44100, 2, 16) if slot in (1, 4) else (96000, 2, 24)), "initial format")
        ops = unpack_from("<14I", image, offset + 0x28)
        require(not any(image[offset+0x60:offset+0x70]), "trailing zeros")
        cb = literal(cb_load, delta, "r0")
        for p in (*ops, cb):
            require(p & 1 and table[26+slot] <= (p & ~1) - delta < table[39+slot], f"slot {slot}: {p:#x}")
        require(image[mode-delta:mode-delta+2] == bytes.fromhex("02 21"), "movs r1,#2")
        veneer = call(register, delta)
        require(image[veneer-delta:veneer-delta+16] == bytes.fromhex(
            "01 b4 02 48 84 46 01 bc 60 47 00 bf a9 38 10 0c"), "registration veneer")
        targets = [call(at, delta) for at in (acquire, peek, consume, publish, setup)]
        require(targets == [0x2009A0, 0x200900, 0x200958, 0x2009FC, 0x2C3E08], "queue calls")
        print(f"{slot} {name}: file={offset:#08x} RAM={descriptor:#010x} initial={fields} "
              f"init={ops[0]-1:#010x} veneer={veneer:#010x} callback={cb-1:#010x}")
        print("  operation addresses (Thumb bit cleared):", " ".join(f"{p-1:08x}" for p in ops))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
