#!/usr/bin/env python3
"""Read-only checks for the 1.1.0.90 main MCU EQ coefficient route."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST

XIP = 0x0C018000

def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")

def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def insn(va, op, immediate=None):
        p = va-XIP
        i = next(cs.disasm(data[p:p+4],va,count=1),None)
        require(i is not None and i.mnemonic.split(".")[0] == op, f"{va:#x} {op}")
        if immediate is not None:
            operand = i.operands[-1]
            require(operand.type == ARM_OP_IMM and operand.imm == immediate,
                    f"{va:#x} immediate {immediate:#x}")
        return i

    def pool(va, opcode):
        mem = insn(va,opcode).operands[1].mem
        require(mem.base == ARM_REG_PC, f"literal {va:#x}")
        return ((va+4)&~3)+mem.disp-XIP

    for va,op,imm in [
        (0x0C1A39C0,"bl",0x0C1A38C0),(0x0C1A38D6,"mov",0x28C),
        (0x0C1A38EC,"bl",0x0C07B054),(0x0C1A3942,"bl",0x0C07B084),
        (0x0C07B060,"mov",0x4C),(0x0C07B090,"mov",0x4C),
        (0x0C1A396A,"add",0x0C),(0x0C1A399C,"adds",4),
        (0x0C1A389E,"cmp",40),(0x0C0AD958,"cmp",40),
        (0x0C1A390C,"bl",0x0C0AD938),(0x0C1A3920,"bl",0x0C0AD938),
        (0x0C1A3910,"mov",0x3C4),(0x0C1A3924,"mov",0x3C4),
        (0x0C0AD9A2,"mov",0x788),(0x0C0ADB72,"add",0x18),
        (0x0C0ADB76,"add",0x10),(0x0C0ADBBE,"bl",0x0C0AD830),
        (0x0C0ADA64,"bmi",0x0C0ADBAE),(0x0C0ADA8A,"mov",0x08000000),
        (0x0C0AD84A,"beq",0x0C0AD8E8),(0x0C0AD858,"cmp",5),
        (0x0C0AD85A,"bne",0x0C0AD920),(0x0C105DD4,"cmp",6)
    ]:
        insn(va,op,imm)

    for va,expected in [(0x0C1A3916,0x20135974),(0x0C1A392A,0x20135D38),
                        (0x0C0AD942,0x200D9064),(0x0C0ADA54,0x41A00000),
                        (0x0C105DD8,0x2C21EB58)]:
        require(unpack_from("<I",data,pool(va,"ldr"))[0] == expected, f"pool {va:#x}")
    require(unpack_from("<I",data,pool(0x0C1A3884,"vldr"))[0] == 0, "gain-offset float bits")
    require(insn(0x0C1A3966,"add").operands[-1].shift.value == 4, "16-byte merge index")
    print("EQ: 652-byte parameter configuration; 4-record optional merge; maximum count 40")
    print("EQ: two 964-byte coefficient buffers; 16-byte input and 24-byte output strides")
    print("EQ: normalized frequency gate and 2^27 coefficient scale; six hardware types vs seven diagnostic labels")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
