#!/usr/bin/env python3
"""Verify selected sensor DSP cross-references in the known unpacked image."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_IMM, ARM_REG_PC

import sys
sys.dont_write_bytecode = True

from map_firmware import DIGEST, inventory

# entry, call site, expected string offset and memory address, reference kind, sites
ANCHORS = {
    "anc_ff_fir_lms_create": (0x4C2F80, 0x54A07C, 0x1FA6D0, 0x202E04A4, "mov", (0x4C2FB2, 0x4C2FBA)),
    "anc_ff_fir_lms_process": (0x4C4560, 0x4C0824, 0x1FA751, 0x202E0525, "mov", (0x4C4770, 0x4C477C)),
    "event_detection_process": (0x4C9838, 0x4C067A, 0x1FAB8C, 0x202E0960, "mov", (0x4C9946, 0x4C9950)),
    "wind_identify_create": (0x4CCE98, 0x4C8B1A, 0x1F4788, 0x4CCF7C, "adr", (0x4CCEAC,)),
    "wind_identify": (0x4CCFE0, 0x4C8FFE, 0x1F51E0, 0x4CD9D4, "adr", (0x4CD4A0,)),
    "tonly_anc_get_fir_lms_choose_mode": (0x549E84, 0x4C09AA, 0x1E5C90, 0x20305130, "literal", (0x549F2E, 0x549F76)),
    "fir_lms_cp_init": (0x54A43C, 0x549FEE, 0x1E5FFC, 0x2030549C, "literal", (0x54A4BA, 0x54A4EC)),
}

def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence did not match: {label}")

def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    rows = {name:(a,b,ram) for a,b,name,ram in inventory(data)}
    views = [(a,b,ram) for name,(a,b,ram) in rows.items()
             if name in {f"Sensor segment {n}" for n in range(6)}]
    views += [(a,b,ram-0x1FE00000) for a,b,ram in
              [rows["Sensor segment 0"], rows["Sensor segment 4"]]]

    def offset(va):
        for a,b,base in views:
            if base <= va < base+b-a:
                return a+va-base
        raise ValueError(f"Unmapped sensor address {va:#x}")

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True
    def insn(va):
        at = offset(va)
        i = next(cs.disasm(data[at:at+4], va, count=1), None)
        require(i is not None, f"decode {va:#x}")
        return i

    for name,(entry,call,off,expected,kind,sites) in ANCHORS.items():
        string = name.encode()+b"\x00"
        require(offset(expected) == off and data[off:off+len(string)] == string, name)
        caller = insn(call)
        require(caller.mnemonic == "bl" and caller.operands[0].type == ARM_OP_IMM
                and caller.operands[0].imm == entry, f"{name} direct call")
        prologue = insn(entry)
        require(prologue.mnemonic.startswith("push") and "lr" in prologue.op_str,
                f"{name} prologue")
        refs = [insn(va) for va in sites]
        if kind == "mov":
            lo,hi = refs
            require((lo.mnemonic,hi.mnemonic)==("movw","movt")
                    and lo.operands[0].reg==hi.operands[0].reg, f"{name} MOVW/MOVT")
            actual = [lo.operands[1].imm | hi.operands[1].imm << 16]
        elif kind == "literal":
            actual = []
            for ins in refs:
                require(ins.mnemonic.startswith("ldr") and ins.operands[1].mem.base==ARM_REG_PC,
                        f"{name} literal load")
                address = ((ins.address+4)&~3) + ins.operands[1].mem.disp
                actual.append(unpack_from("<I",data,offset(address))[0])
        else:
            (ins,) = refs
            require(ins.mnemonic=="adr" or
                    (ins.mnemonic=="addw" and ins.operands[1].reg==ARM_REG_PC),
                    f"{name} PC-relative address")
            actual = [((ins.address+4)&~3) + ins.operands[-1].imm]
        require(all(va==expected for va in actual), f"{name} reference destination")
        print(name, f"entry={entry:#010x}", f"file={offset(entry):#08x}",
              f"caller={call:#010x}", f"string={expected:#010x}", sep="\t")

    require(insn(0x4CD5F6).mnemonic == "cmp" and insn(0x4CD5F6).operands[1].imm == 6,
            "wind table limit")
    require(insn(0x4CD5FC).mnemonic.startswith("bhi") and
            insn(0x4CD5FC).operands[0].imm == 0x4CD6F0, "wind table fallback")
    require(insn(0x4CD600).mnemonic == "tbb", "wind byte table")
    table = 0x4CD604
    targets = [table+2*x for x in data[offset(table):offset(table)+7]]
    require(targets == [0x4CD60C,0x4CD6F0,0x4CD63C,0x4CD6F0,0x4CD674,0x4CD6F0,0x4CD6B0],
            "wind table targets")
    print("wind-state-table", ", ".join(f"{va:#010x}" for va in targets), sep="\t")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    verify(args.unpacked.read_bytes())

if __name__ == "__main__":
    main()
