#!/usr/bin/env python3
"""Verify ordinary TL_ descriptors, inline peripheral dispatch data and literals."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory

XIP, FLASH = 0x0C018000, 0x2C018000
LO, HI = 0x0CD0EE, 0x0D2E54
# Named descriptor rows only. Offset of first name word, diagnostic name, Thumb entry.
DESCRIPTORS = (
    (0x204998, b"NTCTEMP", 0x0C0E583C),
    (0x2049B8, b"COMMONCHARGE", 0x0C0E5990),
    (0x2049C8, b"DEFAULTCHARGE", 0x0C0E5A50),
    (0x204A18, b"TOUCHSET", 0x0C0E5604),
    (0x204BA8, b"SET_MICST", 0x0C0EAC14),
    (0x204BB8, b"SET_HFMICST", 0x0C0E6D0C),
    (0x204F28, b"GETSLIDE", 0x0C0E6544),
    (0x204F38, b"GETBOXSTATE", 0x0C0E71BC),
    (0x204F48, b"GETKEYSTATE", 0x0C0E703C),
)
ROOTS = tuple(va for _, _, va in DESCRIPTORS) + (0x0C0EAE30,)
# (instruction VA, physical data start, count, literal bytes)
TABLES = (
    (0x0C0E6D70, 0x0CED74, 3, "8b5692"),
    (0x0C0E6D84, 0x0CED88, 4, "90824d89"),
    (0x0C0E705A, 0x0CF05E, 8, "17646d54585c6004"),
    (0x0C0E71DA, 0x0CF1DE, 4, "72787e33"),
    (0x0C0EAC78, 0x0D2C7C, 3, "8c5694"),
    (0x0C0EAC8C, 0x0D2C90, 4, "94834d8b"),
)
DATA = (
    (0x0CD98C, 0x0CD990, "xip-ntc-report-format-literal"),
    (0x0CDA48, 0x0CDA50, "xip-common-charge-literals"),
    (0x0CDB10, 0x0CDB18, "xip-default-charge-literals"),
    (0x0CE654, 0x0CE65C, "xip-slide-report-literals"),
    (0x0CED74, 0x0CED77, "xip-hf-mic-tbb-3"),
    (0x0CED88, 0x0CED8C, "xip-hf-mic-tbb-4"),
    (0x0CEF04, 0x0CEF0C, "xip-hf-mic-literals"),
    (0x0CF05E, 0x0CF066, "xip-key-state-tbb-8"),
    (0x0CF1DE, 0x0CF1E2, "xip-box-state-tbb-4"),
    (0x0D2C00, 0x0D2C14, "xip-mic-mode-literals"),
    (0x0D2C7C, 0x0D2C7F, "xip-mic-tbb-3"),
    (0x0D2C90, 0x0D2C94, "xip-mic-tbb-4"),
    (0x0D2E28, 0x0D2E30, "xip-mic-report-literals"),
    (0x0D2E38, 0x0D2E3C, "xip-slide-store-literal"),
    (0x0D2E44, 0x0D2E48, "xip-adjacent-state-store-literal"),
    (0x0D2E50, 0x0D2E54, "xip-adjacent-state-read-literal"),
)
# For each pool: one PC-relative consumer and observed word per aligned word.
POOLS = {
    0x0CD98C: ((0x0C0E596C, 0x2C1BFD78),),
    0x0CDA48: ((0x0C0E59A8, 0x2C1BFD88), (0x0C0E59C0, 0x2C1BFD80)),
    0x0CDB10: ((0x0C0E5A68, 0x2C1BFD98), (0x0C0E5A86, 0x2C1BFD80)),
    0x0CE654: ((0x0C0E6558, 0x200E048E), (0x0C0E6574, 0x2C1BFDE0)),
    0x0CEF04: ((0x0C0E6D44, 0x2C1BFDA8), (0x0C0E6E28, 0x200CA7A9)),
    0x0D2C00: ((0x0C0EABA6, 0x200E048D), (0x0C0EABB6, 0x00200004),
               (0x0C0EABB8, 0x200CE334), (0x0C0EABD8, 0x00100001),
               (0x0C0EABEE, 0x00100002)),
    0x0D2E28: ((0x0C0EAC4C, 0x2C1BFDA8), (0x0C0EADB8, 0x200E048D)),
    0x0D2E38: ((0x0C0EAE30, 0x200E048E),),
    0x0D2E44: ((0x0C0EAE3C, 0x200E048C),),
    0x0D2E50: ((0x0C0EAE48, 0x200E048C),),
}


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("expected unpacked 1.1.0.90 image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def at(va):
        p = va-XIP
        ins = next(md.disasm(image[p:p+4], va, count=1), None)
        if ins is None:
            raise ValueError(f"cannot decode {va:#x}")
        return ins

    def insn(va, name, op):
        i = at(va)
        equal((i.mnemonic, i.op_str), (name, op), f"Thumb at {va:#x}")

    def literal(va, p, value):
        ins = at(va)
        op = ins.operands[-1]
        equal((ins.mnemonic.split(".")[0], op.type, op.mem.base),
              ("ldr", ARM_OP_MEM, ARM_REG_PC), f"literal LDR at {va:#x}")
        equal(((va+4)&~3)+op.mem.disp, XIP+p, f"literal position at {va:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal value at {va:#x}")

    def text(ptr):
        p = ptr-FLASH
        if not 0 <= p < len(image):
            raise ValueError(f"not a flash text pointer: {ptr:#x}")
        return image[p:p+32].split(b"\0", 1)[0]

    xlo, xhi, _, va = next(r for r in inventory(image) if r[2] == "Main XIP before sensor")
    equal((va-xlo, xlo <= LO < HI <= xhi), (XIP, True), "XIP view")
    equal(all(LO <= a < b <= HI for a, b, _ in DATA), True, "spans inside window")
    equal(all(a[1] <= b[0] for a, b in zip(DATA, DATA[1:])), True, "disjoint spans")
    equal(sum(b-a for a, b, _ in DATA), 102, "annotated bytes")
    ranges = {a: b for a, b, _ in DATA}

    # The registration veneer is just beyond HI, and the flash catalogue is not
    # annotated here. Include only tagged ordinary rows, not neighbouring entries.
    literal(0x0C0EAE54, 0x0D2E60, 0x2C1BFE8C)
    equal(text(0x2C1BFE8C), b"TL_", "catalogue name")
    literal(0x0C0EAE56, 0x0D2E64, FLASH+0x204698)
    insn(0x0C0EAE5A, "b.w", "#0xc0f1f58")
    literal(0x0C0F1F5A, 0x0D9F88, 0x200E04BC)
    insn(0x0C0F1F6C, "cmp", "r3, #4")
    insn(0x0C0F1F80, "strd", "r1, r2, [r3, #4]")
    insn(0x0C0F178A, "ldr", "r7, [r3, #8]")
    insn(0x0C0F1856, "adds", "r7, #0x10")
    insn(0x0C0F1866, "ldr", "r5, [r7, #-0x10]")
    insn(0x0C0F1902, "ldr", "r6, [r7, #-0x4]")
    insn(0x0C0F1922, "blx", "r6")
    for p, label, entry in DESCRIPTORS:
        a, b, _, addr = unpack_from("<4I", image, p)
        equal((a, text(b), addr), (b, label, entry|1), f"descriptor {label!r}")
        equal((p-0x204698)%16, 0, "row alignment")
        equal(at(entry).mnemonic, "push.w", f"Thumb entry for {label!r}")

    for p, sources in POOLS.items():
        equal(p+4*len(sources), ranges[p], f"pool boundary {p:#x}")
        for i, (site, word) in enumerate(sources):
            literal(site, p+4*i, word)
    for p, label in ((0x2C1BFD88, b"common_charge"), (0x2C1BFD98, b"default_charge")):
        equal(text(p), label, "fixed label")
    insn(0x0C0E586A, "bl", "#0xc07dd0c")
    insn(0x0C0E586E, "ldrsh.w", "r2, [sp, #6]")
    insn(0x0C0E5876, "cmp", "r2, #0")
    insn(0x0C0E5878, "it", "lt")
    insn(0x0C0E587A, "orr", "sb, sb, #0x80")
    insn(0x0C0FED64, "b.w", "#0xc0eae30")
    insn(0x0C0FED74, "b.w", "#0xc0eae30")
    insn(0x0C0EAE32, "strb", "r0, [r3]")
    insn(0x0C0E655A, "ldrb.w", "r8, [r3]")
    insn(0x0C0E6E2A, "strb", "r2, [r3]")
    insn(0x0C0EAD32, "bl", "#0xc0eaba4")
    insn(0x0C0EAD9E, "bl", "#0xc0eaba4")
    insn(0x0C0EADAC, "bl", "#0xc0eaba4")
    insn(0x0C0EABBA, "str", "r1, [r3, #4]")
    insn(0x0C0E7070, "eor", "r0, r0, #1")
    insn(0x0C0E715C, "bl", "#0xc082984")
    insn(0x0C0E7254, "bl", "#0xc07fdfc")
    for va, m, op in (
        (0x0C0E6D68, "subs", "r7, #1"),
        (0x0C0E6D6A, "cmp", "r7, #2"),
        (0x0C0E6D6C, "bhi.w", "#0xc0e6ea6"),
        (0x0C0E6D80, "cmp", "r7, #3"),
        (0x0C0E6D82, "bhi", "#0xc0e6d38"),
        (0x0C0E7054, "cmp.w", "r8, #7"),
        (0x0C0E7058, "bhi", "#0xc0e7140"),
        (0x0C0E71D4, "cmp", "r5, #3"),
        (0x0C0E71D6, "bhi.w", "#0xc0e7300"),
        (0x0C0EAC70, "subs", "r7, #1"),
        (0x0C0EAC72, "cmp", "r7, #2"),
        (0x0C0EAC74, "bhi.w", "#0xc0eadb6"),
        (0x0C0EAC88, "cmp", "r7, #3"),
        (0x0C0EAC8A, "bhi", "#0xc0eac40"),
    ):
        insn(va, m, op)
    for (branch, p, count, hex_bytes), reg in zip(TABLES, (7, 7, 8, 5, 7, 7)):
        insn(branch, "tbb", f"[pc, r{reg}]")
        equal((branch+4, p+count), (XIP+p, ranges[p]), "inline table boundaries")
        entries = image[p:p+count]
        equal(entries, bytes.fromhex(hex_bytes), "table entries")
        for value in entries:
            target = branch+4+2*value
            equal(XIP+p+count <= target < XIP+HI and at(target).size in (2, 4), True,
                  "Thumb target in scoped window and outside table")
        if count == 3:
            equal(image[p+count], 0, "separate padding byte")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except ValueError as exc:
        parser.error(str(exc))
    print("OK: 9 scoped TL_ descriptors, 6 bounded TBB tables, 16 XIP data spans")


if __name__ == "__main__":
    main()
