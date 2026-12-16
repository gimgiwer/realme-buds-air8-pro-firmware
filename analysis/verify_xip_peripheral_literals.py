#!/usr/bin/env python3
"""Verify normal Elevoc EQ/scene/input data without executing firmware."""
import argparse
import cmath
from hashlib import sha256
import math
from pathlib import Path
from struct import error, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
FLASH = 0x2C018000
SPANS = (
    (0x0EEF08, 0x0EEF18, "elevoc-multi-eq-weight-literals"),
    (0x0EEFFC, 0x0EF004, "elevoc-multi-eq-constructor-literals"),
    (0x0EF1EC, 0x0EF1F8, "elevoc-multi-eq-setter-literals"),
    (0x0EF224, 0x0EF228, "elevoc-scene-constructor-vtable-literal"),
    (0x0EF5B4, 0x0EF5D8, "elevoc-scene-arithmetic-and-trace-literals"),
    (0x0F02DC, 0x0F0300, "elevoc-plugin-input-constructor-literals"),
    (0x206B74, 0x206CB4, "elevoc-eight-hpf-coefficient-records"),
    (0x206CC0, 0x206CE0, "elevoc-multi-eq-scene-input-vtables"),
    (0x24256C, 0x24257C, "elevoc-hpf-16khz-pointers-init"),
    (0x242580, 0x242590, "elevoc-hpf-8khz-pointers-init"),
)

# Source instruction, PC pool address, expected word. Each pool word is consumed.
POOL = (
    (0x0C106E02, 0x0C106F08, 0x3E4CCCCD), (0x0C106E1C, 0x0C106F0C, 0),
    (0x0C106E2E, 0x0C106F10, 0x3CA3D70A), (0x0C106E36, 0x0C106F14, 0x3F7AE148),
    (0x0C106F1E, 0x0C106FFC, 0x2C1C141D), (0x0C106F56, 0x0C107000, 0x2C21ECC0),
    (0x0C10715C, 0x0C1071EC, 0x2C1C1426), (0x0C10715E, 0x0C1071F0, 0x2C1B707A),
    (0x0C10716A, 0x0C1071F4, 0x80000010),
    (0x0C10720C, 0x0C107224, 0x2C21ECCC),
    (0x0C107348, 0x0C1075B4, 0x3DCCCCCD), (0x0C107356, 0x0C1075B8, 0x3F666666),
    (0x0C107372, 0x0C1075BC, 0x42C80000), (0x0C107392, 0x0C1075C0, 0x2C1C1435),
    (0x0C10739C, 0x0C1075C4, 0x358637BD), (0x0C1073A4, 0x0C1075C8, 0),
    (0x0C10757C, 0x0C1075CC, 0x2C1C14AD), (0x0C1075A0, 0x0C1075D0, 0x2C1C149B),
    (0x0C1075AE, 0x0C1075D4, 0x80000010),
    (0x0C108140, 0x0C1082DC, 0x2C1C16DB), (0x0C10817C, 0x0C1082E0, 0x2C1C16E8),
    (0x0C1081AC, 0x0C1082E4, 0x2C21ECD8), (0x0C1081D0, 0x0C1082E8, 0x2C1C1707),
    (0x0C1081DA, 0x0C1082EC, 0x2C1C1721), (0x0C1081E6, 0x0C1082F0, 0x2C1C1746),
    (0x0C1081FE, 0x0C1082F4, 0x2C1C1742), (0x0C108260, 0x0C1082F8, 0x2C1C1778),
    (0x0C1082CC, 0x0C1082FC, 0x2C1C1763),
)

BANKS = (
    (16000, 0x24256C, (0x206C8C, 0x206C3C, 0x206BEC, 0x206B9C)),
    (8000, 0x242580, (0x206C64, 0x206C14, 0x206BC4, 0x206B74)),
)


def verify(image):
    def eq(actual, wanted, label):
        if actual != wanted:
            raise ValueError(f"{label}: expected {wanted!r}, got {actual!r}")

    def code(addr, raw):
        raw = bytes.fromhex(raw)
        p = addr-XIP
        eq(image[p:p+len(raw)], raw, f"Thumb at {addr:#x}")

    def words(off, *expected):
        eq(unpack_from(f"<{len(expected)}I", image, off), expected, f"words at {off:#x}")

    eq(sha256(image).hexdigest(), DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    for at, where, value in POOL:
        p = at-XIP
        ins = next(md.disasm(image[p:p+4], at, count=1), None)
        if ins is None or ins.mnemonic not in ("ldr", "ldr.w", "vldr") or len(ins.operands) != 2:
            raise ValueError(f"expected literal load at {at:#x}")
        src = ins.operands[1]
        if src.type != ARM_OP_MEM or src.mem.base != ARM_REG_PC:
            raise ValueError(f"expected literal operand at {at:#x}")
        eq(((at+4) & ~3)+src.mem.disp, where, f"PC literal address at {at:#x}")
        words(where-XIP, value)
    eq(set(a-XIP for _, a, _ in POOL),
       {i for a,b,_ in SPANS[:6] for i in range(a,b,4)}, "consumed local literal words")

    for at, raw in (
        (0x0C106E10, "77ee c77a b7ee 047a 67ee 877a"),
        (0x0C106E20, "f5ee c07a f1ee 10fa d8bf f0ee 477a"),
        (0x0C106E3A, "e8ee 077a 3346 c4ed 0e7a"),
        (0x0C106EEA, "77ee 487a 0244 67ee a67a d2ed 006a e6ee 887a"),
        (0x0C107164, "b6f5 0e7f 01d0"),
        (0x0C1071A2, "05f1 0802 fff7 6df9"),
        (0x0C1071B4, "05f1 9402 fff7 64f9"),
        (0x0C1071C6, "05f5 9072 fff7 5bf9"),
        (0x0C1071D8, "05f5 d672 fff7 52f9"),
        (0x0C106FA2, "0821 03a8 fff7 31fa"),
        (0x0C106FB2, "0821 03a8 fff7 29fa"),
        (0x0C106FC2, "0821 03a8 fff7 21fa"),
        (0x0C106FD2, "0821 03a8 fff7 19fa"),
        (0x0C106470, "6661"),
        (0x0C1064A2, "4369 8a46 9168 9942 00f3 8480"),
        (0x0C10653A, "1034"),
        (0x0C10735A, "e6ee 877a c4ed 127a"),
        (0x0C1073A8, "77ee 877a 94ed 117a c7ee 278a"),
        (0x0C1082C6, "fef7 87f9"),
        (0x0C10660C, "b1f5 fa5f 0e46 02d0 b1f5 7a5f 3ed1"),
        (0x0C10663C, "2b68 84ed 080a 13b9 a361"),
        (0x0C10664A, "1bb2 013b 032b 22d8"),
        (0x0C106652, "b6f5 7a5f 0cbf 114a 124a 616a 52f8 2330"),
        (0x0C10667C, "d3f8 14c0 9e69 dd69 186a 5b6a"),
        (0x0C106694, "0223 d5e7"),
        (0x0C106720, "fff7 ecfd d345 07f1 0807 08f1 0c08 06f1 0806"),
        (0x0C106300, "d2ed 004a 92ed 014a 3f4a d3ed 003a 93ed 013a d3ed 022a"),
        (0x0C10632C, "f1ee 644a b1ee 444a"),
        (0x0C1063CA, "a4ee a77a 013c 22ee a66a a4ee 267a a3ee 276a f0ee 676a a3ee 876a"),
    ):
        code(at, raw)
    words(0x0C1066A0-XIP, 0x200CC5E8, 0x200CC5FC)
    words(0x206CC0, 0x0C106F19, 0x0C107005, 0x0C107155, 0x0C1071F9,
          0x0C107229, 0x0C1075D9, 0x0C108139, 0x0C1080A5)
    eq(image[0x1A941D:0x1A9426], b"multi_eq\0", "multi EQ name")
    eq(image[0x1A96DB:0x1A96E8], b"plugin_input\0", "plugin input name")

    proven = set()
    for rate, ptr, rows in BANKS:
        words(ptr, *(a+FLASH for a in rows))
        for mode, (a, hz) in enumerate(zip(rows, (100, 120, 150, 200)), 1):
            proven.add(a)
            c = unpack_from("<10f", image, a)
            for k in (0, 5):
                eq((c[k+2], c[k+3]), (c[k+4], -2*c[k+2]), f"HPF zero at {a:#x}/{k}")
            z = cmath.exp(-2j*math.pi*hz/rate)
            result = 1.0
            for k in (0, 5):
                a1, a2, b0, b1, b2 = c[k:k+5]
                result *= (b0+b1*z+b2*z*z)/(1+a1*z+a2*z*z)
            if not math.isclose(abs(result), 2**-0.5, abs_tol=0.00015):
                raise ValueError(f"unexpected half-power response for {rate} Hz mode {mode}")
    eq(proven, set(range(0x206B74, 0x206CB4, 40)), "eight coefficient row starts")
    eq(image[0x206B9C:0x206BC4], image[0x206C64:0x206C8C], "equal normalized cutoff rows")
    previous, total = 0, 0
    for start, stop, label in SPANS:
        if not previous <= start < stop <= len(image):
            raise ValueError(f"invalid or overlapping span: {label}")
        previous = stop
        total += stop-start
        print(f"{start:#08x}\t{stop:#08x}\t{label}")
    local = sum(stop-start for start,stop,_ in SPANS if 0x0EDDE2<=start<stop<=0x0F2DE4)
    eq((len(SPANS), total, local), (10, 496, 112), "annotation geometry")
    print(f"{len(SPANS)} spans; {local} local bytes + {total-local} linked bytes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
