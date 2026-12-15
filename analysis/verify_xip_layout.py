#!/usr/bin/env python3
"""Read-only validation of the main XIP audio-rate and input-gain tables."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
BASE = 0x0C018000
FLASH = 0x2C018000
SPANS = (
    (0x1C1610, 0x1C16D0, "capture-rates", "b11c5d0ef790fa32649653b3794dff2c17e5d5cf2d05fbad76408607667c44da"),
    (0x1C16D0, 0x1C16E0, "capture-volume", "4b58653f7982204c862d43a2eb58d02dff501b6f475916da595de9f8b7244cd8"),
    (0x1C16E0, 0x1C1800, "playback-rates", "a2fadcda73b21fbfb7f7a7aae0c82343150173f6941e67a4478a5c657521730d"),
    (0x1C1B54, 0x1C1B5C, "analog-input-gain", "1a4cadc7daf51bfecc83728b953c74615bd6f773b488259fa651cd652de8d2a5"),
    (0x1C1B5C, 0x1C1B61, "analog-input-defaults", "e69e434f5fc3b1b17648f5e5b96e60fc4430cb16773f3bf4cebb7f3007600944"),
)


def verify(d):
    def check(v, label):
        if not v:
            raise ValueError(f"Evidence mismatch: {label}")

    check(sha256(d).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, m, value=None, ops=None):
        p = a-BASE
        i = next(md.disasm(d[p:p+4], a, count=1), None)
        check(i is not None and i.mnemonic.split(".")[0] == m, f"{m} at {a:#x}")
        if value is not None:
            op = i.operands[-1]
            v = (op.imm if op.type == ARM_OP_IMM else
                 op.mem.disp if op.type == ARM_OP_MEM else None)
            check(v == value, f"operand at {a:#x}")
        if ops:
            check(i.op_str == ops, f"operands at {a:#x}")
        return i

    def literal(a):
        op = ins(a, "ldr").operands[1]
        check(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC, f"literal {a:#x}")
        return unpack_from("<I", d, ((a+4)&~3)+op.mem.disp-BASE)[0]

    def cstring(a):
        p = a-FLASH
        return d[p:d.index(0,p,p+96)].decode("ascii")

    def hits(rows):
        for a,m,v in rows:
            ins(a,m,v)

    for b,e,label,digest in SPANS:
        check(sha256(d[b:e]).hexdigest() == digest, label)
        print(f"{b:06x}..{e:06x} {e-b:3} {label}")

    cap = list(iter_unpack("<II4B", d[0x1C1610:0x1C16D0]))
    play = list(iter_unpack("<II4BI", d[0x1C16E0:0x1C1800]))
    check(len(cap)==16 and len(play)==18, "row counts")
    cap_keys = {r[0] for r in cap}
    play_keys = {r[0] for r in play}
    check(cap_keys < play_keys and play_keys-cap_keys == {22050,24000}, "extra DAC rate keys")
    check(all(tuple(caprow)==tuple(playrow[:6]) for caprow,playrow in
              zip(cap,(r for r in play if r[0] in cap_keys),strict=True)),
          "matching shared row fields")
    check({r[0] for r in cap if r[1]==24000000} == {8463,16927,50781}, "resample-only keys")
    check({r[1] for r in cap if r[1]!=24000000} == {22579200,24576000}, "other clock values")
    check(all(r[2]%r[3]==0 for r in play), "integer divider checks")
    check(literal(0x0C09E50C) == 0x2C1D9610 == literal(0x0C09E912), "ADC lookup and tuning")
    check(literal(0x0C09E252) == 0x2C1D96E0 == literal(0x0C09ED54), "DAC1 and DAC2 lookup")
    hits(((0x0C09E550,"ldr",12),(0x0C09E556,"beq",0x0C09E75E),
          (0x0C09E55C,"cmp",16),(0x0C09ED6A,"ldr",16),(0x0C09ED64,"cmp",18),
          (0x0C09E768,"ldrb",9),(0x0C09E76A,"ldrb",8),(0x0C09E774,"udiv",None),
          (0x0C09E778,"smulbb",None),(0x0C09ED76,"ldrb",9),(0x0C09ED7A,"ldrb",8),
          (0x0C09ED82,"udiv",None),(0x0C09ED86,"smulbb",None),
          (0x0C09E62E,"ldrb",10),(0x0C09E6A8,"ldrb",11),
          (0x0C09EEA4,"ldrb",10),(0x0C09EECA,"ldrb",11),
          (0x0C09E5EC,"cmp",None),(0x0C09E5EE,"beq",0x0C09EC40),
          (0x0C09EE68,"cmp",None),(0x0C09EE6A,"beq",0x0C09EFBE),
          (0x0C09E920,"vldr",4),(0x0C09E930,"vdiv",None),
          (0x0C09EDDA,"vldr",4),(0x0C09EDF2,"vdiv",None)))
    check(literal(0x0C09E5EA) == 24000000 == literal(0x0C09EE66), "special reference test")
    check("capture sample rate %u is for resample only" in cstring(literal(0x0C09EC44)), "ADC diagnostic")
    check("playback sample rate %u is for resample only" in cstring(literal(0x0C09EFC2)), "DAC2 diagnostic")
    ins(0x0C09E930,"vdiv",ops="s15, s13, s14")
    ins(0x0C09EDF2,"vdiv",ops="s15, s16, s14")

    # Capture volume and analog input steps are separate consumers.
    check(literal(0x0C097590)==0x2C1D96D0, "capture volume LUT")
    check(unpack_from("<16b",d,0x1C16D0) == (-99,*range(0,29,2)), "signed capture volume steps")
    hits(((0x0C097592,"cmp",15),(0x0C097598,"ldrsb",15),
          (0x0C09E17A,"bl",0x0C097590),(0x0C09E1A8,"bl",0x0C09C514),
          (0x0C09C5B2,"sxtb",None),(0x0C09C574,"bl",0x0C0B3924),
          (0x0C0A382A,"cmp",7),(0x0C0A383C,"add",None),(0x0C0A383E,"cmp",None),
          (0x0C0A3886,"bl",0x0C0A3814),(0x0C0A38A4,"lsls",10),
          (0x0C0A4802,"ldm",None),(0x0C0A4810,"str",0),(0x0C0A4812,"strb",4)))
    check(literal(0x0C0A3816)==0x2C1D9B54 and literal(0x0C0A47FE)==0x2C1D9B5C,
          "analog gain selection and defaults")
    check(unpack_from("<8b",d,0x1C1B54) == tuple(range(-9,13,3)), "analog gains")
    check(unpack_from("<5b",d,0x1C1B5C) == (9,)*5, "analog defaults")
    print("509 bytes verified; ADC 16 rows, DAC 18 rows, separate digital and analog gain tables")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("unpacked", type=Path)
    try:
        verify(p.parse_args().unpacked.read_bytes())
    except (OSError, ValueError) as e:
        p.error(str(e))
