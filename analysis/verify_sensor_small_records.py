#!/usr/bin/env python3
"""Verify selected sensor layout fields and its ordinary diagnostic build banner."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory

HEADER = 0x1C8E10
SEG0 = (0x1C8EA0, 0x1E0C80, "Sensor segment 0", 0x20340000)
SEG3 = (0x1FBEF8, 0x1FBF70, "Sensor segment 3", 0x20306CAC)
HEADER_NAME = b".code_seg_map\0"
BANNER = (
    b"\n"
    b"CHIP=best1502p\n"
    b"CHIP_SUBSYS=sensor_hub\n"
    b"KERNEL=RTX5\n"
    b"BUILD_DATE=Jul 28 2026 16:36:59\n"
    b"REV_INFO=5dd27352-dirty:sensor_hub\n"
)
SPANS = (
    (0x1C8E1C, 0x1C8E20),
    (0x1C8E24, 0x1C8E30),
    (0x1C8E34, 0x1C8E42),
    (0x1FBEF8, 0x1FBF6F),
)


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    rows = inventory(data)
    check(SEG0 in rows and SEG3 in rows, "sensor record destinations")
    image_size, first_payload, first_record = unpack_from("<3I", data, HEADER+0x14)
    check((image_size, first_payload, first_record) == (0x33164,0x90,0x48),
          "known image layout words")
    check(HEADER+image_size == 0x1fbf74
          and (HEADER+first_record, HEADER+first_payload) == (0x1c8e58,0x1c8ea0)
          and first_payload-first_record == 6*12, "layout interval boundaries")
    banner_va = unpack_from("<I", data, HEADER+0xc)[0]
    check(banner_va == SEG3[3], "header value and record 3 destination")
    check(data[0x1c8e34:0x1c8e42] == HEADER_NAME
          and data.index(b"\0", 0x1c8e34, 0x1c8e42) == 0x1c8e41,
          "complete NUL-terminated layout label")
    check(len(BANNER) == 118 and data[SEG3[0]:0x1fbf6f] == BANNER+b"\0"
          and data.index(b"\0", SEG3[0], SEG3[1]) == 0x1fbf6e,
          "118 banner text bytes and first NUL in a 120-byte record")
    check(sum(b-a for a,b in SPANS) == 149
          and all(x[1] <= y[0] for x,y in zip(SPANS,SPANS[1:])), "disjoint data sizes")

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def off(addr):
        p = SEG0[0]+addr-0x00540000
        check(SEG0[0] <= p < SEG0[1], f"sensor instruction mapping at {addr:#x}")
        return p

    def at(addr):
        p = off(addr)
        i = next(md.disasm(data[p:p+4],addr,count=1),None)
        check(i is not None, f"Thumb instruction at {addr:#x}")
        return i

    def ins(addr, name, op):
        i = at(addr)
        check((i.mnemonic.split(".")[0], i.op_str) == (name,op), f"Thumb at {addr:#x}")

    for site in (0x543416,0x54341e):
        i = at(site)
        loc = i.operands[1]
        check(i.mnemonic == "ldr" and i.reg_name(i.operands[0].reg) == "r0"
              and loc.type == ARM_OP_MEM and loc.mem.base == ARM_REG_PC,
              f"banner pointer load at {site:#x}")
        target = ((site+4)&~3)+loc.mem.disp
        check(target == 0x543470 and unpack_from("<I",data,off(target))[0] == banner_va,
              f"banner pointer value at {site:#x}")

    for addr,name,op in (
        (0x546d1e,"movs","r0, #0"),
        (0x546d20,"bl","#0x5433d8"),
        (0x543418,"bl","#0x555194"),
        (0x54341c,"mov","r1, r0"),
        (0x543420,"bl","#0x5432f0"),
        (0x555194,"mov","r3, r0"),
        (0x555196,"ldrb","r2, [r3], #1"),
        (0x55519a,"cmp","r2, #0"),
        (0x55519c,"bne","#0x555196"),
        (0x55519e,"subs","r0, r3, r0"),
        (0x5551a0,"subs","r0, #1"),
        (0x5551a2,"bx","lr"),
    ):
        ins(addr,name,op)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image",type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked_image.read_bytes())
    except (ValueError,OSError) as exc:
        parser.exit(1,f"{exc}\n")
    print("Verified 149 sensor data bytes in four spans: header layout, full label and 118-byte banner plus NUL.")


if __name__ == "__main__":
    main()
