#!/usr/bin/env python3
"""Verify ordinary audio and timebase helpers in a Main RAM2 slice."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, CS_GRP_JUMP, CS_GRP_RET
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory

XIP, LOAD, DELTA = 0x0C018000, 0x200B9B20, 0x1FE00000
RAM2_FILE, LO, HI = 0x00B5A8, 0x012DEE, 0x015790
ISA = LOAD - DELTA
DATA = (
    (0x01489C, 0x0148D0, "ram2-half-window-selector-literals"),
    (0x015168, 0x015174, "ram2-audio-counter-address-literals"),
    (0x015234, 0x01523C, "ram2-timebase-measurement-literals"),
    (0x0152AC, 0x0152B8, "ram2-timebase-wait-literals"),
)
# Direct BL sample, XIP veneer, stored odd instruction-side destination.
VENEERS = (
    (0x0C0E45DA, 0x0C1B6450, 0x002C2D51),
    (0x0C0FFBC0, 0x0C1B58D0, 0x002C32B9),
    (0x0C1A439A, 0x0C1B5430, 0x002C367D),
    (0x0C0986DE, 0x0C1B6030, 0x002C36ED),
    (0x0C09A986, 0x0C1B60B0, 0x002C37B5),
)
# Load-view addresses to feed the existing static walker.
ROOTS = tuple((w&~1)+DELTA for w in (*(v[2] for v in VENEERS), 0x002C2E49, 0x002C3001))
POOLS = {
    0x01489C: (
        (0x002C2D64, 0x200C4948), (0x002C2D66, 0x200C4924),
        (0x002C2D7E, 0x200C4E34), (0x002C2D8E, 0x200C4B2C),
        (0x002C2D9E, 0x200C4AA8), (0x002C2DB4, 0x200C4F38),
        (0x002C2DCA, 0x200C513C), (0x002C2DD2, 0x200C4C30),
        (0x002C2DDA, 0x200C49A4), (0x002C2DF8, 0x200C4900),
        (0x002C2DFA, 0x200C498C), (0x002C2E04, 0x200C4974),
        (0x002C2E0E, 0x200C495C),
    ),
    0x015168: ((0x002C3698, 0x200B8DE4), (0x002C36D0, 0x200B8C44),
               (0x002C36DA, 0x200B8C5C)),
    0x015234: ((0x002C36FA, 0xE0001000), (0x002C3710, 0x40003000)),
    0x0152AC: ((0x002C37C2, 0x40003000), (0x002C37E0, 0x0A7C5AC5),
               (0x002C37F2, 0xD1B71759)),
}
# Selected finite switch leaves (branch destination, written flag, returned pointer).
# Some accepted pairs share a leaf, so there are fewer leaves than pairs.
WINDOW_LEAVES = (
    (0x002C2D7A, 1, 0x200C4E34), (0x002C2D8A, 0, 0x200C4B2C),
    (0x002C2D9A, 0, 0x200C4AA8), (0x002C2DB0, 1, 0x200C4F38),
    (0x002C2DBE, 0, 0x200C4F38), (0x002C2DC6, 0, 0x200C513C),
    (0x002C2DCE, 1, 0x200C4C30), (0x002C2DD6, 1, 0x200C49A4),
    (0x002C2DDE, 0, 0x200C4E34), (0x002C2DE6, 0, 0x200C4C30),
    (0x002C2DEE, 0, 0x200C49A4),
)


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("expected unpacked 1.1.0.90 image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def off(addr):
        if addr >= XIP:
            return addr-XIP
        if addr < ISA:
            return addr-0x002B0200+0x20B0
        return addr-ISA+RAM2_FILE

    def at(va):
        p = off(va)
        i = next(md.disasm(image[p:p+4], va, count=1), None)
        if i is None:
            raise ValueError(f"cannot decode {va:#x}")
        return i

    def insn(va, name, op):
        i = at(va)
        equal((i.mnemonic, i.op_str), (name, op), f"Thumb at {va:#x}")

    def bl(va, target):
        insn(va, "bl", f"#{target:#x}")

    def ldr_word(va, p, w):
        i = at(va)
        op = i.operands[-1]
        equal((i.mnemonic.split(".")[0], op.type, op.mem.base),
              ("ldr", ARM_OP_MEM, ARM_REG_PC), "PC-relative word load")
        loc = off(((va+4)&~3)+op.mem.disp)
        if p is not None:
            equal(loc, p, f"literal offset at {va:#x}")
        equal(unpack_from("<I", image, loc)[0], w, f"literal value at {va:#x}")

    def text_ram(addr, want):
        p = off(addr-DELTA)
        equal(image[p:p+len(want)+1], want+b"\0", f"ASCII at {addr:#x}")

    equal(next(r for r in inventory(image) if r[2]=="Main RAM2"),
          (RAM2_FILE, 0x019B88, "Main RAM2", LOAD), "RAM2 mapping")
    equal(all(LO <= a < b <= HI for a,b,_ in DATA), True, "window bounds")
    equal(all(a[1] <= b[0] for a,b in zip(DATA, DATA[1:])), True, "disjoint data")
    equal(sum(b-a for a,b,_ in DATA), 84, "data bytes")
    equal(all(LO <= off(r-DELTA) < HI for r in ROOTS), True, "walker roots in window")
    bounds={a:b for a,b,_ in DATA}
    for p,sources in POOLS.items():
        equal(p+4*len(sources), bounds[p], f"pool end {p:#x}")
        for i,(site,w) in enumerate(sources):
            ldr_word(site,p+4*i,w)
    for caller,veneer,ptr in VENEERS:
        bl(caller,veneer)
        equal(image[off(veneer):off(veneer)+12], bytes.fromhex("01b4 0248 8446 01bc 6047 00bf"),
              "XIP-to-RAM Thumb veneer")
        ldr_word(veneer+2, off(veneer)+12, ptr)

    text_ram(0x200C4948, b"get_conj_win_half")
    text_ram(0x200C495C, b"get_conj_win_half_512")
    text_ram(0x200C4974, b"get_conj_win_half_256")
    text_ram(0x200C498C, b"get_conj_win_half_128")
    for va,r,k,dest in (
        (0x002C2D50,0,256,0x002C2D6C), (0x002C2D58,0,512,0x002C2DA2),
        (0x002C2D5E,0,128,0x002C2D92), (0x002C2D6C,1,120,0x002C2DEE),
        (0x002C2D72,1,60,0x002C2DD6), (0x002C2D76,1,64,None),
        (0x002C2D82,1,128,0x002C2DDE), (0x002C2D86,1,160,None),
        (0x002C2D92,1,60,0x002C2DC6), (0x002C2D96,1,64,None),
        (0x002C2DA2,1,240,0x002C2DE6), (0x002C2DA8,1,120,0x002C2DCE),
        (0x002C2DAC,1,128,None), (0x002C2DB8,1,256,None),
    ):
        i=at(va)
        equal((i.mnemonic.split(".")[0], md.reg_name(i.operands[0].reg), i.operands[1].imm),
              ("cmp", f"r{r}", k), f"size compare {va:#x}")
        if dest is not None:
            site=va+i.size+(2 if va==0x002C2D50 else 0)
            insn(site,"beq",f"#{dest:#x}")
    # The last in-scope instructions before these two pools enter the same
    # diagnostic halt. Follow local successors conservatively, treating all
    # nested calls as if they could return. No target code is executed.
    for site in (0x002C2D68, 0x002C2DFC, 0x002C2E06, 0x002C2E10, 0x002C36D2, 0x002C36DC):
        bl(site, 0x002B4A48)
    bl(0x002B4A96, 0x002B547C)
    seen, halt, queue = set(), set(), [0x002B547C]
    while queue:
        v = queue.pop()
        if v in seen:
            continue
        seen.add(v)
        equal(0x002B547C <= v < 0x002B567A, True, "diagnostic halt local CFG bound")
        i = at(v)
        n = v+i.size
        m = i.mnemonic.split(".")[0]
        if m in ("bl", "blx"):
            queue.append(n)
        elif m in ("cbz", "cbnz") or i.group(CS_GRP_JUMP):
            equal(i.operands[-1].type, ARM_OP_IMM, "local direct branch")
            to = i.operands[-1].imm
            if to == v and m == "b":
                halt.add(v)
            else:
                queue.append(to)
            if m != "b":
                queue.append(n)
        else:
            equal(i.group(CS_GRP_RET) or ARM_REG_PC in i.regs_access()[1], False,
                  "no local return or other PC assignment")
            queue.append(n)
    equal(halt, {0x002B55C8}, "diagnostic halt self-loop")
    insn(0x002B55C8, "b", "#0x2b55c8")

    for va,flag,pointer in WINDOW_LEAVES:
        insn(va,"movs",f"r3, #{flag}")
        insn(va+2,"str","r3, [r2]")
        ldr_word(va+4,None,pointer)
        insn(va+6,"pop","{r3, pc}")
    insn(0x0C0E45E0,"ldr","r2, [r4, #0x28]")
    insn(0x0C0E45E6,"lsls","r3, r2")

    # Two XIP factory sites place a state/worker pair at object +0x14/+0x18.
    bl(0x0C10005C,0x0C1B452C)
    bl(0x0C0E1162,0x0C1B46A0)
    bl(0x0C0E1170,0x0C1B46A0)
    for branch,p,raw in ((0x0C1B455A,0x19C55E,"152638495c6d7e04"),
                         (0x0C1B46CE,0x19C6D2,"16293c4e63758704")):
        insn(branch,"tbb","[pc, r5]")
        equal(off(branch+4),p,"factory table position")
        equal(image[p:p+8],bytes.fromhex(raw),"factory TBB bytes")
    insn(0x0C1B4554,"cmp","r5, #7")
    insn(0x0C1B46C8,"cmp","r5, #7")
    for site, literal_p, ptr in (
        (0x0C1B4576,0x19C688,0x002C2E49), (0x0C1B4598,0x19C690,0x002C3001),
        (0x0C1B4712,0x19C818,0x002C3001), (0x0C1B47AA,0x19C810,0x002C2E49),
    ):
        ldr_word(site,literal_p,ptr)
        insn(site+4,"strd","r0, r2, [r4, #0x14]")
    for va,op in ((0x002C32BA,"r4, [r0, #0x10]"), (0x002C32C0,"r4, [r0, #0xc]"),
                  (0x002C32C4,"r4, [r0, #8]")):
        insn(va,"ldr",op)
    insn(0x002C32C8,"ldrd","r0, r4, [r0, #0x14]")
    insn(0x002C32CC,"blx","r4")
    for va,m,op in (
        (0x002C2E52,"cmp.w","ip, #0x10"), (0x002C2E5E,"cmp.w","ip, #0x18"),
        (0x002C2E64,"cmp.w","ip, #0x20"), (0x002C300C,"cmp","r4, #0x10"),
        (0x002C3018,"cmp","r4, #0x18"), (0x002C301E,"cmp","r4, #0x20"),
        (0x002C311A,"b.w","#0x2c47d0"), (0x002C322A,"b.w","#0x2c4640"),
        (0x002C32B4,"b.w","#0x2c48b0"),
    ):
        insn(va,m,op)
    bl(0x002C2E74,0x002C47D0)
    bl(0x002C2F12,0x002C4640)
    bl(0x002C2FBE,0x002C48B0)
    ldr_word(0x002C47D2,0x016264,0x0C0E1C19)
    ldr_word(0x002C4642,0x0160D4,0x0C0E1CF5)
    ldr_word(0x002C48B2,0x016344,0x0C0E1DC5)

    for va,m,op in (
        (0x002C367C,"cmp","r0, #0x1f"), (0x002C369E,"add.w","r0, r3, r4, lsl #5"),
        (0x002C36A4,"ldr.w","r4, [r0, #0x10c]"), (0x002C36A8,"ldr.w","r6, [r0, #0x100]"),
        (0x002C36AC,"ldr.w","r0, [r0, #0x10c]"), (0x002C36B0,"ldr.w","r5, [r3, #0x100]"),
        (0x002C36B8,"ubfx","r4, r4, #0, #0xc"), (0x002C36BC,"ubfx","r0, r0, #0, #0xc"),
        (0x002C3700,"orr","r2, r2, #1"), (0x002C372A,"bic","r2, r2, #1"),
        (0x002C3730,"str","r1, [r5]"), (0x002C37CC,"add.w","r1, r4, #0x14"),
        (0x002C37E6,"umull","r2, ip, r2, ip"), (0x002C37F6,"umull","r3, ip, r3, ip"),
        (0x002C381A,"subs","r3, r4, r3"), (0x002C381E,"bhi","#0x2c37fe"),
    ):
        insn(va,m,op)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked",type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except ValueError as exc:
        parser.error(str(exc))
    print("OK: 7 scoped RAM2 roots and 4 typed literal spans / 84 bytes")


if __name__=="__main__":
    main()
