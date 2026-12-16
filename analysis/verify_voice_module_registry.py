#!/usr/bin/env python3
"""Verify the stored voice module setup and ordinary ID-based dispatch."""
import argparse
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST, inventory

XIP, XIP_DATA = 0x0C018000, 0x2C018000
INIT_FILE, INIT_DATA = 0x23E104, 0x200C8180
CP_FILE, CP_CODE = 0x01DCA8, 0x00200B80
RAM1_FILE, RAM1_CODE, RAM1_DATA = 0x0020B0, 0x002B0200, 0x200B0200
DIRECTORY_A = (0x010C00, 0x020000, 0x010B00, 0x010800, 0x031100, 0x042200)
PRESETS = (0x020000, 0x010C00, 0x031100, 0x042200, 0x010B00, 0x010800)
XIP_ORDER = (0x010C00, 0x000300, 0x010000, 0x020000, 0x000100, 0x010010, 0x010B00, 0x010800)
# Exactly six u32 words per descriptor, not a dereference of the pointed-to data.
XIP_ROWS = (
    (0x2C21ECCC, XIP_ORDER[0], 0xFFFF, 0x2C21F0AC, 1, 0),
    (0x2C21EB4C, XIP_ORDER[1], 0xFFFF, 0x2C21F048, 10, 0),
    (0x2C21F10C, XIP_ORDER[2], 0xFFFF, 0x2C21EFE4, 10, 0),
    (0x2C21ECB4, XIP_ORDER[3], 0xFFFF, 0x2C21EF80, 10, 0),
    (0, XIP_ORDER[4], 0, 0x2C21EF44, 6, 0),
    (0x2C21F100, XIP_ORDER[5], 0xFFFF, 0x2C21EF30, 2, 0),
    (0x2C21ECC0, XIP_ORDER[6], 0xFFFF, 0x2C21EF1C, 2, 0),
    (0x2C21EB40, XIP_ORDER[7], 0xFFFF, 0x2C21EF08, 2, 0),
)
CP_ROWS = (
    (0x2001E0CC, 0x031100, 0xFFFF, 0x2C21ED98, 6, 0),
    (0x2001E410, 0x042200, 0xFFFF, 0x2C21ED3C, 9, 0),
)
# ID, data pointer, the even Thumb addresses for create/process/configure.
METHODS = (
    (DIRECTORY_A[0], XIP_ROWS[0][0], (0x0C1071F8, 0x0C107228, 0x0C1075D8)),
    (DIRECTORY_A[1], XIP_ROWS[3][0], (0x0C106A78, 0x0C106994, 0x0C106924)),
    (DIRECTORY_A[2], XIP_ROWS[6][0], (0x0C106F18, 0x0C107004, 0x0C107154)),
    (DIRECTORY_A[3], XIP_ROWS[7][0], (0x0C10524C, 0x0C105310, 0x0C105108)),
    (DIRECTORY_A[4], CP_ROWS[0][0], (0x00205670, 0x00205730, 0x002056F0)),
    (DIRECTORY_A[5], CP_ROWS[1][0], (0x002070C4, 0x0020722C, 0x002071C4)),
)
# Only previously unclassified descriptor bytes; four XIP method+ID pairs
# are handled by the individual module reports.
DATA = (
    (0x024A48, 0x024A4C, "xip-setup-pointer"),
    (0x024A54, 0x024A58, "cp-setup-pointer"),
    (0x02B1E4, 0x02B1E8, "cp-setter-veneer-pointer"),
    (0x02B244, 0x02B248, "cp-builder-veneer-pointer"),
    (0x02B284, 0x02B288, "cp-xip-setup-veneer-pointer"),
    (0x02B314, 0x02B318, "cp-layout-veneer-pointer"),
    (0x206D0C, 0x206D24, "cp-beamformer-record"),
    (0x206D24, 0x206D3C, "cp-noise-suppression-record"),
    (0x206E1C, 0x206E24, "six-id-header"),
    (0x206E24, 0x206E2C, "input-id-header"),
    (0x206E2C, 0x206E44, "six-ids"),
    (0x206E44, 0x206E48, "input-id"),
    (0x206E50, 0x206E60, "xip-scene-record-tail"),
    (0x206E60, 0x206E78, "xip-0300-record"),
    (0x206E78, 0x206E90, "xip-10000-record"),
    (0x206E98, 0x206EA8, "xip-lec-record-tail"),
    (0x206EA8, 0x206EC0, "xip-placeholder-record"),
    (0x206EC0, 0x206ED8, "xip-10010-record"),
    (0x206EE0, 0x206EF0, "xip-multi-eq-record-tail"),
    (0x206EF8, 0x206F08, "xip-drc-record-tail"),
    (0x242DA8, 0x242DB0, "interface-directory-pair"),
)


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def phys(v):
        if XIP <= v < XIP + len(image):
            return v-XIP
        if RAM1_CODE <= v < RAM1_CODE + 0x00B5A8-RAM1_FILE:
            return RAM1_FILE+v-RAM1_CODE
        if CP_CODE <= v < CP_CODE + 0x02B3B8-CP_FILE:
            return CP_FILE+v-CP_CODE
        raise ValueError(f"unmapped code witness {v:#x}")

    def word(p, fmt="I"):
        return unpack_from("<"+fmt, image, p)

    def decode(v):
        p = phys(v)
        ins = next(md.disasm(image[p:p+4], v, count=1), None)
        if ins is None:
            raise ValueError(f"cannot decode {v:#x}")
        return ins

    def check(v, m, o):
        i = decode(v)
        equal((i.mnemonic.split(".")[0], i.op_str), (m, o), f"Thumb {v:#x}")

    def literal(v, p, value):
        i = decode(v)
        o = i.operands[-1]
        equal((i.mnemonic.split(".")[0], o.type, o.mem.base),
              ("ldr", ARM_OP_MEM, ARM_REG_PC), "PC literal")
        equal(phys(((v+4)&~3)+o.mem.disp), p, f"literal location at {v:#x}")
        equal(word(p)[0], value, f"literal value at {v:#x}")

    def bl(v, target):
        check(v, "bl", f"#{target:#x}")

    def veneer(v, target):
        literal(v+2, phys(v+12), target+1)
        check(v+4, "mov", "ip, r0")
        check(v+8, "bx", "ip")

    inv = {name:(a,b,v) for a,b,name,v in inventory(image)}
    equal(inv["Main initialized data"][::2], (INIT_FILE, INIT_DATA), "initialized data view")
    equal(inv["Main RAM1"][::2], (RAM1_FILE, RAM1_DATA), "Main RAM1 data view")
    equal(len(DATA), 21, "span count")
    equal(sum(b-a for a,b,_ in DATA), 284, "typed byte count")
    equal(all(0 <= a < b <= len(image) for a,b,_ in DATA), True, "span bounds")
    equal(all(i[1] <= j[0] for i,j in pairwise(DATA)), True, "disjoint spans")

    plugin = 0x200CCE04
    table = INIT_FILE + plugin - INIT_DATA
    equal(word(0x2065D4)[0], plugin, "stock plugin interface pointer")
    literal(0x0C104FFC, 0x0ED00C, XIP_DATA+0x2065D4)
    equal(word(table)[0], 0x0020771D, "compile-time plugin constructor pointer")
    equal(word(table+0x10)[0], 0x00207691, "parameter setter pointer")
    equal(word(table+0x20, "2I"), (0x2C21EE24, 0x2C21EE1C), "separate directory pointers")
    equal(word(0x206E1C, "4I"), (6, 0x2C21EE2C, 1, 0x2C21EE44), "directory headers")
    equal(word(0x206E2C, "6I"), DIRECTORY_A, "six module IDs in stored order")
    equal(word(0x206E44)[0], 0x200, "separate input module ID")
    equal(word(0x00A4DC, "2I"), (6, RAM1_DATA+0x00A370-RAM1_FILE), "preset header")
    equal(tuple(word(p+8)[0] for p in range(0x00A370, 0x00A3B8, 12)), PRESETS,
          "RAM1 preset dispatch order")
    equal(set(PRESETS), set(DIRECTORY_A), "matching IDs, not matching order")
    for start, rows in ((0x206E48, XIP_ROWS), (0x206D0C, CP_ROWS)):
        for i, row in enumerate(rows):
            equal(word(start+24*i, "6I"), row, f"setup descriptor {i} at {start:#x}")
    equal(tuple(i for i, _, _ in METHODS), DIRECTORY_A, "method IDs in directory order")
    equal({(r[1], r[0]) for r in XIP_ROWS + CP_ROWS}.issuperset((i,p) for i,p,_ in METHODS),
          True, "each method pointer linked to its ID in the setup records")
    for i, p, methods in METHODS:
        off = p-XIP_DATA if p>=XIP_DATA else 0x042180+p-0x20010300
        equal(word(off, "3I"), tuple(a+1 for a in methods), f"three methods for {i:#x}")

    # Constructor and configuration paths for the fixed, stock lists.
    literal(0x002077DC, 0x024A48, 0x2C21EE48)
    literal(0x002077EC, 0x024A54, 0x2C21ED0C)
    for v,m,o in (
        (0x002077DE,"str","r0, [sp, #0x10]"),(0x002077F0,"movs","r4, #8"),
        (0x002077F2,"movs","r3, #2"),(0x002077F6,"str","r4, [sp, #0x14]"),
        (0x002077F8,"strd","r1, r2, [sp, #0x1c]"),(0x002077FC,"strd","r3, r6, [sp, #0x24]"),
        (0x00207976,"ldr","r2, [r4, #0x10]"),(0x0020797A,"ldr","r3, [r4, #0x14]"),
        (0x00207980,"add","r0, sp, #0x28"),(0x00207982,"strd","r2, r3, [sp, #0x38]"),
        (0x002079AA,"ldr","fp, [r4, #0x24]"),(0x002079BC,"ldr","r3, [r4, #0x20]"),
        (0x002079BE,"str","r3, [sp, #0xc]"),(0x00207A4A,"str","fp, [r4, #0xa4]"),
        (0x00207A98,"add","r7, fp, fp, lsl #1"),(0x00207AA4,"lsls","r7, r7, #3"),
        (0x00207AC0,"mov","r2, r7"),(0x00207AC2,"ldr","r1, [sp, #0xc]"),
        (0x00207ADC,"ldr","r2, [r4, #0x84]"),(0x00207AEC,"ldr","r1, [r4, #0x84]"),
        (0x0C107BC2,"ldr","sb, [r5, #0x14]"),(0x0C107C72,"add","r8, sb, sb, lsl #1"),
        (0x0C107C7C,"lsl","r8, r8, #3"),(0x0C107C84,"str","sb, [r4, #0xa4]"),
        (0x0C107C8E,"ldr","r1, [r5, #0x10]"),(0x0C107C94,"mov","r2, r8"),
        (0x0C107A4C,"ldr","r4, [r6, #0xa4]"),(0x0C107A80,"ldrd","r1, r3, [fp]"),
        (0x0C107A84,"lsrs","r2, r3, #4"),(0x0C107A86,"cmp","r2, #0x10"),
        (0x0C107A8A,"str","r3, [r0]"),(0x0C107A8C,"beq","#0xc107b48"),
        (0x0C107A8E,"ldr","r3, [r1]"),(0x0C107A90,"add","r0, sb, #4"),
        (0x0C107A94,"mov","r1, fp"),(0x0C107A96,"blx","r3"),(0x0C107A98,"str","r0, [r4, #4]"),
        (0x0C107B30,"add","fp, fp, #0x18"),(0x0C107B48,"movs","r3, #0"),
        (0x0C107B4A,"str","r3, [r0, #4]"),
        (0x0C107702,"ldr","r3, [r1, #0xc]"),(0x0C107708,"ldrh","r0, [r1, #0x10]"),
        (0x0C10770E,"add","r0, r0, r0, lsl #2"),(0x0C107712,"str","sl, [r1, #0x12]"),
        (0x0C107716,"add","r0, r3, r0, lsl #1"),(0x0C107722,"strh","r2, [r1, #0x12]"),
        (0x0C10772A,"ldrb","r2, [r3]"),(0x0C10772C,"cmp","r2, #0"),
        (0x0C10772E,"beq","#0xc10771e"),(0x0C107730,"cmp","r2, #1"),
        (0x0C107732,"bne","#0xc107724"),(0x0C10773C,"strh","r6, [r1, #0x14]"),
        (0x0C107740,"adds","r1, #0x18"),(0x0C107AA4,"ldrh","r2, [fp, #0x14]"),
        (0x0C107AA8,"ldrh","r6, [fp, #0x12]"),
    ):
        check(v,m,o)
    for v,t in (
        (0x00207800,0x00207958),(0x00207986,0x0020E150),(0x00207AC4,0x002B3014),
        (0x00207AE2,0x0020E1E0),(0x00207AF2,0x0020E110),(0x0C107C96,0x0C1B6510),
        (0x0C107D30,0x0C1076DC),(0x0C107E58,0x0C107A44),
        (0x0C106A14,0x0C1B64C0),(0x0C106A2C,0x0C1B6360),
    ):
        bl(v,t)
    for v,t in ((0x0020E150,0x0C107B78),(0x0020E1E0,0x0C1076DC),(0x0020E110,0x0C107A44),
                (0x0020E0B0,0x0C107FE4),(0x0C1B6510,0x002B3014)):
        veneer(v,t)

    # Scene and EQ preserve the same parent pointer passed to their constructors.
    for v,m,o in (
        (0x0C1071FE,"mov","r5, r0"),(0x0C107210,"strd","r3, r5, [r0]"),
        (0x0C106F20,"mov","r6, r0"),(0x0C106F60,"strd","r3, r6, [r0]"),
        (0x0C107230,"ldr","r3, [r4, #4]"),(0x0C10726A,"strb","r2, [r3, #0x5e]"),
        (0x0C10727E,"strb","r2, [r3, #0x5e]"),(0x0C107012,"cbnz","r3, #0xc107026"),
        (0x0C107026,"ldr","r3, [r0, #4]"),(0x0C107028,"ldrb","r2, [r3, #0x5e]"),
        (0x0C10702C,"cbnz","r2, #0xc107074"),(0x0C10702E,"ldrb","r3, [r3, #0x5d]"),
    ):
        check(v,m,o)

    # Ordinary preset lookup uses module ID, then the instantiated object's setter.
    literal(0x002B2E98, 0x004E18, RAM1_DATA+0x00A4DC-RAM1_FILE)
    for v,m,o in (
        (0x002B2EB4,"ldr","r1, [r8, #4]"),(0x002B2EC0,"ldr","r7, [r1, r4]"),
        (0x002B2EC2,"ldrd","r3, r6, [r3, #4]"),(0x002B2ECE,"mov","r1, r6"),
        (0x002B2ED4,"ldr","sl, [r2, #0x10]"),(0x002B2ED8,"mov","r2, r7"),
        (0x002B2EDC,"adds","r4, #0xc"),(0x002B2EDE,"blx","sl"),
        (0x00207690,"b","#0x207e5c"),(0x00207E6C,"ldr","r0, [r0, #4]"),
        (0x00207E74,"cbz","r0, #0x207e8c"),(0x00207E76,"ldr","r4, [r4, #8]"),
        (0x00207E86,"b","#0x20e0b0"),(0x0C107FF0,"ldr","r3, [r0, #0xa4]"),
        (0x0C108000,"ldr","r0, [r0, #0xa8]"),(0x0C108010,"ldr","r4, [ip, #4]!"),
        (0x0C108014,"ldr","r3, [r4]"),(0x0C108016,"cmp","r3, r1"),
        (0x0C10801C,"bne","#0xc10800c"),(0x0C10801E,"ldr","r0, [r4, #4]"),
        (0x0C108022,"ldr","r3, [r0]"),(0x0C108026,"ldr","r3, [r3, #8]"),
        (0x0C108030,"bx","r3"),
    ):
        check(v,m,o)
    bl(0x00207E70,0x0020E0B0)

    # Separate stock input-plugin record: neither a member of the six nor the LEC.
    literal(0x002B2E8A, 0x004DEC, RAM1_DATA+0x00A4E4-RAM1_FILE)
    literal(0x002B2CFA, 0x004CC4, 0x002B2AE9)
    equal(word(0x00A4E4,"2I"), (1,RAM1_DATA+0x00A4D0-RAM1_FILE), "auxiliary header")
    equal(word(0x00A4D0,"3I"), (RAM1_DATA+0x00A49C-RAM1_FILE,0x34,0x200), "input config tuple")
    equal(word(0x206CD8,"2I"), (0x0C108139,0x0C1080A5), "input method pair")
    check(0x002B2AFC,"tbb","[pc, r2]")
    equal(0x002B2B00+2*image[phys(0x002B2B02)], 0x002B2BFA, "ordinary 0x25 case")
    literal(0x0C107D4E, 0x0EFEE0, 0x2C21ECD8)
    for v,m,o in (
        (0x002B2C60,"mov","sb, r1"),(0x002B2CFE,"str","r3, [r5, #8]"),
        (0x002B2D06,"str","sb, [r6, #0x24]"),
        (0x002B2C02,"ldr","r3, [r3, #0x24]"),(0x002B2C06,"ldr","r5, [r3]"),
        (0x002B2C08,"ldr","r2, [r3, #4]"),(0x002B2C0A,"str","r5, [r4]"),
        (0x002B2C10,"str","r2, [r4, #4]"),(0x0C107C9A,"movs","r1, #0x25"),
        (0x0C107CA0,"add","r2, r4, #0x168"),(0x0C107CA6,"blx","r7"),
        (0x0C107D60,"str","r8, [r4, #0x8c]"),(0x0C107DCC,"ldr","r3, [r8]"),
        (0x0C107DDC,"blx","r3"),(0x0C10816A,"movs","r3, #0x34"),
        (0x0C10816E,"mov","r1, #0x200"),(0x0C108060,"ldr","r5, [r3, #0x168]"),
        (0x0C108068,"ldr","r4, [r3, #0x16c]"),(0x0C10807A,"ldr","r3, [r4, #8]"),
        (0x0C10807C,"cmp","r3, r1"),(0x0C108084,"ldr","r3, [r4, #4]"),
        (0x0C108086,"cmp","r3, r2"),
    ):
        check(v,m,o)
    bl(0x0C108174,0x0C108050)
    bl(0x0C10808E,0x0C1B6510)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Verified: two attached directories, 10 setup records, six ID-dispatched module tables,")
    print("a separate 0x200 input plug-in, and 284 documented bytes in 21 spans.")


if __name__ == "__main__":
    main()
