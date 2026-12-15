#!/usr/bin/env python3
"""Verify nine consumed data spans in the main XIP 0x17800c..0x183c7c window."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory

XIP = 0x0C018000
LO, HI = 0x17800C, 0x183C7C
ROOTS = (0x0C19B788, 0x0C1929AC, 0x0C191940, 0x0C191970, 0x0C192274)
DATA = (
    (0x17800C, 0x178010, "xip-registration-literal"),
    (0x179918, 0x179940, "xip-service-event-literals"),
    (0x17AB28, 0x17AB38, "xip-sadd-diagnostic-literals"),
    (0x17AB38, 0x17AB44, "xip-sadd-deferred-pointers"),
    (0x17EAA6, 0x17EAE4, "xip-event-tbh-31"),
    (0x181F5E, 0x182000, "xip-event-tbh-81"),
    (0x1837CC, 0x1837D3, "xip-service-tbb-7"),
    (0x183B0C, 0x183B3C, "xip-service-dispatch-log-literals"),
    (0x183C60, 0x183C7C, "xip-service-dispatch-tail-literals"),
)
# No alignment in branch-PC calculation. Each row is
# (instruction VA, physical table start, length, entry width, target count, digest).
TABLES = (
    (0x0C196AA2, 0x17EAA6, 31, 2, 10, "a60d24e421f06104e97f3f7b11a38a8d086b6c96a7b16824def36d11714eabd3"),
    (0x0C199F5A, 0x181F5E, 81, 2, 11, "555e66bf3f89a8c94b8dfb0d65ab75e88d390c45901b67198c9da92bc5522aac"),
    (0x0C19B7C8, 0x1837CC, 7, 1, 7, "f12386b793fa5f34ed4e02f30cd6a2ea093e45c0cab8104bebb12d825c9106c1"),
)
# One anchored literal LDR per data word, in physical order.
POOLS = {
    0x17800C: (0x0C18FFE2,),
    0x179918: (0x0C19185C, 0x0C191892, 0x0C191898, 0x0C1917A4, 0x0C19180E,
               0x0C191810, 0x0C191894, 0x0C1918E6, 0x0C1918E8, 0x0C1916F4),
    0x17AB28: (0x0C1929DE, 0x0C192A0E, 0x0C192A18, 0x0C192A1A),
    0x17AB38: (0x0C192A64, 0x0C192AEC, 0x0C192B0A),
    0x183B0C: (0x0C19B868, 0x0C19B872, 0x0C19B87A, 0x0C19B87E, 0x0C19B8EA,
               0x0C19B910, 0x0C19B96A, 0x0C19B976, 0x0C19B9E8, 0x0C19B9F2,
               0x0C19BA52, 0x0C19BA5E),
    0x183C60: (0x0C19BB72, 0x0C19BB7A, 0x0C19BB7C, 0x0C19BB80,
               0x0C19BBDC, 0x0C19BC3C, 0x0C19BC4A),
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
        p = va - XIP
        return next(md.disasm(image[p:p+4], va, count=1))

    def insn(va, mnemonic, operands):
        i = at(va)
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb at {va:#x}")

    def bl(va, target):
        insn(va, "bl", f"#{target:#x}")

    def literal(va, p):
        i = at(va)
        o = i.operands[-1]
        equal((i.mnemonic.split(".")[0], o.type, o.mem.base),
              ("ldr", ARM_OP_MEM, ARM_REG_PC), f"literal LDR at {va:#x}")
        equal(((va + 4) & ~3) + o.mem.disp - XIP, p, f"literal position at {va:#x}")
        return unpack_from("<I", image, p)[0]

    rows = inventory(image)
    start, end, _, va = next(r for r in rows if r[2] == "Main XIP before sensor")
    equal((va - start, start <= LO < HI <= end), (XIP, True), "XIP view")
    equal(all(LO <= a < b <= HI for a, b, _ in DATA), True, "spans inside window")
    equal(all(a[1] <= b[0] for a, b in zip(DATA, DATA[1:])), True, "disjoint spans")
    equal(sum(b-a for a, b, _ in DATA), 379, "annotated bytes")
    ranges = {a: b for a, b, _ in DATA}

    for p, sources in POOLS.items():
        equal(p+4*len(sources), ranges[p], f"pool boundary {p:#x}")
        for i, site in enumerate(sources):
            literal(site, p+4*i)

    equal(literal(0x0C18FFE2, 0x17800C), 0x0C18C71D, "range-start callback pointer")
    literal(0x0C18FFFC, 0x17800C)
    bl(0x0C18FFE6, 0x0C158778)
    bl(0x0C18FFFE, 0x0C158778)
    bl(0x0C189CD0, 0x0C19BC7C)
    for site, key in ((0x0C19BCB0, 0x1F), (0x0C19BCBE, 0x27)):
        equal(literal(site, 0x183CF0), ROOTS[0]+1, "registered callback pointer")
        insn(site+2, "movs", f"r0, #{key:#x}")
        bl(site+4, 0x0C158778)
    equal(literal(0x0C15879E, 0x1407AC), 0x0C15E439, "registration helper")
    bl(0x0C1587A0, 0x0C158610)
    insn(0x0C15E496, "strh", "r4, [r7, #4]")
    insn(0x0C15E498, "str", "r6, [r7, #0xc]")

    for site, p, tag in (
        (0x0C191892, 0x17991C, b"SVCS"),
        (0x0C1918E6, 0x179934, b"SVCE"),
        (0x0C19180E, 0x179928, b"SEVT"),
        (0x0C192A18, 0x17AB30, b"SADD"),
        (0x0C19B9E8, 0x183B2C, b"RERR"),
        (0x0C19BC3C, 0x183C74, b"DTPC"),
    ):
        tag_off = literal(site, p) - (XIP+0x20000000)
        equal(image[tag_off:tag_off+5], tag+b"\0", f"diagnostic tag at {site:#x}")

    bl(0x0C192B90, ROOTS[1])
    insn(0x0C1929EE, "str", "r3, [r4]")
    insn(0x0C1929F0, "str.w", "r4, [r5, #0x84]")
    for j, (site, call, helper, entry_call) in enumerate((
        (0x0C192A64, 0x0C192A6C, 0x0C158A6C, 0x0C191966),
        (0x0C192AEC, 0x0C192AF0, 0x0C158610, 0x0C19198C),
        (0x0C192B0A, 0x0C192B16, 0x0C158610, 0x0C1922C6),
    )):
        equal(literal(site, 0x17AB38+4*j), ROOTS[2+j]+1, "deferred callback pointer")
        bl(call, helper)
        bl(entry_call, 0x0C1916F0)
    insn(0x0C19182A, "ldr", "r3, [r5, #0x20]")
    insn(0x0C19182C, "blx", "r3")
    insn(0x0C191838, "ldr", "r3, [r6, #8]")
    insn(0x0C191840, "blx", "r3")

    bl(0x0C19BBBE, 0x0C196A74)
    bl(0x0C19B9AA, 0x0C199EE4)
    for va, m, op in (
        (0x0C196A98, "subs", "r2, r1, #3"),
        (0x0C196A9E, "cmp", "r2, #0x1e"),
        (0x0C196AA0, "bhi", "#0xc196ae4"),
        (0x0C196AA2, "tbh", "[pc, r2, lsl #1]"),
        (0x0C199F52, "sub.w", "r3, sb, #2"),
        (0x0C199F56, "cmp", "r3, #0x50"),
        (0x0C199F58, "bhi", "#0xc19a006"),
        (0x0C199F5A, "tbh", "[pc, r3, lsl #1]"),
        (0x0C19B7C0, "sub.w", "r5, r5, #0x1e00"),
        (0x0C19B7C4, "cmp", "r5, #6"),
        (0x0C19B7C6, "bhi", "#0xc19b804"),
        (0x0C19B7C8, "tbb", "[pc, r5]"),
        (0x0C19B7D4, "cmp.w", "r5, #0x1e00"),
    ):
        insn(va, m, op)
    for branch, p, count, width, unique, digest in TABLES:
        equal(branch + 4, XIP+p, f"unaligned branch-PC at {branch:#x}")
        equal(p+count*width, ranges[p], "table bound")
        equal(sha256(image[p:p+count*width]).hexdigest(), digest, "table digest")
        offsets = unpack_from("<"+str(count)+("B" if width == 1 else "H"), image, p)
        targets = {branch+4+2*x for x in offsets}
        equal(len(targets), unique, "distinct destinations in table")
        equal(all(XIP+ranges[p] <= k < XIP+HI and at(k).size in (2, 4)
                  for k in targets), True, "targets outside inline table, in the scoped XIP range")
    equal(image[0x1837D3], 0, "one byte after seven TBB entries")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, StopIteration) as e:
        parser.error(str(e))
    print("OK: 9 XIP data spans / 379 bytes; TBB/TBH sizes 7 / 31 / 81; 5 callback/allocator seeds")


if __name__ == "__main__":
    main()
