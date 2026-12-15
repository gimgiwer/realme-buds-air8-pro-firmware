#!/usr/bin/env python3
"""Read only slot-0 metadata, static instructions and table boundaries; never export the model."""
import argparse
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, XIP = 0x2C018000, 0x0C018000
BOUNDS = (0x42180, 0x509F8)
DATA = 0x20010300

# Stable suggested annotation IDs, in file order. Opaque is not decoded data.
ANNOTATIONS = [
    (0x42184, 0x42230, "elevoc-provider-strings"),
    (0x42230, 0x4FD30, "elevoc-model-payload"),
    (0x4FD30, 0x4FD60, "elevoc-model-display-label"),
    (0x4FD60, 0x4FD70, "elevoc-model-lookup-record"),
    (0x4FD70, 0x4FF4C, "elevoc-operators-diagnostics"),
    (0x4FF4C, 0x4FF58, "elevoc-bf-callbacks"),
    (0x4FF58, 0x50130, "elevoc-module-diagnostics"),
    (0x50130, 0x50270, "elevoc-postfilter-bin-runs"),
    (0x50270, 0x50290, "elevoc-module-names"),
    (0x50290, 0x5029C, "elevoc-ns-callbacks"),
    (0x5029C, 0x503EC, "elevoc-cp-diagnostics"),
    (0x503EC, 0x503F4, "elevoc-cp-profile-count-and-max"),
    (0x503F8, 0x50400, "elevoc-cp-profile-sum"),
    (0x50400, 0x50414, "elevoc-cp-job1-record"),
    (0x50414, 0x50418, "elevoc-cp-profile-min"),
    (0x50418, 0x50464, "elevoc-cp-handler-names"),
    (0x50480, 0x504F8, "elevoc-60-halfword-coefficients"),
    (0x50544, 0x50634, "elevoc-long-coefficients-a"),
    (0x5065C, 0x5066C, "elevoc-short-coefficients-a"),
    (0x5066C, 0x5075C, "elevoc-long-coefficients-b"),
    (0x50784, 0x50794, "elevoc-short-coefficients-b"),
    (0x507F8, 0x508E8, "elevoc-120-halfword-coefficients"),
    (0x508E8, 0x509E8, "elevoc-128-index-halfwords"),
    (0x509E8, 0x509F8, "elevoc-two-four-term-tables"),
]


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(image):
    need(hashlib.sha256(image).hexdigest() == DIGEST, "unpacked image")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    table = struct.unpack_from("<52I", image, 0x1C1414)
    d0, d1 = (table[n] - FLASH for n in (0, 13))
    t0, t1 = (table[n] - FLASH for n in (26, 39))
    need((d0, d1, t0, t1) == (*BOUNDS, 0x1DCA8, 0x2B3B8), "slot 0 bounds")

    def off(a):
        if 0x00200000 <= a < 0x00200B78:
            return 0x1D0C8 + a - 0x00200000
        if 0x00200B80 <= a < 0x00200B80 + t1 - t0:
            return t0 + a - 0x00200B80
        if XIP <= a < XIP + len(image):
            return a - XIP
        raise ValueError(f"Unmapped code address {a:#x}")

    def data_va(p):
        return DATA + p - d0

    def ins(a, mnemonic, args=None):
        p = off(a)
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i is not None and i.mnemonic.split(".")[0] == mnemonic, f"{a:#x} {mnemonic}")
        if args is not None:
            need(i.op_str == args, f"{a:#x} operands: {i.op_str}")
        return i

    def imm(a, mn, expected):
        op = ins(a, mn).operands[-1]
        need(op.type == ARM_OP_IMM and op.imm == expected, f"{a:#x} immediate {expected:#x}")

    def literal(a, expected, mnemonic="ldr"):
        m = ins(a, mnemonic).operands[1]
        need(m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC, f"{a:#x} literal load")
        p = off((a & ~3) + 4 + m.mem.disp)
        need(struct.unpack_from("<I", image, p)[0] == expected, f"{a:#x} literal {expected:#x}")

    def strings(a, b, starts):
        p = a
        for start in starts:
            need(not any(image[p:start]), f"string zero fill {p:#x}..{start:#x}")
            z = image.index(0, start, b)
            need(image[start:z] and all(x in (9, 10, 13) or 32 <= x <= 126
                                         for x in image[start:z]), f"ASCII string {start:#x}")
            p = z + 1
        need(not any(image[p:b]), f"string tail zero fill {p:#x}..{b:#x}")

    # The provider reads from the lookup record, not from guessed entropy boundaries.
    strings(0x42184, 0x42230, (0x42184, 0x42194, 0x421B0, 0x421E4, 0x421F8, 0x42208))
    blob, end = 0x42230, 0x4FD30
    need(image.startswith(b"EM2 ", blob), "model tag")
    need(struct.unpack_from("<I", image, blob + 0x10)[0] == end - blob == 0xDB00,
         "package size word")
    strings(end, 0x4FD60, (end,))
    need(image.startswith(b"mdl.elevoc.ns.xtm_vpu_4ch\0", 0x42194), "lookup key")
    need(b"ep199" in image[end:0x4FD60], "model display label")
    need(struct.unpack_from("<4I", image, 0x4FD60) ==
         (data_va(0x42194), data_va(blob), end - blob, data_va(end)), "lookup row")
    literal(0x002075CC, data_va(0x42194))
    imm(0x002075D4, "cbz", 0x002075FC)
    literal(0x002075FC, data_va(0x4FD64))
    ins(0x002075FE, "ldm", "r2, {r0, r1, r2}")
    ins(0x00207600, "stm", "r5, {r0, r1, r2}")

    # Metadata interleaved with callback records, not additional weights.
    strings(0x4FD70, 0x4FF4C, (
        0x4FD70, 0x4FD90, 0x4FDAC, 0x4FDBC, 0x4FDD0, 0x4FDE0, 0x4FDF8, 0x4FE18,
        0x4FE38, 0x4FE68, 0x4FE74, 0x4FEB0, 0x4FEF0, 0x4FF02, 0x4FF0E,
    ))
    strings(0x4FF58, 0x50130, (
        0x4FF58, 0x4FF7C, 0x4FF90, 0x4FFAC, 0x4FFD0, 0x4FFFC, 0x50018, 0x50028,
        0x50060, 0x500A0, 0x500DC,
    ))
    strings(0x50270, 0x50290, (0x50270, 0x5027C))
    strings(0x5029C, 0x503EC, (0x5029C, 0x502CC, 0x502F8, 0x50330, 0x5035C, 0x50390, 0x503C4))
    strings(0x50418, 0x50464, (0x50418, 0x50430, 0x50448))
    for f, ctor, store, args, targets in (
        (0x4FF4C, 0x0020568A, 0x00205690, "r3, [r0]", (0x205671, 0x205731, 0x2056F1)),
        (0x50290, 0x002070E8, 0x002070EA, "r3, [r0]", (0x2070C5, 0x20722D, 0x2071C5)),
    ):
        literal(ctor, data_va(f))
        ins(store, "str", args)
        need(struct.unpack_from("<3I", image, f) == targets, "callback table")
        for target in targets:
            off(target & ~1)
    literal(0x00207518, data_va(0x50400))
    imm(0x00207516, "movs", 1)
    imm(0x00207520, "bl", 0x002B28A0)
    need(struct.unpack_from("<5I", image, 0x50400) == (0, 0x00200A4D, 0, 0, 0),
         "CP job registration record")

    for a, file in ((0x00200A5E, 0x503F8), (0x00200A60, 0x503F0),
                    (0x00200A64, 0x50414), (0x00200A6E, 0x503EC)):
        literal(a, data_va(file))
    ins(0x00200A66, "ldrd", "r3, r2, [r4]")
    ins(0x00200A6C, "adds", "r3, r3, r0")
    ins(0x00200A74, "adc", "r2, r2, #0")
    ins(0x00200A7A, "it", "hi")
    ins(0x00200A7C, "str", "r0, [r5]")
    ins(0x00200A86, "add", "r3, r3, #1")
    ins(0x00200A8A, "str", "r3, [r6]")
    ins(0x00200A9A, "it", "lo")
    ins(0x00200A9C, "str", "r0, [r7]")
    need(struct.unpack_from("<2I", image, 0x503EC) == (0, 0), "counter and max initializers")
    need(struct.unpack_from("<Q", image, 0x503F8)[0] == 0, "64-bit sum initializer")
    need(struct.unpack_from("<I", image, 0x50414)[0] == 0xFFFFFFFF, "minimum sentinel")

    # Sparse post-filter descriptors are 40 (first bin, count) pairs.
    imm(0x002067BC, "movw", 257)
    imm(0x002067C0, "movs", 40)
    ins(0x002067C4, "str", "r2, [r0, #8]")
    ins(0x0020698C, "ldr", "sl, [r0, #8]")
    literal(0x00206CBA, data_va(0x50130))
    literal(0x00206CBC, 0x200CC610)
    literal(0x00206F64, data_va(0x50130))
    imm(0x00206CC0, "bl", 0x0020E220)
    literal(0x0020E222, 0x0C105D25)
    ins(0x0C105D32, "add", "r6, r3, r6, lsl #3")
    ins(0x0C105D36, "ldrd", "r3, r1, [r0]")
    ins(0x0C105D42, "add", "lr, r5, r3, lsl #2")
    ins(0x0C105D48, "add", "r3, r2, r1, lsl #2")
    runs = list(struct.iter_unpack("<2I", image[0x50130:0x50270]))
    need(len(runs) == 40 and runs[0] == (1, 4) and runs[-1] == (234, 23),
         "sparse row count and ends")
    need(all(count > 0 and begin + count <= 257 for begin, count in runs), "bin range")

    # Fixed-point reads and upper bounds; coefficient values are not copied out.
    literal(0x0020BCE2, data_va(0x50480))
    ins(0x0020BCE8, "ldrsh", "sb, [r0], #0x76")
    ins(0x0020BCF8, "ldrh", "r3, [r2, #2]!")
    ins(0x0020BD08, "cmp", "r0, r2")
    imm(0x0020BD0A, "bne", 0x0020BCF8)
    literal(0x0020DEAC, data_va(0x50544))
    literal(0x0020DEB6, data_va(0x5066C))
    imm(0x0020DEAE, "movs", 120)
    literal(0x0020E00E, data_va(0x5065C))
    literal(0x0020E010, data_va(0x50784))
    imm(0x0020E00C, "movs", 8)
    imm(0x0020E020, "b", 0x0020DEC0)
    ins(0x0020DED6, "ldrh", "r3, [r3, lr, lsl #1]")
    ins(0x0020DEE6, "ldrh", "ip, [ip, lr, lsl #1]")
    ins(0x0020DF08, "cmp", "ip, r7")
    imm(0x0020DF0C, "blt", 0x0020DECE)
    literal(0x0020CFA0, data_va(0x507F8))
    imm(0x0020CFAC, "add", 240)
    ins(0x0020CFB0, "ldrsh", "r5, [r2], #2")
    ins(0x0020CFC2, "cmp", "r6, r2")
    literal(0x0020D78E, data_va(0x508E8))
    imm(0x0020D7B0, "and", 127)
    ins(0x0020D7B4, "ldrh", "r2, [r5, r2, lsl #1]")
    for checks, file in (
        (((0x20A03C, 0x20A03E, "r0, [r3]"), (0x20A14A, 0x20A14C, "ip, [r3, #2]"),
          (0x20A264, 0x20A266, "ip, [r3, #4]"), (0x20A382, 0x20A386, "r2, [r3, #6]")), 0x509E8),
        (((0x20A014, 0x20A018, "r0, [r3]"), (0x20A126, 0x20A128, "ip, [r3, #2]"),
          (0x20A240, 0x20A242, "ip, [r3, #4]"), (0x20A360, 0x20A362, "r2, [r3, #6]")), 0x509F0),
    ):
        for load, halfword, args in checks:
            literal(load, data_va(file))
            ins(halfword, "ldrsh", args)

    # Count the known spans, keeping the opaque model and unassigned bytes separate.
    prior, known, opaque = d0, 0, end - blob
    for start, stop, name in ANNOTATIONS:
        need(prior <= start < stop <= d1, f"interval {name}")
        prior = stop
        known += stop - start
    print(f"OK: CP slot 0, {opaque} bounded opaque model bytes, {known - opaque} documented data,"
          f" {d1 - d0 - known} unassigned bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    verify(parser.parse_args().unpacked.read_bytes())
