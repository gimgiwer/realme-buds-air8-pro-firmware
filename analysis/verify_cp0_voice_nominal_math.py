#!/usr/bin/env python3
"""Read-only witnesses for the CP0 noise-suppression spectral ratios."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
TEXT = 0x00200B80
ANNOTATIONS = (
    (0x0232EC, 0x0232F8, "cp0-ns-intermediate-filter-literals"),
    (0x0236EA, 0x0236EC, "cp0-ns-history-math-align"),
    (0x0236EC, 0x023700, "cp0-ns-history-math-literals"),
    (0x02456E, 0x024570, "cp0-ns-complex-ratio-align"),
    (0x024570, 0x024578, "cp0-ns-complex-ratio-epsilons"),
)
# CP addresses of PC-relative VLDRs, exact file words, and their IEEE-754 bits.
LITERALS = (
    (0x0020600C, 0x0232EC, 0x00000000),
    (0x00206010, 0x0232F0, 0x3A83126F),
    (0x00206014, 0x0232F4, 0x1E3CE508),
    (0x0020633A, 0x0236EC, 0x00000000),
    (0x0020633E, 0x0236F0, 0x3ECCCCCD),
    (0x0020638A, 0x0236F4, 0x1E3CE508),
    (0x002063BA, 0x0236F8, 0x3F4CCCCD),
    (0x00206400, 0x0236FC, 0x33D6BF95),
    (0x00206456, 0x0236FC, 0x33D6BF95),
    (0x00207270, 0x024570, 0x2EDBE6FF),
    (0x0020736E, 0x024574, 0x322BCC77),
    # Previously annotated literal witnesses (not new spans).
    (0x00205E48, 0x022FC0, 0x2EDBE6FF),
    (0x00207FAA, 0x025108, 0x00000000),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def verify(d):
    need(sha256(d).hexdigest() == DIGEST, "unpacked image")
    t = unpack_from("<52I", d, 0x1C1414)
    t0, t1 = (t[x] - 0x2C018000 for x in (26, 39))
    need((t0, t1) == (0x01DCA8, 0x02B3B8), "slot 0 text directory")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        f = t0 + addr - TEXT
        need(t0 <= f < t1, f"slot 0 address {addr:#x}")
        return f

    def ins(addr, mnemonic, args=None):
        f = off(addr)
        i = next(md.disasm(d[f:f + 4], addr, count=1), None)
        need(i and i.mnemonic.split(".")[0] == mnemonic, f"{addr:#x} {mnemonic}")
        if isinstance(args, int):
            op = i.operands[-1]
            need(op.type == ARM_OP_IMM and op.imm == args, f"{addr:#x} immediate {args:#x}")
        elif args is not None:
            need(i.op_str == args, f"{addr:#x} operands {args}")
        return i

    def vfloat(addr, value, reg):
        i = ins(addr, "vmov")
        need(i.mnemonic == "vmov.f32" and i.op_str.startswith(reg + ", #") and
             float(i.op_str.split("#", 1)[1]) == value, f"{addr:#x} {reg} := {value}")

    # The known normal module's ctor/process/parameter record and local calls.
    need(unpack_from("<III", d, 0x050290) ==
         (0x002070C5, 0x0020722D, 0x002071C5), "registered noise-suppression callbacks")
    ins(0x0020724C, "cbnz", 0x00207264)
    ins(0x00207334, "bl", 0x00205E00)
    ins(0x0020733C, "strb", "r0, [r3, #0x72]")
    ins(0x00207352, "bl", 0x00205FC0)
    ins(0x0020738C, "bl", 0x00206278)

    # Both vectors are passed the same inclusive bounds (with the second pair reversed).
    for start, lower, upper, call in (
        (0x00205E14, 4, 12, 0x00205E1A),
        (0x00205E1E, 17, 15, 0x00205E28),
        (0x00205E2C, 4, 12, 0x00205E36),
        (0x00205E3A, 17, 15, 0x00205E44),
    ):
        ins(start, "movs", f"r2, #{upper:#x}" if upper >= 10 else f"r2, #{upper}")
        ins(start + 2, "movs", f"r1, #{lower:#x}" if lower >= 10 else f"r1, #{lower}")
        ins(call, "bl", 0x00207FA0)
    for address, mnemonic, args in (
        (0x00207FA0, "subs", "r3, r2, r1"),
        (0x00207FA2, "adds", "r3, #1"),
        (0x00207FA4, "cmp", "r2, r1"),
        (0x00207FA6, "vmov", "s0, r3"),
        (0x00207FAE, "blo", 0x00207FD2),
        (0x00207FB4, "vldr", "s15, [r0, #4]"),
        (0x00207FCC, "vadd", "s13, s13, s15"),
        (0x00207FD0, "bhs", 0x00207FB4),
        (0x00207FD2, "vcvt", "s0, s0"),
        (0x00207FD6, "vdiv", "s0, s13, s0"),
        (0x00207FDA, "b", 0x002081D8),
        (0x002081D8, "vcmp", "s0, #0"),
        (0x002081E0, "vmov", "s15, s0"),
        (0x002081E4, "bmi", 0x002081EC),
        (0x002081E6, "vsqrt", "s0, s15"),
        (0x00205E4E, "vadd", "s16, s16, s14"),
        (0x00205E56, "vdiv", "s13, s18, s16"),
        (0x00205E5A, "vcmpe", "s15, s13"),
        (0x00205E62, "bmi", 0x00205E88),
        (0x00205E64, "vadd", "s17, s17, s14"),
        (0x00205E68, "vdiv", "s14, s0, s17"),
        (0x00205E6C, "vcmpe", "s15, s14"),
        (0x00205E74, "ite", "mi"),
        (0x00205E76, "movs", "r0, #1"),
        (0x00205E78, "movs", "r0, #0"),
    ):
        ins(address, mnemonic, args)
    need(ins(0x00207FD2, "vcvt").mnemonic == "vcvt.f32.u32", "unsigned divisor conversion")
    need((15 - 17 + 1) % (1 << 32) == (1 << 32) - 1, "reversed range divisor")

    # Three ordinary ratio loops, with separate bounds and caps.
    vfloat(0x002072AC, 2, "s17")
    vfloat(0x002072C8, 1, "s17")
    vfloat(0x00207392, 4, "s16")
    for address, mnemonic, args in (
        (0x002072B2, "cmp", "r5, r7"),
        (0x002072BC, "blo", 0x002073B2),
        (0x002073D2, "bl", 0x002081D8),
        (0x002073D6, "vadd", "s0, s0, s16"),
        (0x002073DA, "ldr", "r2, [r4, #0x124]"),
        (0x002073E2, "vdiv", "s15, s18, s0"),
        (0x002073F0, "it", "gt"),
        (0x002073F2, "vmov", "s15, s17"),
        (0x002073F6, "vstr", "s15, [r2]"),
        (0x002072EC, "bl", 0x002081D8),
        (0x002072F0, "vadd", "s0, s0, s16"),
        (0x002072FE, "vdiv", "s15, s18, s0"),
        (0x00207302, "adds", "r3, #4"),
        (0x00207310, "it", "gt"),
        (0x00207312, "vmov", "s15, s17"),
        (0x00207316, "vmul", "s14, s14, s15"),
        (0x0020731A, "cmp", "r3, #0xc0"),
        (0x00207324, "vmul", "s15, s14, s15"),
        (0x0020732C, "bne", 0x002072CC),
        (0x00207396, "cmp", "r7, r5"),
        (0x0020739C, "bhi", 0x002073FC),
        (0x00207410, "bl", 0x002081D8),
        (0x00207420, "ldr", "r3, [r4, #0x124]"),
        (0x00207424, "vadd", "s0, s0, s17"),
        (0x0020742C, "vdiv", "s15, s14, s0"),
        (0x0020743A, "it", "gt"),
        (0x0020743C, "vmov", "s15, s16"),
        (0x00207440, "vstr", "s15, [r3]"),
        # Same scalar buffer passes as argument 5 into the history worker.
        (0x0020737C, "ldr", "r3, [r4, #0x124]"),
        (0x00207380, "str", "r3, [sp]"),
        (0x0020628A, "ldr", "r7, [sp, #0x40]"),
        (0x00206342, "add", "r3, r7, #0xc"),
        (0x00206346, "movs", "r2, #0"),
        (0x00206348, "adds", "r7, #0x80"),
        (0x0020634A, "vldmia", "r3!, {s15}"),
        (0x0020634E, "vcmpe", "s15, s13"),
        (0x00206356, "it", "gt"),
        (0x00206358, "adds", "r2, #1"),
        (0x0020635A, "cmp", "r7, r3"),
        (0x0020635C, "vadd", "s14, s14, s15"),
        (0x00206360, "bne", 0x0020634A),
        (0x00206366, "vdiv", "s13, s14, s15"),
        (0x0020636E, "vcmpe", "s13, s15"),
        (0x00206376, "bmi", 0x00206516),
        # Argument 7 comes from a distinct callback-context byte.
        (0x00207282, "ldrb", "r2, [r3, #0x5c]"),
        (0x00207286, "str", "r2, [sp, #0x1c]"),
        (0x00207376, "ldr", "r3, [sp, #0x1c]"),
        (0x00207378, "strd", "r5, r3, [sp, #4]"),
        (0x00206284, "ldr", "r3, [sp, #0x48]"),
        (0x00206286, "str", "r3, [sp, #4]"),
        (0x00206516, "ldr", "r3, [sp, #4]"),
        (0x00206518, "orrs", "r3, r2"),
        (0x0020651A, "bne", 0x0020637A),
        (0x00206586, "vstr", "s8, [r5, #0x18]"),
        (0x00206592, "vstr", "s14, [r5, #0x24]"),
        (0x00206158, "vadd", "s13, s18, s8"),
        (0x00206168, "vdiv", "s20, s9, s13"),
    ):
        ins(address, mnemonic, args)
    vfloat(0x00206362, 29, "s15")
    vfloat(0x0020636A, 0.25, "s15")
    need((0x80 - 0x0C) // 4 == 29 and 0xC0 // 4 == 48, "scalar loop lengths")

    for addr, file_word, bits in LITERALS:
        op = ins(addr, "vldr").operands[1]
        need(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and
             off(((addr + 4) & ~3) + op.mem.disp) == file_word,
             f"PC literal at {addr:#x}")
        need(unpack_from("<I", d, file_word)[0] == bits, f"literal bits at {file_word:#x}")
    for addr, byte_before, byte_after in (
        (0x002065C2, 0x002065BE, 0x002065D8),
        (0x00207446, 0x00207444, 0x00207450),
    ):
        need(addr % 4 == 2 and ins(addr, "nop").size == 2, "pool alignment NOP")
        before = ins(byte_before, "b")
        need(byte_before + before.size == addr and byte_after % 4 == 0,
             "literal-pool predecessor and successor alignment")
    ins(0x002061C0, "b", 0x002B3014)
    need(all(t0 <= a < b <= t1 for a, b, _ in ANNOTATIONS) and
         all(ANNOTATIONS[i - 1][1] <= ANNOTATIONS[i][0] for i in range(1, len(ANNOTATIONS))),
         "disjoint CP0 annotations")
    length = sum(b-a for a, b, _ in ANNOTATIONS)
    need(length == 44, "annotated byte count")
    return length


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        count = verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as e:
        parser.exit(1, f"{e}\n")
    print(f"OK: CP0 reversed RMS range, 3 complex ratio caps, 29-bin history gate and {count} typed bytes")


if __name__ == "__main__":
    main()
