#!/usr/bin/env python3
"""Check local ear-scan EQ row conversion and per-column limits."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from verify_ram2_pcm_log_exp import f32, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
POINTERS = (
    (0x0C094646, 0x07C664, 0), (0x0C094562, 0x07C698, 0x200D78B4),
    (0x0C094564, 0x07C69C, 0x200D78CC), (0x0C094554, 0x07C6A0, 0x46FA0000),
    (0x0C094558, 0x07C6A4, 0x3B800000), (0x0C0945B2, 0x07C6A8, 0x43FA0000),
    (0x0C0945B8, 0x07C6AC, 0x463B8000),
)
CODE = """
c093ee6 strd r2, r3, [sp]
c094558 vldr s14, [pc, #0x148]
c09455c mov r2, r3
c09455e ldr r4, [sp]
c094560 ldr r0, [sp, #0x40]
c09456c ldrsh.w r3, [r5]
c094570 add.w r3, r6, r3, lsl #2
c094574 ldr r3, [r3]
c094576 str r3, [r1], #4
c09457a ldrsh r3, [r2], #-2
c094580 vmov s15, r3
c094584 vcvt.f32.s32 s15, s15
c094588 vmul.f32 s15, s15, s13
c09458c vmul.f32 s15, s15, s14
c094590 vstmia r4!, {s15}
c094594 ldrsh r3, [r5], #-2
c094598 add.w r3, ip, r3, lsl #2
c09459c ldr r3, [r3]
c09459e str r3, [r0], #4
c0945a4 ldrd r2, r1, [sp]
c0945a8 ldr r3, [sp, #0x40]
c0945aa vmov.f32 s14, #2.000000e+00
c0945ae vmov.f32 s11, #-2.000000e+00
c0945b6 movs r0, #0
c0945bc vmov.f32 s10, #6.000000e+00
c0945c0 add.w r4, r3, #0x18
c0945c4 b #0xc094610
c0945c6 vstr s14, [r1, #-4]
c0945ca vldmia r2!, {s15}
c0945ce vcmpe.f32 s15, s13
c0945d2 vmrs apsr_nzcv, fpscr
c0945d6 bmi #0xc09463a
c0945d8 vcmpe.f32 s15, s12
c0945dc vmrs apsr_nzcv, fpscr
c0945e0 bgt #0xc09463a
c0945e2 vcmpe.f32 s15, s13
c0945e6 vmrs apsr_nzcv, fpscr
c0945ea ble #0xc09463e
c0945ec vcmpe.f32 s15, s12
c0945f0 vmrs apsr_nzcv, fpscr
c0945f4 bpl #0xc09463e
c0945f6 vldr s15, [r3]
c0945fa vcmpe.f32 s15, s10
c0945fe vmrs apsr_nzcv, fpscr
c094602 ble.w #0xc0947b4
c094606 vstr s10, [r3]
c09460a adds r3, #4
c09460c cmp r4, r3
c09460e beq #0xc094646
c094610 vldmia r1!, {s15}
c094614 vcmpe.f32 s15, s14
c094618 vmrs apsr_nzcv, fpscr
c09461c bgt #0xc0945c6
c09461e vcmpe.f32 s15, s11
c094622 vmrs apsr_nzcv, fpscr
c094626 it mi
c094628 vstr s11, [r1, #-4]
c09462c vldmia r2!, {s15}
c094630 vcmpe.f32 s15, s13
c094634 vmrs apsr_nzcv, fpscr
c094638 bpl #0xc0945d8
c09463a str r0, [r2, #-0x4]
c09463e str r0, [r3]
c094640 adds r3, #4
c094642 cmp r4, r3
c094644 bne #0xc094610
c09464a add sp, #0x1c
c09464c pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
c0947b4 vcmpe.f32 s15, s14
c0947b8 vmrs apsr_nzcv, fpscr
c0947bc it mi
c0947be vstr s14, [r3]
c0947c2 b #0xc09460a
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def verify_static(data):
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a):
        p = a-XIP
        return next(md.disasm(data[p:p+4], a, count=1))

    for line in CODE.strip().splitlines():
        a, mnemonic, operands = line.split(" ", 2)
        z = ins(int(a, 16))
        need((z.mnemonic, z.op_str) == (mnemonic, operands), f"{a}: {z.mnemonic} {z.op_str}")
    for pc, offset, expected in POINTERS:
        z = ins(pc)
        m = z.operands[-1].mem
        p = ((pc+4)&~3)+m.disp-XIP
        need(m.base == ARM_REG_PC and p == offset and unpack_from("<I", data, p)[0] == expected, f"literal {pc:#x}")


def row(k, gain, quality, literals):
    scale, norm, low, high = literals
    hz = f32(f32(f32(k)*scale)*norm)
    gain = min(max(f32(gain), -2), 2)
    if hz < low or hz > high:
        hz = quality = Fraction(0)
    elif hz == low or hz == high:
        quality = Fraction(0)
    else:
        quality = min(max(f32(quality), 2), 6)
    return hz, gain, quality


def fixture(data):
    lit = tuple(map(from_bits, unpack_from("<4I", data, 0x07C6A0)))
    k = (3, 4, 5, 84, 96, 97)
    g = (Fraction(13, 4), Fraction(-7, 2), 2, -2, Fraction(3, 2), Fraction(-7, 4))
    q = (4, 4, Fraction(5, 4), 7, 4, 4)
    out = [row(*vals, lit) for vals in zip(k, g, q, strict=True)]
    expected = [(0, 2, 0), (500, -2, 0), (625, 2, 2), (10500, -2, 6),
                (12000, Fraction(3, 2), 0), (0, Fraction(-7, 4), 0)]
    need(out == expected, "ordinary finite six-row controls")
    memory_order = [x for c in zip(*out, strict=True) for x in c]
    need(sha256(pack("<18f", *map(float, memory_order))).hexdigest() ==
         "e0a030b1be5ace5a634c2d2d8ff9ce31cb226413ee08922eb2f12018dd86997c", "18 words in three independent local arrays")
    need(row(7, 0, 4, lit) == (875, 0, 4) and row(84, 0, 6, lit) == (10500, 0, 6),
         "interior examples share the already established search interval")
    print("Verified signed bin conversion, independent gain cap, exact frequency/Q bounds and six local rows.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        data = args.unpacked.read_bytes()
        verify_static(data)
        fixture(data)
    except (OSError, ValueError, StopIteration, KeyError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
