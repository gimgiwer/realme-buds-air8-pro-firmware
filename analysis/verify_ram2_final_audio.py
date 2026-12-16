#!/usr/bin/env python3
"""Verify RAM2 trigonometric reduction tables and ordinary audio witnesses."""
import argparse
from decimal import Decimal, localcontext
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

from map_firmware import DIGEST, inventory

XIP, FIRST, LAST, LOAD, ISA = 0x0C018000, 0x00B5A8, 0x019B88, 0x200B9B20, 0x002B9B20

# Target of a RAM2 absolute Thumb veneer; no linear sweep or data-derived seeds.
ROOTS = (0x0C1B32A8,)
DATA = (
    (0x016294, 0x016298, "ram2-final-double-reduction-veneer-literal"),
    (0x0162E4, 0x0162E8, "ram2-final-dynamic-eq-veneer-literal"),
    (0x017F1C, 0x017F9C, "ram2-final-double-pio2-high-words"),
    (0x017F9C, 0x0180A4, "ram2-final-double-two-over-pi-digits-24bit"),
    (0x0180BC, 0x01813C, "ram2-final-float-pio2-masked-words"),
    (0x01813C, 0x018454, "ram2-final-float-two-over-pi-digits-8bit"),
    (0x018460, 0x018498, "ram2-final-double-pio2-split-tail"),
    (0x018498, 0x0184A8, "ram2-final-double-reduction-precision"),
    (0x0184AC, 0x0184D4, "ram2-final-float-pio2-split-tail"),
    (0x0184D4, 0x0184E0, "ram2-final-float-reduction-precision"),
)


def pi_decimal():
    # 40 Chudnovsky terms give more than the precision used by the verifier;
    # the 1,584 bits of stored digits require approximately 477 decimal digits.
    m, ell, x, k = 1, 13591409, 1, 6
    acc = Decimal(ell)
    for i in range(1, 40):
        m = m * (k**3 - 16*k) // i**3
        ell += 545140134
        x *= -262537412640768000
        acc += Decimal(m*ell) / x
        k += 12
    return Decimal(426880) * Decimal(10005).sqrt() / acc


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def equal(got, expected, what):
        if got != expected:
            raise ValueError(f"{what}: {got!r} != {expected!r}")

    def check(passed, what):
        equal(bool(passed), True, what)

    def phys(v):
        if v >= XIP:
            return v-XIP
        p = FIRST+v-ISA
        if not FIRST <= p < LAST:
            raise ValueError(f"unmapped RAM2 witness {v:#x}")
        return p

    def at(v):
        p = phys(v)
        i = next(md.disasm(image[p:p+4], v, count=1), None)
        if i is None:
            raise ValueError(f"cannot decode {v:#x}")
        return i

    def instruction(v, mnemonic, operands):
        i = at(v)
        equal((i.mnemonic.split(".")[0], i.op_str), (mnemonic, operands), f"Thumb {v:#x}")

    def bl(v, target):
        instruction(v, "bl", f"#{target:#x}")

    def literal(v, p, word, mnemonic="ldr"):
        i = at(v)
        o = i.operands[-1]
        equal((i.mnemonic, o.type, o.mem.base), (mnemonic, ARM_OP_MEM, ARM_REG_PC), "PC-relative load")
        equal(phys(((v+4) & ~3)+o.mem.disp), p, f"literal location at {v:#x}")
        equal(unpack_from("<I", image, p)[0], word, f"literal value at {v:#x}")

    def table_ref(v, pointer_offset, table, mnemonic="ldr"):
        literal(v, pointer_offset, LOAD+table-FIRST, mnemonic)

    equal(next(row for row in inventory(image) if row[2] == "Main RAM2"),
          (FIRST, LAST, "Main RAM2", LOAD), "RAM2 mapping")
    check(all(0x015790<=a<b<=LAST for a,b,_ in DATA), "RAM2 tail data bounds")
    check(all(a[1]<=b[0] for a,b in zip(DATA, DATA[1:])), "disjoint data")

    # Dynamic EQ audio worker, type 8 coefficient branch, then the binary32
    # sine/cosine wrappers which share argument reduction for larger angles.
    bl(0x002C4454, 0x002C4850)
    literal(0x002C4852, 0x0162E4, 0x0C0DE815)
    instruction(0x002C4854, "mov", "ip, r0")
    instruction(0x002C4858, "bx", "ip")
    bl(0x0C0DE95C, 0x0C0E13C4)
    instruction(0x0C0E13C6, "subs", "r3, #2")
    instruction(0x0C0E13DE, "cmp", "r3, #8")
    instruction(0x0C0E13E4, "tbh", "[pc, r3, lsl #1]")
    equal(0x0C0E13E8+2*unpack_from("<H", image, phys(0x0C0E13E8)+2*(8-2))[0],
          0x0C0E17F0, "type 8 TBH row")
    literal(0x0C0E17F0, 0x0C97CC, 0x40C90FDB, "vldr")
    instruction(0x0C0E1800, "vdiv", "s19, s15, s14")
    bl(0x0C0E1808, 0x0C1B2FB0)
    bl(0x0C0E188A, 0x0C1B2F28)
    bl(0x0C1B2FD0, 0x0C1B303C)
    bl(0x0C1B2F48, 0x0C1B303C)

    # Medium-size reduction compares against separately encoded multiples;
    # in both checked paths n > 31 skips the n-1 table read.
    instruction(0x002C0C92, "cmp", "r6, #0x1f")
    instruction(0x002C0C98, "bgt", "#0x2c0cfc")
    table_ref(0x002C0C9A, 0x012780, 0x017F1C)
    instruction(0x002C0C9C, "subs", "r2, r6, #1")
    instruction(0x002C0C9E, "ldr", "r3, [r3, r2, lsl #2]")
    instruction(0x0C1B3174, "cmp", "r0, #0x1f")
    instruction(0x0C1B3182, "bgt", "#0xc1b31c2")
    table_ref(0x0C1B3184, 0x19B29C, 0x0180BC)
    instruction(0x0C1B3186, "subs", "r1, r0, #1")
    instruction(0x0C1B3188, "bic", "r3, r4, #0xff")
    instruction(0x0C1B318C, "ldr", "r2, [r2, r1, lsl #2]")

    # For larger magnitudes, both callers pass precision 2 on the stack
    # and the address of their digit table as the following argument.
    bl(0x0C1B2EAE, 0x0C1B5DA0)
    literal(0x0C1B5DA2, 0x19DDAC, 0x002C0A89)
    table_ref(0x002C0B88, 0x012778, 0x017F9C)
    instruction(0x002C0B8E, "str", "r1, [sp, #4]")
    instruction(0x002C0B90, "movs", "r1, #2")
    instruction(0x002C0B92, "str", "r1, [sp]")
    bl(0x002C0B96, 0x002C4800)
    literal(0x002C4802, 0x016294, ROOTS[0]+1)
    instruction(0x002C4804, "mov", "ip, r0")
    instruction(0x002C4808, "bx", "ip")
    table_ref(0x0C1B32BA, 0x19B594, 0x018498)
    instruction(0x0C1B32BC, "ldr", "r1, [sp, #0x288]")
    instruction(0x0C1B32C0, "ldr", "r1, [r3, r1, lsl #2]")
    instruction(0x0C1B3306, "ldr", "r7, [sp, #0x28c]")
    instruction(0x0C1B3310, "ldr", "r0, [r7, r4, lsl #2]")

    table_ref(0x0C1B30F2, 0x19B28C, 0x01813C)
    instruction(0x0C1B30F6, "str", "r1, [sp, #4]")
    instruction(0x0C1B30F8, "movs", "r1, #2")
    instruction(0x0C1B30FA, "str", "r1, [sp]")
    bl(0x0C1B30FE, 0x0C1B3BF4)
    table_ref(0x0C1B3C08, 0x19BE90, 0x0184D4)
    instruction(0x0C1B3C0C, "ldr", "r1, [sp, #0x1a0]")
    instruction(0x0C1B3C10, "ldr", "r5, [r3, r1, lsl #2]")
    instruction(0x0C1B3C48, "ldr", "r0, [sp, #0x1a4]")
    instruction(0x0C1B3C54, "ldr", "r4, [r0, r3, lsl #2]")

    # Each recomposition loop uses a local copy of the leading term and
    # actually reads the tail from RAM2, not the leading RAM2 copy.
    table_ref(0x0C1B3750, 0x19B930, 0x018460, "ldr.w")
    instruction(0x0C1B375C, "adr", "r3, #0x1b8")
    instruction(0x0C1B375E, "ldrd", "r2, r3, [r3]")
    instruction(0x0C1B3768, "ldrd", "r2, r3, [r8], #8")
    literal(0x0C1B4004, 0x19C264, 0x3FC90000, "vldr")
    table_ref(0x0C1B4012, 0x19C268, 0x0184AC)
    instruction(0x0C1B4022, "vldmia", "r0!, {s14}")
    equal(unpack_from("<4I", image, 0x018498), (2,3,4,6), "double initial precision")
    equal(unpack_from("<3I", image, 0x0184D4), (4,7,9), "float initial precision")

    # The second window-selector caller still rules out frame size 160.
    literal(0x002C2D8E, 0x0148A8, 0x200C4B2C)
    instruction(0x002C2D86, "cmp", "r1, #0xa0")
    for v, imm in ((0x0C1B49DE,0x40),(0x0C1B49FE,0x3C),(0x0C1B4A04,0x80),(0x0C1B4A0A,0x78)):
        instruction(v, "cmp", f"sl, #{imm:#x}")
    instruction(0x0C1B4A0E, "bne", "#0xc1b4d1e")
    bl(0x0C1B4D24, 0x0C1B60C0)
    instruction(0x0C1B4B40, "ldr", "r1, [r4, #0x5f4]")
    bl(0x0C1B4B4E, 0x0C1B6450)
    instruction(0x0C1B4B78, "ldrsh", "r3, [r0, #2]!")

    with localcontext() as context:
        context.prec = 525
        pi = pi_decimal()
        for p, width, count in ((0x017F9C,24,66),(0x01813C,8,198)):
            remainder = 2/pi
            for index, word in enumerate(unpack_from(f"<{count}I", image, p)):
                remainder *= 1 << width
                digit = int(remainder)
                remainder -= digit
                equal(word, digit, f"2/pi digit {index}, base 2^{width}")
        for p, fmt, shift, mask in ((0x017F1C,"d",4,0xFFFFFFFF),(0x0180BC,"f",0,0xFFFFFF00)):
            for k, word in enumerate(unpack_from("<32I", image, p), 1):
                expected = unpack_from("<I", pack(f"<{fmt}", float(k*pi/2)), shift)[0]&mask
                equal(word, expected, f"high word for {k}*pi/2 ({fmt})")
        for lead, tail, fmt, count, bound in (
                (0x19B918,0x018460,"d",7,Decimal("1e-57")),
                (0x19C264,0x0184AC,"f",10,Decimal("1e-26"))):
            terms = (unpack_from(f"<{fmt}", image, lead)[0], *unpack_from(f"<{count}{fmt}", image, tail))
            check(all(a>b>0 for a,b in zip(terms,terms[1:])), "strictly decreasing positive pi/2 split")
            check(abs(sum(map(Decimal.from_float, terms))-pi/2)<bound, f"split pi/2 precision ({fmt})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (ValueError, StopIteration) as error:
        parser.error(str(error))
    print(f"OK: {len(ROOTS)} verified veneer target; {len(DATA)} spans/{sum(b-a for a,b,_ in DATA)} bytes")


if __name__ == "__main__":
    main()
