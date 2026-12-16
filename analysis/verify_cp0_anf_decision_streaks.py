#!/usr/bin/env python3
"""Verify ordinary CP0 ANF decision streaks and transfer refresh in stock 1.1.0.90."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
CP0 = 0x00200000 - 0x01D128
ANNOTATIONS = (
    (0x021F98, 0x021F9C, "cp0-anf-seed-denominator-epsilon"),
    (0x0223F8, 0x0223FC, "cp0-anf-transition-diagnostic-pointer"),
)


def need(ok, what):
    if not ok:
        raise ValueError(f"Mismatch: {what}")


def f32(n):
    return unpack("<f", pack("<f", n))[0]


def check_host_arithmetic(image):
    eps = unpack_from("<f", image, 0x021F98)[0]
    high = unpack_from("<f", image, 0x021FAC)[0]

    def seed(num, den):
        return min(10.0, f32(num / f32(den + eps)))

    need(seed(eps, eps) == 0.5 and seed(f32(32 * eps), eps) == 10.0,
         "two finite factor seeds, one capped")
    need(seed(eps, eps) != 1.0, "epsilon is added, not a division-by-zero fallback")

    def decide(d, rms, mean, s, a, b, limit):
        e = 0
        if d and s > high:
            a = (a + 1) & 0xFFFFFFFF
            if a > limit:
                d, a, e = 0, 0, 1
        elif not rms and mean and s < 0.25:
            b = (b + 1) & 0xFFFFFFFF
            if b > limit:
                d, b, e = 0, 0, 2
        else:
            a, b = 0, 0
        return d, a, b, e, d == 0

    cases = (
        ((1, True, True, 1.0, 2, 2, 3), (1, 3, 2, 0, False)),
        ((1, True, True, 1.0, 3, 2, 3), (0, 0, 2, 1, True)),
        ((0, False, True, 0.125, 2, 2, 3), (0, 2, 3, 0, True)),
        ((0, False, True, 0.125, 2, 3, 3), (0, 2, 0, 2, True)),
        ((1, False, True, 0.125, 2, 2, 3), (1, 2, 3, 0, False)),
        ((1, False, True, 0.125, 2, 3, 3), (0, 2, 0, 2, True)),
        ((0, True, False, 0.125, 2, 2, 3), (0, 0, 0, 0, True)),
        ((0, False, False, 0.125, 2, 2, 3), (0, 0, 0, 0, True)),
        ((0, False, True, 0.25, 2, 2, 3), (0, 0, 0, 0, True)),
        ((1, True, True, high, 2, 2, 3), (1, 0, 0, 0, False)),
    )
    for fixture, want in cases:
        need(decide(*fixture) == want, f"finite streak example: {fixture}")


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def ins(a, exact):
        p = a - CP0
        i = next(md.disasm(image[p:p + 4], a, count=1), None)
        need(i and f"{i.mnemonic} {i.op_str}" == exact, f"{a:#x}: {exact}")
        return i

    for a, operation, p, raw in (
        (0x00204CA4, "vldr s15, [pc, #0x1c8]", 0x021F98, 0x322BCC77),
        (0x00205050, "vldr s15, [pc, #-0x1d0]", 0x021FAC, 0x3F6B851F),
        (0x0020508A, "ldr r0, [pc, #0x244]", 0x0223F8, 0x2001E030),
    ):
        mem = ins(a, operation).operands[1]
        need(mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC, f"{a:#x}: PC-relative load")
        off = ((a + 4) & ~3) + mem.mem.disp - CP0
        need(off == p and unpack_from("<I", image, p)[0] == raw, f"{a:#x}: stock literal word")
    need(0x2001E030 - 0x20010300 + 0x042180 == 0x04FEB0, "existing CP0 diagnostic load view")

    instructions = """
204c6e bl #0x20819c
204c76 vmov.f32 s20, s0
204ca8 vldr s11, [r4, #0x70]
204cac vldr s7, [r4, #0x74]
204cb0 vldr s12, [r4, #0x78]
204cb4 vldr s14, [r4, #0x7c]
204cba vadd.f32 s13, s11, s15
204cbe vadd.f32 s15, s7, s15
204cc2 vdiv.f32 s10, s12, s13
204cca vdiv.f32 s12, s14, s15
204cce vmov.f32 s14, #1.000000e+01
204cd2 vcmpe.f32 s10, s14
204cd6 vmrs apsr_nzcv, fpscr
204cda vcmpe.f32 s12, s14
204cde ite le
204ce0 vmov.f32 s15, s10
204ce4 vmov.f32 s15, s14
204ce8 vmrs apsr_nzcv, fpscr
204cec ite le
204cee vmov.f32 s6, s12
204cf2 vmov.f32 s6, s14
204cf8 vstr s15, [r4, #0x40]
204cfc vstr s6, [r4, #0x44]
204ea6 ldr.w sl, [r2, #0x20]
205044 str r2, [r4, #0x14]
205046 str r1, [r4, #0x10]
205048 mov r3, r2
20504a cmp r2, #0
20504c beq.w #0x2051d2
205054 vcmpe.f32 s20, s15
205058 vmrs apsr_nzcv, fpscr
20505c ble.w #0x205260
205060 ldr r2, [r4, #0x18]
205062 adds r2, #1
205064 cmp sl, r2
205066 bhs.w #0x205294
20506a ldr r2, [r4, #0x70]
20506c str r2, [r4, #0x30]
20506e str r2, [r4, #0x38]
205070 str r2, [r4, #0x28]
205072 ldr r2, [r4, #0x74]
205074 str r2, [r4, #0x34]
205076 str r2, [r4, #0x3c]
205078 str r2, [r4, #0x2c]
20507a strd r1, r1, [r4, #0x14]
20507e ldr r2, [r4, #0x40]
205080 str r2, [r4, #0x48]
205082 ldr r2, [r4, #0x44]
205084 str r1, [r4, #0xc]
205086 str r2, [r4, #0x4c]
205088 str r3, [r4, #0x10]
205092 bl #0x2b2a70
205096 ldr r3, [r4, #0x14]
205098 cmp r3, #0
20509a bne.w #0x204d9c
20509e b #0x204d78
2051d2 vcmpe.f32 s22, s13
2051d6 vmrs apsr_nzcv, fpscr
2051da bgt #0x205200
2051dc vcmpe.f32 s18, s14
2051e0 vmrs apsr_nzcv, fpscr
2051e4 ble #0x205200
2051e6 vmov.f32 s15, #2.500000e-01
2051ea vcmpe.f32 s20, s15
2051ee vmrs apsr_nzcv, fpscr
2051f2 bpl #0x205200
2051f4 ldr r3, [r4, #0x1c]
2051f6 adds r3, #1
2051f8 cmp sl, r3
2051fa blo #0x2052bc
2051fc str r3, [r4, #0x1c]
2051fe b #0x204d78
205200 strd r2, r2, [r4, #0x18]
205204 b #0x204d78
205260 vcmpe.f32 s22, s13
205264 vmrs apsr_nzcv, fpscr
205268 bgt #0x20528e
20526a vcmpe.f32 s18, s14
20526e vmrs apsr_nzcv, fpscr
205272 ble #0x20528e
205274 vmov.f32 s15, #2.500000e-01
205278 vcmpe.f32 s20, s15
20527c vmrs apsr_nzcv, fpscr
205280 bpl #0x20528e
205282 ldr r3, [r4, #0x1c]
205284 adds r3, #1
205286 cmp sl, r3
205288 blo #0x2052bc
20528a str r3, [r4, #0x1c]
20528c b #0x204d9c
20528e strd r1, r1, [r4, #0x18]
205292 b #0x204d9c
205294 str r2, [r4, #0x18]
205296 b #0x204d9c
2052bc ldr r3, [r4, #0x40]
2052be str r3, [r4, #0x48]
2052c0 ldr r3, [r4, #0x44]
2052c2 str r3, [r4, #0x4c]
2052c4 movs r3, #0
2052c6 str r3, [r4, #0x1c]
2052c8 str r3, [r4, #0x14]
2052ca movs r3, #2
2052cc b #0x205088
204d84 bl #0x203024
204d8e bl #0x2030b4
204d96 movs r2, #0x24
204d98 bl #0x2030f4
204d9c cmp.w r8, #0
"""
    for line in instructions.strip().splitlines():
        address, operation = line.split(" ", 1)
        ins(int(address, 16), operation)
    check_host_arithmetic(image)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        verify(args.image.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified CP0 ANF factor seeds, separate streaks and transfer refresh (8 bytes).")


if __name__ == "__main__":
    main()
