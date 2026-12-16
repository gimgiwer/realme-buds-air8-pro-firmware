#!/usr/bin/env python3
"""Check accepted local ECD difference smoothing and the mixed-sign gate."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC
from verify_ram2_pcm_log_exp import bits_of, f32, fma, from_bits

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP = 0x0C018000
POINTERS = (
    (0x0C092466, 0x07A554, 0x200D5D2C), (0x0C092F9A, 0x07AFB8, 0x2C1D87DC),
    (0x0C092FA8, 0x07AFBC, 0x200D5D2C), (0x0C093D28, 0x07BDEC, 0x200D7FF8),
    (0x0C093D2A, 0x07BDF0, 0x200D7FFA), (0x0C093EF4, 0x07C224, 0x200D7AEC),
    (0x0C093F32, 0x07C228, 0x200D7CE0), (0x0C093F34, 0x07C22C, 0x200D7CF0),
    (0x0C093FA2, 0x07C230, 0x200D7CF4), (0x0C093FB2, 0x07C234, 0x200D7FFA),
    (0x0C093FB4, 0x07C238, 0x200D7FF8),
)
CODE = """
c092428 ldr r5, [pc, #0x120]
c09243a vadd.f32 s15, s15, s14
c09243e vmul.f32 s15, s15, s13
c092444 cmp.w r3, #0x204
c09245c ldr r0, [r5]
c092468 bl #0xc093edc
c092f96 mov.w r2, #0x204
c092f9c add r0, sp, #4
c092f9e bl #0xc1b5710
c092fa2 mov.w r2, #0x204
c092fa6 add r1, sp, #4
c092faa bl #0xc1b5710
c093d22 movs r5, #7
c093d24 movs r0, #0x54
c093d2e strh r0, [r2]
c093d30 strh r5, [r4]
c093ee2 mov r6, r0
c093ee4 mov r5, r1
c093ee6 strd r2, r3, [sp]
c093ef6 mov r0, r6
c093ef8 mov r2, r4
c093efa mov r3, r4
c093efc mov r1, r5
c093efe add.w r5, r4, #0x204
c093f02 vldmia r1!, {s15}
c093f06 vldmia r0!, {s14}
c093f0a vsub.f32 s15, s15, s14
c093f0e vstmia r3!, {s15}
c093f12 cmp r3, r5
c093f14 bne #0xc093f02
c093f16 vldr s14, [r2, #4]
c093f1a vmov.f32 s13, #2.000000e+00
c093f1e vldr s15, [r2, #8]
c093f22 vmov.f32 s12, #3.000000e+00
c093f26 vfma.f32 s15, s14, s13
c093f2a vldr s10, [r2, #0x1fc]
c093f2e vdiv.f32 s13, s15, s12
c093f36 vstr s14, [r2]
c093f3a vstr s10, [r2, #0x200]
c093f3e sub.w r2, r0, #0x1f4
c093f42 vstr s13, [r6, #4]
c093f46 vstr s14, [r6]
c093f4a mov r3, r2
c093f4c vmov.f32 s11, #5.000000e+00
c093f50 add.w r1, r6, #8
c093f54 vldr s15, [r3]
c093f58 vldr s13, [r3, #4]
c093f5c vadd.f32 s15, s15, s13
c093f60 vldr s13, [r3, #8]
c093f64 vldr s12, [r3, #0xc]
c093f68 vadd.f32 s15, s15, s13
c093f6c vldr s13, [r3, #0x10]
c093f70 vadd.f32 s15, s15, s12
c093f74 vadd.f32 s15, s15, s13
c093f78 vdiv.f32 s13, s15, s11
c093f7c adds r3, #4
c093f7e cmp r0, r3
c093f80 vstmia r1!, {s13}
c093f84 bne #0xc093f54
c093f86 vldr s15, [r2, #0x1f8]
c093f8a vadd.f32 s15, s10, s15
c093f8e vmov.f32 s12, #3.000000e+00
c093f92 vadd.f32 s15, s15, s10
c093f96 vdiv.f32 s13, s15, s12
c093f9a vstr s10, [r6, #0x200]
c093f9e vstr s13, [r6, #0x1fc]
c093fa4 b #0xc093faa
c093fa6 vldmia r3!, {s14}
c093faa vstmia r4!, {s14}
c093fae cmp r5, r4
c093fb0 bne #0xc093fa6
c093fb6 ldrsh.w r6, [r1]
c093fba ldrsh.w r5, [r3]
c093fc6 add.w r1, r2, r6, lsl #2
c093fcc vldr s12, [r1]
c093fde vldr s14, [r0]
c093ff0 vselgt.f32 s15, s14, s15
c093ff4 cmp r5, r1
c093ff6 bge #0xc093fda
c093ff8 vmov.f32 s14, s12
c094000 vldr s13, [r1]
c094004 vcmp.f32 s13, s14
c094014 vmov.f32 s14, s13
c094018 cmp r5, r3
c09401a bge #0xc093ffc
c09401c vcmpe.f32 s15, #0
c094020 vmrs apsr_nzcv, fpscr
c094024 bls #0xc0940e6
c094026 vcmpe.f32 s14, #0
c09402a vmrs apsr_nzcv, fpscr
c09402e bge #0xc0940e6
c0940e6 movs r2, #0
c0940e8 ldrd r0, r3, [sp]
c0940ec ldr r1, [sp, #0x40]
c0940ee add.w r4, r3, #0x18
c0940f2 str r2, [r3], #4
c0940f6 cmp r4, r3
c0940f8 str r2, [r0], #4
c0940fc str r2, [r1], #4
c094100 bne #0xc0940f2
c094102 vmov.f32 s0, #1.000000e+00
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
        m = ins(pc).operands[-1].mem
        p = ((pc+4)&~3)+m.disp-XIP
        need(m.base == ARM_REG_PC and p == offset and unpack_from("<I", data, p)[0] == expected, f"literal {pc:#x}")
    work, stop, tmp, tmps1 = (x[2] for x in POINTERS[5:9])
    need(stop-work == 125*4 and tmp-work == 129*4 and tmps1 == tmp+4, "distinct 129-word buffers and interior cursors")
    ref = POINTERS[1][2]-0x2C018000
    need(unpack_from("<I", data, ref+128*4)[0] == 0xFF800000, "stock endpoint later replaced")


def smooth(delta):
    d = list(delta)
    d[0], d[128] = d[1], d[127]
    y = [d[1], f32(fma(d[1], 2, d[2])/3)]
    for k in range(2, 127):
        s = d[k-2]
        for j in range(k-1, k+3):
            s = f32(s+d[j])
        y.append(f32(s/5))
    y.extend((f32(f32(f32(d[127]+d[126])+d[127])/3), d[127]))
    return y


def mixed(spec):
    section = spec[7:85]
    return max(section) > 0 and min(section) < 0


def fixture():
    d = [Fraction((37*i+9)%73-36, 64) for i in range(129)]
    a, b = map(from_bits, (0x3DCCCCCB, 0x3E4CCCCE))
    d[1] = d[127] = a
    d[2] = d[126] = b
    measured = [Fraction((13*i)%31-15, 64) for i in range(129)]
    for i in (1, 2, 126, 127):
        measured[i] = Fraction(0)
    ref = [f32(m+x) for m, x in zip(measured, d, strict=True)]
    d = [f32(r-m) for r, m in zip(ref, measured, strict=True)]
    # The first and last differences are replaced before smoothing. No host
    # float model for infinities is needed to verify that dependency cutoff.
    d[0], d[128] = Fraction(100), None
    y = smooth(d)
    need(mixed(y), "ordinary mixed-sign control")
    need(sha256(pack("<129f", *map(float, y))).hexdigest() ==
         "52af51bd073c7ebb2e93f0db48917d3841ea6cffc553397d208cd8fd4a021c3d", "all 129 smoothed words")
    need(tuple(bits_of(y[k]) for k in (0, 1, 2, 7, 84, 126, 127, 128)) ==
         (0x3DCCCCCB, 0x3E088888, 0x3D147AE0, 0xBCCCCCCD, 0x3BCCCCCD, 0x3E3EB852, 0x3E088889, 0x3DCCCCCB),
         "mirrored test inputs distinguish two edge operation orders")
    need(y == smooth([*d[:128], Fraction(-500)]), "substituted endpoint cannot affect outputs")
    for p, keep in ((4, False), (5, True), (86, True), (87, False)):
        d = [Fraction(0)]*129
        d[30], d[p] = Fraction(5), Fraction(-5)
        need(mixed(smooth(d)) == keep, f"inclusive search bound after smoothing, input bin {p}")
    for p in (5, 86):
        d = [Fraction(0)]*129
        d[p] = Fraction(5)
        need(not mixed(smooth(d)), "zero on other sign does not qualify")
    print("Verified 129-point difference/smoothing, unequal edge rounding and strict mixed signs on bins 7–84.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify_static(args.unpacked.read_bytes())
        fixture()
    except (OSError, ValueError, StopIteration, KeyError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
