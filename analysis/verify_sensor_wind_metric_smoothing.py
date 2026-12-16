#!/usr/bin/env python3
"""Check wind power weighting, both AND gates and the binary32 metric update."""
import argparse
import sys
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_PC

sys.dont_write_bytecode = True
from map_firmware import DIGEST, inventory


def check(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def check_cases(values):
    # Synthetic data, not a sensor recording. Use the actual literal words.
    def update(q, a, b, t, enabled):
        if enabled != 1:
            return None
        a, b = f32(a), f32(b)
        if q > t:
            v = 1.0 if max(a, b) < 1 else q
        else:
            if min(a, b) < 10:
                v = f32(q * values[0x4cd8c0])
            elif max(a, b) > values[0x4cd83c]:
                v = f32(q * values[0x4cd8c4])
            elif max(a, b) > values[0x4cd8b8]:
                v = f32(q * values[0x4cd8bc])
            else:
                v = q
            if v > t:
                v = f32(t + values[0x4cd8c8])
            if max(a, b) > f32(values[0x4cd8cc] * min(a, b)):
                v = 1.0
        if max(a, b) < values[0x4cd8d0]:
            v = t
        y = f32(f32(v * values[0x4cd8d4]) + f32(t * values[0x4cd938]))
        return v, unpack("<I", pack("<f", y))[0]

    # Base = 1, retained metric initially T. Both power orders must agree.
    for q, a, b, t, candidate, bits in (
        (0.75, 0.5, 2, 0.625, 0.75, 0x3f2051eb),
        (0.75, 0.5, 1, 0.625, 0.75, 0x3f2051eb),
        (0.75, 0.05, 2, 0.625, 0.75, 0x3f2051eb),
        (0.75, 0.05, 0.5, 0.625, 1, 0x3f20f5c2),
        (0.75, 0.05, 0.1, 0.625, 1, 0x3f20f5c2),
        (0.75, 0.05, 0.05, 0.625, 0.625, 0x3f200000),
        (0.75, 0.5, 0.5, 0.125, 1, 0x3e08f5c2),
        (0.625, 0.5, 0.5, 0.625, f32(0.635), 0x3f20068d),
        (0.5, 9.5, 12, 0.625, f32(0.635), 0x3f20068d),
        (0.5, 10, 10, 0.625, 0.5, 0x3f1fae14),
        (0.5, 800, 800, 0.625, 0.5, 0x3f1fae14),
        (0.5, 20, 1000, 0.625, f32(0.1), 0x3f1ea7ef),
        (0.5, 20, 1001, 0.625, 1, 0x3f20f5c2),
        (0.5, 6000, 6000, 0.625, f32(0.1), 0x3f1ea7ef),
    ):
        for x, y in ((a, b), (b, a)):
            check(update(q, x, y, t, 1) == (candidate, bits), f"q={q}, A={x}, B={y}, T={t}")
        for flag in (0, 2):
            check(update(q, a, b, t, flag) is None, "disabled update")


def verify(data):
    check(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    start, end, va = next((a, b, v) for a, b, n, v in inventory(data) if n == "Sensor segment 4")
    base = va - 0x1fe00000
    check((start, base) == (0x1e780c, 0x4c0000), "sensor segment 4 alias")

    def off(addr):
        p = start + addr - base
        check(start <= p < end, f"sensor address {addr:#x}")
        return p

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    cs.detail = True

    def ins(addr):
        p = off(addr)
        i = next(cs.disasm(data[p:p+4], addr, count=1), None)
        check(i is not None, f"instruction {addr:#x}")
        return i

    def ops(addr, sequence):
        for expected in sequence.split("; "):
            i = ins(addr)
            name = i.mnemonic if i.mnemonic.startswith("vcvt") else i.mnemonic.split(".")[0]
            check(f"{name} {i.op_str}" == expected, f"{addr:#x} {expected}")
            addr += i.size

    # Seventh argument: the two pushes and local allocations consume 88 bytes.
    ops(0x4c8fe0, "bl #0x4cce4c")
    ops(0x4c8ff4, "add r7, fp, #0xac; strd r6, r4, [sp]; str r7, [sp, #8]; bl #0x4ccfe0")
    ops(0x4ccfe0, "push {r4, r5, r6, r7, r8, sb, sl, fp, lr}; sub sp, #4; vpush {d8, d9, d10, d11}; sub sp, #0x10")
    ops(0x4cd004, "mov sl, r0")
    ops(0x4cce7c, "ldr r1, [r4, #0xac]")
    ops(0x4cce86, "ldr r1, [r1, #0x10]; str r0, [r4, #0x74]; movs r0, #1; str r0, [r4, #0x7c]")
    ops(0x4cce94, "str r1, [r4, #0x70]")

    # Positive bin count, two smoothed power sums and transform-specific scales.
    ops(0x4cd2ca, "mov r7, #-1")
    ops(0x4cd2ea, "ldr r5, [sl, #0x84]; ldr r3, [sl, #0xac]; sub r1, r5, #0x100; ldr r0, [r3, #4]")
    ops(0x4cd2f8, "clz r1, r1; lsrs r1, r1, #5; lsl r8, r0, r1; sdiv r1, r5, r8; vldr s16, [r3, #0xc]")
    ops(0x4cd30a, "add r1, r1, r1, lsr #31; add r7, r7, r1, asr #1; cmn r7, #5; bhi #0x4cd43c")
    ops(0x4cd332, "vmov s2, s0; vmov s6, s0; mov lr, #3; movs r7, #0xc; movs r6, #3")
    ops(0x4cd368, "adds r6, #1")
    ops(0x4cd3d0, "ldm r5, {r1, r3, r5}; ldr r0, [sl, #0xa0]; adds r4, r1, r7; add r5, r7; add r3, r7")
    ops(0x4cd3e2, "vldr s14, [r4]; vldr s1, [r0]; vldr s3, [r3]")
    ops(0x4cd3f6, "vmul s5, s3, s14; vadd s12, s1, s12; vadd s1, s5, s4; ldr r5, [sl, #0x84]")
    ops(0x4cd406, "vdiv s12, s12, s1; sdiv r0, r5, r8; vadd s6, s14, s6; add r3, r0, r0, lsr #31")
    ops(0x4cd416, "vadd s2, s3, s2; add r0, lr, r3, asr #1; adds r7, #4; cmp r6, r0")
    ops(0x4cd422, "vsqrt s12, s12; vadd s0, s12, s0; blo #0x4cd344")
    ops(0x4cd430, "asrs r0, r3, #1; vmul s4, s6, s8; vmul s6, s2, s8; b #0x4cd44a")
    ops(0x4cd44a, "vmov s2, r0; cmp r5, #0x20; vcvt.f32.s32 s2, s2; vdiv s18, s4, s2; vdiv s20, s6, s2")
    ops(0x4cd45c, "beq #0x4cd46c; cmp r5, #0x100; bne #0x4cd478; vmov s4, #2.500000e-01; b #0x4cd470")
    ops(0x4cd46c, "vmov s4, #1.600000e+01; vmul s18, s18, s4; vmul s20, s20, s4; vdiv s22, s0, s2")

    ops(0x4cd47c, "ldr r0, [sl, #0xac]; ldr r1, [r0]; cbz r1, #0x4cd4b4")
    ops(0x4cd48c, "vmul s2, s18, s0; vmul s0, s20, s0; vcvt.s32.f32 s2, s2; vcvt.s32.f32 s0, s0; vmov r3, s2")
    ops(0x4cd4a4, "vstr s0, [sp]; movw r0, #0x1644; bl #0x543574; ldr r0, [sl, #0xac]")
    for site, reg, va, string in (
        (0x4cd488, "r1", 0x4cd9a8, b"[%s] wind_energy1 = %d, wind_energy2 = %d\0"),
        (0x4cd4a0, "r2", 0x4cd9d4, b"wind_identify\0"),
    ):
        ops(site, f"addw {reg}, pc, #{va - ((site + 4) & ~3):#x}")
        check(data[off(va):off(va)+len(string)] == string, f"diagnostic {va:#x}")

    # VCMP writes FPSCR; VSELGT sees only the flags last transferred by VMRS.
    flags = "vmrs apsr_nzcv, fpscr"
    ops(0x4cd4b4, f"vldr s0, [r0, #0x10]; vmov s2, #1.000000e+00; vcmp s22, s0; {flags}; ble #0x4cd4ec")
    ops(0x4cd4c6, f"vcmp s16, s20; {flags}; vcmp s16, s18; vselgt s2, s2, s22; {flags}; vselgt s2, s2, s22")
    ops(0x4cd4de, "ldr r1, [sl, #0x7c]; cmp r1, #1; beq #0x4cd5a0; ldrb ip, [sl, #0x69]; b #0x4cd84e")
    ops(0x4cd4ec, "vmov s4, #1.000000e+01; vmul s4, s16, s4")
    ops(0x4cd4f4, f"vcmp s18, s4; {flags}; blt #0x4cd550; vcmp s20, s4; {flags}; blt #0x4cd550")
    ops(0x4cd50c, f"vmul s4, s16, s4; vcmp s18, s4; {flags}; bgt #0x4cd558; vcmp s20, s4; {flags}; bgt #0x4cd558")
    ops(0x4cd52c, f"vmul s4, s16, s4; vmul s6, s22, s6; vcmp s20, s4; {flags}; vcmp s18, s4")
    ops(0x4cd540, f"vselgt s4, s6, s22; {flags}; vselgt s4, s6, s4; b #0x4cd560")
    ops(0x4cd554, "b #0x4cd55c")
    ops(0x4cd55c, "vmul s4, s22, s4")
    ops(0x4cd568, f"vcmp s4, s0; vadd s6, s0, s6; vmul s10, s18, s8; {flags}; vselgt s4, s6, s4")
    ops(0x4cd57c, f"vcmp s20, s10; vmul s6, s20, s8; {flags}; vcmp s18, s6")
    ops(0x4cd58c, f"vselgt s4, s2, s4; {flags}; vselgt s2, s2, s4; ldr r1, [sl, #0x7c]; cmp r1, #1; bne #0x4cd4e6")
    ops(0x4cd5a0, "vldr s4, [r0, #0xc]")
    ops(0x4cd5a8, "ldr r1, [sp, #0x60]; vmul s4, s4, s6")
    ops(0x4cd5b2, f"vcmp s4, s20; ldr r8, [r0, #8]; {flags}; vcmp s4, s18")
    ops(0x4cd5c2, f"vselgt s0, s0, s2; {flags}; vselgt s0, s0, s2; vldr s2, [sl, #0x70]")
    ops(0x4cd5d6, "vmul s0, s0, s6; vmul s2, s2, s4; vadd s0, s0, s2; vstr s0, [sl, #0x70]; vstr s0, [r1]")

    values = {}
    for site, reg, va, bits in (
        (0x4cd31a, "s0", 0x4cd6ac, 0),
        (0x4cd43c, "s4", 0x4cd6ac, 0),
        (0x4cd32e, "s4", 0x4cd6cc, 0x33d6bf95),
        (0x4cd42c, "s8", 0x4cd6d0, 0x28800000),
        (0x4cd484, "s0", 0x4cd6d4, 0x47c35000),
        (0x4cd508, "s4", 0x4cd83c, 0x44480000),
        (0x4cd524, "s4", 0x4cd8b8, 0x459c4000),
        (0x4cd528, "s6", 0x4cd8bc, 0x3d4ccccd),
        (0x4cd550, "s4", 0x4cd8c0, 0x3fe66666),
        (0x4cd558, "s4", 0x4cd8c4, 0x3e4ccccd),
        (0x4cd560, "s6", 0x4cd8c8, 0x3c23d70a),
        (0x4cd564, "s8", 0x4cd8cc, 0x42480000),
        (0x4cd5a4, "s6", 0x4cd8d0, 0x3dcccccd),
        (0x4cd5ae, "s6", 0x4cd8d4, 0x3c23d700),
        (0x4cd5d2, "s4", 0x4cd938, 0x3f7d70a4),
    ):
        i = ins(site)
        check(i.mnemonic == "vldr" and i.reg_name(i.operands[0].reg) == reg, f"load {site:#x}")
        m = i.operands[1].mem
        check(m.base == ARM_REG_PC and ((site + 4) & ~3) + m.disp == va, f"literal {site:#x}")
        check(unpack_from("<I", data, off(va))[0] == bits, f"word at {va:#x}")
        values[va] = unpack_from("<f", data, off(va))[0]

    check(values[0x4cd6d0] / 4 == 2**-48 and values[0x4cd6d0] * 16 == 2**-42, "power scales")
    check_cases(values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print("Verified wind metric: power gates, EMA, 14 binary32 literals and two diagnostics.")


if __name__ == "__main__":
    main()
