#!/usr/bin/env python3
"""Verify the sensor lane power-ratio calculation and classifier in 1.1.0.90."""

import argparse
from hashlib import sha256
from pathlib import Path
from struct import error, pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
ISA, FILE = 0x004C0000, 0x1E780C
S5_RAM, S5_FILE = 0x202E0140, 0x1FA36C
DATA = (
    (0x1F45CC, 0x1F45E8),
    (0x1F45E8, 0x1F4619),
    (0x1F461C, 0x1F464D),
    (0x1F4650, 0x1F4658),
    (0x1FAD6A, 0x1FADB4),
)
VALUES = (
    (0x004CCDC0, 0x3C23D70A),
    (0x004CCDC4, 0x34000000),
    (0x004CCDC8, 0x3EB444F9),
    (0x004CCDCC, 0xBFBFBF75),
    (0x004CCDD0, 0xBFDCE9A3),
    (0x004CCDD4, 0xC2F87377),
    (0x004CCDD8, 0x4040A8C2),
    (0x004CCE44, 0x3F666666),
    (0x004CCE48, 0x3DCCCCCD),
)
OPS = """
4c93bc add.w r1, r4, r4, lsl #1
4c93c2 add.w r2, fp, r1
4c93c6 ldr r1, [r2, #0x68]
4c93c8 ldr r2, [r2, #0x74]
4c93ca bl #0x4ccac4
4ccac8 mov r5, r0
4ccaca ldr r3, [r5, #0x1c]!
4ccace mov r4, r0
4ccad0 ldr r0, [r5, #-0x14]
4ccad4 cmp r3, r0
4ccad6 bhs #0x4ccbc8
4ccad8 adds r3, #1
4ccada str r3, [r4, #0x1c]
4ccae8 vadd.f32 s0, s2, s0
4ccaf0 vadd.f32 s0, s4, s0
4ccaf8 vadd.f32 s0, s2, s0
4ccb00 vadd.f32 s0, s4, s0
4ccb08 vadd.f32 s0, s2, s0
4ccb10 vadd.f32 s0, s4, s0
4ccb18 vadd.f32 s0, s2, s0
4ccb24 vadd.f32 s0, s2, s0
4ccb28 vldr s2, [r4, #0x20]
4ccb2c vadd.f32 s0, s4, s0
4ccb34 vmul.f32 s0, s0, s6
4ccb38 vmul.f32 s2, s2, s4
4ccb3c vadd.f32 s0, s2, s0
4ccb40 vstr s0, [r4, #0x20]
4ccb50 vadd.f32 s2, s8, s2
4ccb58 vadd.f32 s2, s10, s2
4ccb60 vadd.f32 s2, s8, s2
4ccb68 vadd.f32 s2, s10, s2
4ccb70 vadd.f32 s2, s8, s2
4ccb78 vadd.f32 s2, s10, s2
4ccb80 vadd.f32 s2, s8, s2
4ccb88 vadd.f32 s2, s8, s2
4ccb8c vldr s8, [r4, #0x24]
4ccb90 vadd.f32 s2, s10, s2
4ccb94 vmul.f32 s4, s8, s4
4ccb98 vmul.f32 s2, s2, s6
4ccb9c vadd.f32 s2, s4, s2
4ccba0 vmov s4, r0
4ccba4 vstr s2, [r4, #0x24]
4ccba8 vcvt.f32.u32 s4, s4
4ccbac vmul.f32 s4, s2, s4
4ccbb0 vdiv.f32 s0, s0, s4
4ccbb4 vldr s4, [r4, #0x28]
4ccbb8 vadd.f32 s0, s0, s4
4ccbbc vstr s0, [r4, #0x28]
4ccbc0 ldrb.w r0, [r4, #0x59]
4ccbc6 pop {r4, r5, r6, pc}
4ccbc8 ldr r0, [r4, #4]
4ccbca movw r6, #0xffff
4ccbce cmp r0, #0
4ccbd0 movt r6, #0x7f
4ccbd4 beq #0x4ccc60
4ccbe2 vdiv.f32 s4, s0, s2
4ccbee movw r1, #0xb3e
4ccbf2 vmul.f32 s0, s0, s12
4ccbf6 vmul.f32 s2, s2, s12
4ccbfa vcvt.s32.f32 s0, s0
4ccbfe vcvt.s32.f32 s2, s2
4ccc0a movt r1, #0x202e
4ccc5c bl #0x543574
4ccc60 ldr r0, [r4, #0x28]
4ccc66 and.w r1, r0, r6
4ccc6a add.w r1, r1, #0x3f000000
4ccc6e vmov s0, r1
4ccc76 vadd.f32 s2, s0, s2
4ccc7e vdiv.f32 s2, s4, s2
4ccc82 vmov s4, r0
4ccc8a vcvt.f32.u32 s4, s4
4ccc8e vmul.f32 s4, s4, s6
4ccc96 vadd.f32 s4, s4, s8
4ccc9a vmul.f32 s0, s0, s6
4ccc9e vadd.f32 s0, s4, s0
4ccca2 vadd.f32 s0, s0, s2
4cccaa vmul.f32 s0, s0, s2
4cccae vmov.f32 s2, #2.500000e+01
4cccb2 vcmp.f32 s0, s2
4cccb6 vstr s0, [r4, #0x28]
4cccba vmrs apsr_nzcv, fpscr
4cccbe ble #0x4cccf0
4cccc0 mov r0, r4
4cccc2 ldr r1, [r0, #0x38]!
4cccc6 adds r1, #1
4cccc8 ldr r2, [r0, #-0x2c]
4ccccc cmp r1, r2
4cccce mov.w r2, #0
4cccd2 strd r1, r2, [r0]
4cccd6 strd r2, r2, [r0, #8]
4cccda bls #0x4ccd82
4cccdc ldr r1, [r4, #0x48]
4cccde cmp r1, #0
4ccce0 bne #0x4ccd82
4ccce2 movw r1, #0xb88
4ccce6 movt r1, #0x202e
4cccea movs r2, #1
4cccec b #0x4ccd72
4cccf0 vmov.f32 s2, #2.000000e+01
4cccf4 vcmp.f32 s0, s2
4cccf8 vmrs apsr_nzcv, fpscr
4cccfc ble #0x4ccd28
4cccfe ldr r1, [r4, #0x3c]
4ccd00 ldr r2, [r4, #0xc]
4ccd02 adds r1, #1
4ccd04 movs r0, #0
4ccd06 cmp r1, r2
4ccd08 str r0, [r4, #0x38]
4ccd0a strd r1, r0, [r4, #0x3c]
4ccd0e str r0, [r4, #0x44]
4ccd10 bls #0x4ccd82
4ccd12 ldr r0, [r4, #0x4c]
4ccd14 cbnz r0, #0x4ccd82
4ccd16 movw r1, #0xbb5
4ccd1a add.w r0, r4, #0x3c
4ccd1e movt r1, #0x202e
4ccd22 movs r2, #2
4ccd24 b #0x4ccd72
4ccd28 vmov.f32 s2, #1.500000e+01
4ccd2c movs r0, #0
4ccd2e vcmp.f32 s0, s2
4ccd32 str r0, [r4, #0x38]
4ccd34 vmrs apsr_nzcv, fpscr
4ccd38 str r0, [r4, #0x3c]
4ccd3a ble #0x4ccd58
4ccd3c ldr r1, [r4, #0x40]
4ccd3e ldr r2, [r4, #0xc]
4ccd40 adds r1, #1
4ccd42 cmp r1, r2
4ccd44 str r1, [r4, #0x40]
4ccd46 str r0, [r4, #0x44]
4ccd48 bls #0x4ccd82
4ccd4a ldr r0, [r4, #0x50]
4ccd4c cbnz r0, #0x4ccd82
4ccd4e add.w r0, r4, #0x40
4ccd52 adr r1, #0xbc
4ccd54 movs r2, #3
4ccd56 b #0x4ccd72
4ccd58 str r0, [r4, #0x40]
4ccd5a ldr r0, [r4, #0x44]
4ccd5c ldr r1, [r4, #0xc]
4ccd5e adds r0, #1
4ccd60 cmp r0, r1
4ccd62 str r0, [r4, #0x44]
4ccd64 bls #0x4ccd82
4ccd66 ldr r0, [r4, #0x54]
4ccd68 cbnz r0, #0x4ccd82
4ccd6a add.w r0, r4, #0x44
4ccd6e adr r1, #0x6c
4ccd70 movs r2, #4
4ccd72 movs r3, #0
4ccd74 str r3, [r0]
4ccd7a strb.w r2, [r4, #0x59]
4ccdac movs r0, #0
4ccdae strd r0, r0, [r5]
4ccdb2 strd r0, r0, [r5, #8]
4ccdb6 ldrb.w r0, [r4, #0x59]
4ccdbc pop {r4, r5, r6, pc}
"""


def require(ok, label):
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def bits(x):
    return unpack("<I", pack("<f", x))[0]


def f32_word(word):
    return unpack("<f", pack("<I", word))[0]


def rn(x):
    return f32_word(bits(x))


def synthetic(v):
    def score(q):
        u = bits(q)
        m = f32_word((u & 0x007FFFFF) + 0x3F000000)
        t = rn(rn(rn(u) * v[0x004CCDC4]) + v[0x004CCDD4])
        t = rn(t + rn(m * v[0x004CCDCC]))
        term = rn(v[0x004CCDD0] / rn(m + v[0x004CCDC8]))
        return rn(rn(t + term) * v[0x004CCDD8])

    def batch(powers):
        a = b = q = 0
        for x, y in powers:
            sx = sy = 0
            for _ in range(10):
                sx, sy = rn(sx + x), rn(sy + y)
            a = rn(rn(a * v[0x004CCE44]) + rn(sx * v[0x004CCE48]))
            b = rn(rn(b * v[0x004CCE44]) + rn(sy * v[0x004CCE48]))
            q = rn(q + rn(a / rn(b * rn(len(powers)))))
        return score(q)

    def band(s):
        return 0 if s > 25 else 1 if s > 20 else 2 if s > 15 else 3

    for powers, expected, code in (
        ([(1, 1)]*2, 0xB6F0D2F2, 4),
        ([(50, 1)]*2, 0x4187EAAD, 3),
        ([(200, 1)]*2, 0x41B814DE, 2),
        ([(1000, 1)]*2, 0x41EFFF96, 1),
        ([(100, 1), (1, 1)], 0x419582BD, 3),
    ):
        result = batch(powers)
        require(bits(result) == expected and band(result)+1 == code, f"synthetic batch {powers}")

    require([band(s)+1 for s in (15, 20, 25)] == [4, 3, 2], "strict score boundaries")
    for threshold, inhibited, old, output, kept in (
        (5, 0, 4, 4, 5),
        (5, 0, 5, 2, 0),
        (5, 1, 5, 4, 6),
    ):
        streak = old+1
        replace = streak > threshold and inhibited == 0
        require((2 if replace else 4, 0 if replace else streak) == (output, kept),
                "strict streak boundary and independent inhibit")


def verify(data):
    require(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr):
        if ISA <= addr < ISA + 0x1FA36C - FILE:
            return FILE + addr - ISA
        if S5_RAM <= addr < S5_RAM + 0x1FBEF8 - S5_FILE:
            return S5_FILE + addr - S5_RAM
        raise ValueError(f"Unmapped witness {addr:#x}")

    def ins(pc):
        p = off(pc)
        i = next(md.disasm(data[p:p+4], pc, count=1), None)
        require(i is not None, f"instruction {pc:#x}")
        return i

    for line in OPS.strip().splitlines():
        raw, expected = line.split(maxsplit=1)
        pc = int(raw, 16)
        i = ins(pc)
        require(f"{i.mnemonic} {i.op_str}" == expected, f"{pc:#x}: {expected}")

    # The VFP loads are scheduled out of order, but the additions are in bin order.
    lanes = ((0x4CCADC, 0x4CCB34, "r1"), (0x4CCB44, 0x4CCB94, "r2"))
    for first, last, name in lanes:
        p = off(first)
        base = md.reg_name(ins(first).operands[1].mem.base)
        require(base == name, f"array source at {first:#x}")
        loaded = [
            i.operands[1].mem.disp
            for i in md.disasm(data[p:off(last)], first)
            if i.mnemonic == "vldr" and i.operands[1].type == ARM_OP_MEM
            and i.reg_name(i.operands[1].mem.base) == base
        ]
        require(loaded == [4, 8, 12, 16, 20, 24, 28, 32, 40, 36], f"ten power bins at {first:#x}")

    v = {}
    for addr, expected in VALUES:
        word = unpack_from("<I", data, off(addr))[0]
        require(word == expected, f"word at {addr:#x}")
        v[addr] = f32_word(word)
    for site, reg, addr in (
        (0x4CCB20, "s6", 0x4CCE48), (0x4CCB30, "s4", 0x4CCE44),
        (0x4CCBEA, "s12", 0x4CCDC0), (0x4CCC62, "s2", 0x4CCDC8),
        (0x4CCC72, "s4", 0x4CCDD0), (0x4CCC7A, "s6", 0x4CCDC4),
        (0x4CCC86, "s8", 0x4CCDD4), (0x4CCC92, "s6", 0x4CCDCC),
        (0x4CCCA6, "s2", 0x4CCDD8),
    ):
        i = ins(site)
        op = i.operands[1]
        require(i.mnemonic == "vldr" and i.reg_name(i.operands[0].reg) == reg
                and op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
                and ((site+4)&~3) + op.mem.disp == addr, f"literal load at {site:#x}")

    for addr, text in (
        (0x4CCDDC, b"fir_anc_open_again_flag333------leak_strong-----\0"),
        (0x4CCE10, b"fir_anc_open_again_flag222------leak_normal-----\0"),
        (0x202E0B3E, b"[leak detection] ff_energy = %d, fb_energy =%d, , ff_energy/fb_energy =%d\0"),
        (0x202E0B88, b"fir_anc_open_again_flag111------no_leak-----\0"),
        (0x202E0BB5, b"fir_anc_open_again_flag111------leak_low-----\0"),
    ):
        p = off(addr)
        require(data[p:p+len(text)] == text, f"NUL-terminated diagnostic at {addr:#x}")
    previous_end = 0
    for first, last in DATA:
        require(previous_end <= first < last, "disjoint spans")
        previous_end = last
    require(sum(last-first for first,last in DATA) == 208, "typed-byte count")
    synthetic(v)
    print("OK: 10 bins per input, separate power recurrences, ratio bands/streaks; 5 spans / 208 bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    try:
        verify(parser.parse_args().unpacked.read_bytes())
    except (OSError, ValueError, error) as exc:
        parser.error(str(exc))
