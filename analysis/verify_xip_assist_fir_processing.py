#!/usr/bin/env python3
"""Verify ANC Assist FIR lane handling, tap group order and retained history."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UP, UP_FILE = 0x0C018000, 0x0035C000, 0x019B88

OPS = """
0c0f6548 lsrs r4, r4, #2
0c0f6550 ldr r2, [r2]
0c0f6554 udiv r4, r4, r2
0c0f656c umull r3, r5, r5, r4
0c0f6570 ldr.w r2, [r8]
0c0f6574 lsrs r5, r5, #6
0c0f6576 cmp.w r2, #0x3e80
0c0f657a beq #0xc0f65b0
0c0f657c cmp.w r2, #0x7d00
0c0f6580 bne.w #0xc0f66e4
0c0f6588 ldr.w r3, [sl]
0c0f658e bne #0xc0f6650
0c0f6590 mov r2, r4
0c0f6592 mov.w r1, #0x2d0
0c0f6598 bl #0xc0f6834
0c0f659c ldr.w r3, [r8]
0c0f65a4 smull r1, r3, r1, r3
0c0f65a8 rsb r3, r2, r3, asr #10
0c0f65ac udiv r5, r5, r3
0c0f65ca mov.w r8, #0x78
0c0f6838 mov r4, r0
0c0f683a mov r8, r2
0c0f683e lsls r6, r1, #2
0c0f6840 add.w r7, r5, #0x14
0c0f6844 ldr r0, [r5], #4
0c0f6848 cbz r0, #0xc0f6854
0c0f684a mov r3, r4
0c0f684c mov r1, r4
0c0f684e mov r2, r8
0c0f6850 bl #0xc0de1a8
0c0f6854 cmp r5, r7
0c0f6856 add r4, r6
0c0f6858 bne #0xc0f6844
0c0f685a movs r0, #0
0c0de1ac mov r5, r3
0c0de1ae ldr r3, [r0, #4]
0c0de1b2 str r1, [sp, #4]
0c0de1b4 sdiv r1, r2, r3
0c0de1b8 mls r1, r3, r1, r2
0c0de1bc cmp r1, #0
0c0de1be bne #0xc0de268
0c0de1d4 ldr r2, [sp, #4]
0c0de1d6 add.w r7, r4, #0x10
0c0de1da add.w sb, r2, sl, lsl #2
0c0de1e2 mov r1, sb
0c0de1e8 ldr r0, [r1], #4
0c0de1f0 str r0, [r3]
0c0de1f2 ldr r3, [r4, #4]
0c0de1f8 bgt #0xc0de1e6
0c0de1fc ldrb r2, [r2]
0c0de1fe cbnz r2, #0xc0de242
0c0de200 ldrd r1, r2, [r4, #0x34]
0c0de204 ldr r0, [r7]
0c0de206 bl #0xc1b5fa0
0c0de20a ldr r1, [r4, #0x3c]
0c0de212 add.w r0, r6, r8
0c0de216 ldr r3, [r4, #8]
0c0de21a mla r3, r3, r2, r0
0c0de222 ldr r1, [r1]
0c0de224 add.w r3, r5, r3, lsl #2
0c0de228 str r1, [r3]
0c0de238 add.w r7, r7, #4
0c0de250 mla sl, r3, r2, sl
0c0de256 mla r8, r1, r2, r8
0c0de25a blo #0xc0de1ce
0c0de25c movs r0, #0
0c1b5fa4 mov ip, r0
0c1b5fa8 bx ip
0035d7a8 ldrb r5, [r0]
0035d7ac udiv r7, r3, r5
0035d7b0 ldrh r3, [r0, #2]
0035d7b2 ldr r4, [r0, #8]
0035d7b4 ldr r6, [r0, #4]
0035d7c0 subs r3, #1
0035d7c2 add.w fp, r4, r3, lsl #2
0035d7c6 lsrs r3, r7, #2
0035d7f8 lsls r5, r5, #2
0035d800 ldr r6, [r2], #4
0035d806 str r6, [r0], #4
0035d80a bne #0x35d800
0035d816 add.w r1, r1, r5, lsl #2
0035d822 add.w r7, r4, lr, lsl #3
0035d826 add.w ip, r4, lr, lsl #2
0035d82a add.w fp, fp, r5, lsl #2
0035d82e add.w lr, r7, lr, lsl #2
0035d856 vldr s15, [r3, #-0xc]
0035d85a vldr s12, [r6, #-0xc]
0035d86a vldr s9, [r3, #-0x10]
0035d86e vldr s22, [r6, #-0x10]
0035d87e vmul.f32 s12, s15, s12
0035d88e vldr s10, [r3, #-8]
0035d892 vldr s18, [r6, #-8]
0035d8a2 vfma.f32 s12, s9, s22
0035d8b2 vldr s11, [r3, #-4]
0035d8b6 vldr s1, [r6, #-4]
0035d8c6 vfma.f32 s12, s10, s18
0035d8d6 vfma.f32 s12, s11, s1
0035d8ea vadd.f32 s5, s5, s12
0035d944 ldr r3, [sp, #8]
0035d946 vstr s5, [sb, #-0x10]
0035d94a add r3, lr
0035d94c mov r4, r3
0035d950 vstr s6, [sb, #-0xc]
0035d956 vstr s7, [sb, #-8]
0035d95a vstr s8, [sb, #-4]
0035d978 ands r7, r3, #3
0035d982 add.w r7, r3, r7, lsl #2
0035d9b2 ldrb.w r6, [lr]
0035d9bc vldmia r2!, {s15}
0035d9c2 vstmia r0!, {s15}
0035d9ce add.w r1, r1, r6, lsl #2
0035d9d2 add.w fp, fp, r6, lsl #2
0035d9e0 vldr s15, [r3, #-0xc]
0035d9e4 vldr s7, [r2, #-0xc]
0035d9e8 vldr s8, [r3, #-0x10]
0035d9ec vldr s9, [r2, #-0x10]
0035d9f0 vmul.f32 s15, s15, s7
0035d9f4 vldr s10, [r3, #-8]
0035d9f8 vldr s11, [r2, #-8]
0035d9fc vfma.f32 s15, s8, s9
0035da00 vldr s12, [r3, #-4]
0035da04 vldr s13, [r2, #-4]
0035da08 vfma.f32 s15, s10, s11
0035da0c vfma.f32 s15, s12, s13
0035da14 vadd.f32 s14, s14, s15
0035da3c vstmia sl!, {s14}
0035da42 add.w r4, r4, r3, lsl #2
0035da48 ldr r3, [sp, #0x24]
0035da4a subs r5, r3, #1
0035da4e lsrs r7, r5, #2
0035da50 ldr r6, [r3, #8]
0035da56 add.w r2, r4, #0x10
0035da5a add.w r3, r6, #0x10
0035da5e ldr r0, [r2, #-0x10]
0035da64 str r0, [r3, #-0x10]
0035da7e ldr r0, [r2, #-0x14]
0035da82 str r0, [r3, #-0x14]
0035da88 add.w r4, r4, r7, lsl #4
0035da8c add.w r6, r6, r7, lsl #4
0035da90 ands r5, r5, #3
0035da96 ldr r3, [r4]
0035da9a str r3, [r6]
"""


def need(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def verify(data: bytes) -> None:
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        return addr - XIP if addr >= XIP else UP_FILE + addr - UP

    for line in OPS.strip().splitlines():
        raw_addr, mnemonic, operands = line.split(maxsplit=2)
        addr = int(raw_addr, 16)
        p = off(addr)
        ins = next(md.disasm(data[p:p + 4], addr, count=1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for src, dst, register, value in (
        (0x0C0F654A, 0x0C0F66FC, "r2", 0x200CA840),
        (0x0C0F655A, 0x0C0F6700, "r5", 0x88888889),
        (0x0C0F6596, 0x0C0F6704, "r0", 0x200E3890),
        (0x0C0F65A0, 0x0C0F6708, "r1", 0x10624DD3),
        (0x0C0F6562, 0x0C0F671C, "r8", 0x200CA858),
        (0x0C0F6584, 0x0C0F6720, "sl", 0x200CA848),
        (0x0C0F683C, 0x0C0F6860, "r5", 0x200F0F1C),
        (0x0C1B5FA2, 0x0C1B5FAC, "r0", 0x0035D7A1),
    ):
        p = off(src)
        ins = next(md.disasm(data[p:p + 4], src, count=1), None)
        if ins is None or ins.mnemonic not in ("ldr", "ldr.w"):
            raise ValueError(f"Evidence mismatch: load at {src:#x}")
        reg, mem = ins.operands
        need(ins.reg_name(reg.reg) == register and mem.type == ARM_OP_MEM and
             mem.mem.base == ARM_REG_PC and ((src + 4) & ~3) + mem.mem.disp == dst,
             f"literal xref at {src:#x}")
        need(unpack_from("<I", data, off(dst))[0] == value, f"literal at {dst:#x}")

    for n in (0, 119, 120, 239, 240, 720, (1 << 32) - 1):
        need(n * 0x88888889 >> 38 == n // 120, f"frame count at {n}")
    need(32000 * 0x10624DD3 >> 42 == 2, "32,000 branch frame divisor")

    for n, factor, taps in ((120, 2, 32), (120, 3, 48), (120, 6, 96), (42, 3, 48)):
        count = n // factor
        state = list(range(1 - taps, 0)) + list(range(n))
        windows = [state[j * factor:j * factor + taps] for j in range(count)]
        need(all(w[-1] == j * factor for j, w in enumerate(windows)), "window endpoints")
        need(state[n:n + taps - 1] == state[-(taps - 1):], "retained state suffix")

    # The first product is rounded; the following product is fused into it.
    def f32(x: Fraction) -> Fraction:
        return Fraction.from_float(unpack("<f", pack("<f", float(x)))[0])

    delta = Fraction(1, 1 << 23)
    coeff0, value0 = 1 + delta, 1 - delta
    need(f32(Fraction(-1) + coeff0 * value0) == -delta**2, "observed tap order")
    need(f32(f32(coeff0 * value0) - 1) == 0, "reordered product gives zero")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("OK: five ANC Assist FIR slots, 4-tap rounding, retained history, 32 literal bytes")


if __name__ == "__main__":
    main()
