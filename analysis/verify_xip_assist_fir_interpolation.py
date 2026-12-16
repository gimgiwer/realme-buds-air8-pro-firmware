#!/usr/bin/env python3
"""Verify local FIR interpolation phase, arithmetic order and input history."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, UP, UP_FILE = 0x0C018000, 0x0035C000, 0x019B88
MAIN_VIEWS = (
    (0x10, 0x20B0, XIP + 0x10),
    (0x20B0, 0xB5A8, 0x002B0200),
    (0xB5A8, 0x19B88, 0x002B9B20),
    (0x19B88, 0x1D0C8, UP),
    (0x5BC6C, 0x1C8E10, XIP + 0x5BC6C),
    (0x1FBF74, 0x23E104, XIP + 0x1FBF74),
)

OPS = """
0c0de1fa ldr r2, [r4, #0xc]
0c0de1fc ldrb r2, [r2]
0c0de1fe cbnz r2, #0xc0de242
0c0de242 ldr r0, [r7]
0c0de244 ldrd r1, r2, [r4, #0x34]
0c0de248 bl #0xc1b6370
0c1b6374 mov ip, r0
0c1b6378 bx ip
0c0f67c8 mov.w r8, #4
0c0f67ea mov.w r8, #3
0c0f67f2 mov r2, r8
0c0f67f8 bl #0xc0ddfc4
0c0f6800 mov.w r8, #1
0c0f6850 bl #0xc0de1a8
0035df48 ldrh r2, [r5, #2]
0035df4a ldr r0, [r0, #8]
0035df52 subs r3, #1
0035df54 add.w r4, r0, r3, lsl #2
0035df58 lsrs r3, r6, #2
0035df5a ldr.w fp, [r5, #4]
0035df62 str r2, [sp, #0x24]
0035df78 lsr.w r8, r2, #2
0035df7c add.w ip, r0, #0x1c
0035df8e ldr r3, [fp, #-0x10]
0035df94 str r3, [r2, #-0x10]
0035dfa8 ldr r3, [fp, #-0x4]
0035dfac str r3, [r2, #-0x4]
0035dfb0 ldrb.w sl, [r5]
0035dfbe mov r7, sl
0035dfc0 mov.w lr, #1
0035dfd2 sub.w r0, r7, lr
0035dfd6 vldr s10, [ip, #-0x1c]
0035dfda vldr s9, [ip, #-0x18]
0035dfde vldr s15, [ip, #-0x14]
0035dfe6 add.w r0, fp, r0, lsl #2
0035e002 lsls r1, r7, #2
0035e004 vldr s6, [r3]
0035e00a vldr s4, [r3]
0035e010 vldr s7, [r2, #-0x10]
0035e014 vldr s5, [r3]
0035e018 vmov.f32 s17, s10
0035e01c vldr s10, [r2, #-0xc]
0035e020 vmov.f32 s16, s9
0035e024 vmul.f32 s11, s5, s15
0035e028 vmul.f32 s14, s4, s10
0035e02c vmul.f32 s12, s7, s5
0035e030 vmul.f32 s13, s10, s5
0035e034 vldr s9, [r2, #-8]
0035e038 vfma.f32 s12, s4, s15
0035e03c vfma.f32 s14, s7, s6
0035e040 vfma.f32 s11, s4, s16
0035e044 vfma.f32 s13, s7, s4
0035e04a adds r2, #0x10
0035e04c vldr s8, [r3]
0035e050 vfma.f32 s13, s6, s15
0035e054 vfma.f32 s14, s5, s9
0035e058 vfma.f32 s11, s6, s17
0035e05c vfma.f32 s12, s6, s16
0035e060 vldr s15, [r2, #-0x14]
0035e064 vfma.f32 s11, s7, s8
0035e068 vfma.f32 s12, s10, s8
0035e06c vfma.f32 s13, s9, s8
0035e070 vfma.f32 s14, s8, s15
0035e076 vadd.f32 s0, s0, s11
0035e07a vadd.f32 s1, s1, s12
0035e07e vadd.f32 s2, s2, s13
0035e082 vadd.f32 s3, s3, s14
0035e086 add r3, r1
0035e088 bne #0x35e004
0035e0d2 vstr s0, [r6]
0035e0d8 cmp sl, lr
0035e0da add.w r3, r6, r3, lsl #2
0035e0de vstr s1, [r3]
0035e0e4 add.w r2, lr, #1
0035e0e8 add.w r3, r6, r3, lsl #3
0035e0ec vstr s2, [r3]
0035e0f2 add.w r3, r3, r3, lsl #1
0035e0f6 add.w r3, r6, r3, lsl #2
0035e0fa vstr s3, [r3]
0035e0fe add.w r6, r6, #4
0035e104 mov lr, r2
0035e108 b #0x35dfd2
0035e158 str r3, [sp, #4]
0035e184 add.w r3, r2, r3, lsl #4
0035e188 str r3, [sp, #0x1c]
0035e18c ands r3, r3, #3
0035e1c4 ldr r3, [r2], #4
0035e1cc str r3, [r2], #4
0035e1e6 mov.w lr, #1
0035e1f0 sub.w r0, ip, lr
0035e1f8 add.w r0, r3, r0, lsl #2
0035e208 lsl.w r4, ip, #2
0035e20c lsl.w r5, ip, #4
0035e210 add.w r2, r0, ip, lsl #3
0035e216 vldr s7, [r3, #-0xc]
0035e21a vldr s15, [r7]
0035e21e vldr s8, [r3, #-0x10]
0035e222 vldr s9, [r1]
0035e226 vmul.f32 s15, s15, s7
0035e22a vldr s10, [r3, #-8]
0035e22e vldr s11, [r2]
0035e232 vfma.f32 s15, s8, s9
0035e238 vldr s12, [r3, #-4]
0035e23c vldr s13, [r7]
0035e240 vfma.f32 s15, s10, s11
0035e244 vfma.f32 s15, s12, s13
0035e24c vadd.f32 s14, s14, s15
0035e286 cmp fp, lr
0035e288 vstmia r8!, {s14}
0035e28c add.w r3, lr, #1
0035e292 mov lr, r3
0035e29a b #0x35e1ee
0035e2c6 add.w r3, r3, fp, lsl #2
0035e2e4 add r3, r2
0035e2e6 str r3, [sp, #0x1c]
0035e2e8 ldr r3, [sp, #0x24]
0035e2ea ldr r5, [r5, #8]
0035e2ec subs r4, r3, #1
0035e2ee lsrs r6, r4, #2
0035e2f4 ldr r3, [sp, #0x1c]
0035e2f6 add.w r2, r3, #0x10
0035e2fa add.w r3, r5, #0x10
0035e2fe ldr r0, [r2, #-0x10]
0035e304 str r0, [r3, #-0x10]
0035e31e ldr r0, [r2, #-0x14]
0035e322 str r0, [r3, #-0x14]
0035e334 ands r4, r4, #3
0035e33e ldr r3, [r2]
0035e340 str r3, [r5]
0035e348 str r3, [r5, #4]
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
        (0x0C1B6372, 0x0C1B637C, "r0", 0x0035DF39),
        (0x0035DFE2, 0x0035E2C0, "s3", 0),
        (0x0035E1F4, 0x0035E2C0, "s14", 0),
    ):
        p = off(src)
        ins = next(md.disasm(data[p:p + 4], src, count=1), None)
        if ins is None or ins.mnemonic not in ("ldr", "vldr"):
            raise ValueError(f"Evidence mismatch: load at {src:#x}")
        reg, mem = ins.operands
        need(ins.reg_name(reg.reg) == register and mem.type == ARM_OP_MEM and
             mem.mem.base == ARM_REG_PC and ((src + 4) & ~3) + mem.mem.disp == dst,
             f"literal xref at {src:#x}")
        need(unpack_from("<I", data, off(dst))[0] == value, f"literal at {dst:#x}")
    need(off(0x0035E2C0) == 0x01BE48, "existing zero word")

    selector_table = unpack_from("<8I", data, 0x23EED0)
    for selector in (1, 3, 4):
        p = selector_table[selector] - 0x2C018000
        need(unpack_from("<I", data, p)[0] == 0, f"ANC Assist selector {selector} direction")
    for selector, phase_len in ((0, 16), (2, 16), (5, 16), (7, 24)):
        p = selector_table[selector] - 0x2C018000
        direction, factor, taps = unpack_from("<3I", data, p)
        need(direction == 1 and taps == factor * phase_len, f"interpolation descriptor {selector}")

    # Bounded wide direct branches only, not a census of indirect control flow.
    targets = {0x0C0DDFC4, 0x0C0DE1A8, 0x0C1B6370, 0x0035DF38}
    hits = set()
    for lo, hi, va in MAIN_VIEWS:
        for p in range(lo, hi - 3, 2):
            h, s = unpack_from("<HH", data, p)
            if h & 0xF800 != 0xF000 or s & 0xD000 not in (0x9000, 0xD000):
                continue
            sign = (h >> 10) & 1
            j1 = 1 ^ ((s >> 13) & 1) ^ sign
            j2 = 1 ^ ((s >> 11) & 1) ^ sign
            disp = (sign << 24) | (j1 << 23) | (j2 << 22) | ((h & 0x3FF) << 12) | ((s & 0x7FF) << 1)
            addr = va + p - lo
            dest = addr + 4 + disp - (sign << 25)
            if dest in targets:
                ins = next(md.disasm(data[p:p + 4], addr, count=1), None)
                if ins is not None and ins.mnemonic in ("bl", "b.w") and ins.operands[0].imm == dest:
                    hits.add((addr, dest))
    need(hits == {(0x0C0DE248, 0x0C1B6370), (0x0C0F67F8, 0x0C0DDFC4),
                  (0x0C0F6850, 0x0C0DE1A8)}, "bounded direct main call edges")

    coeff, window = (1, 2, 3, 4, 5, 6), (7, 11)
    need(tuple(sum(coeff[2 - q + 3 * k] * window[k] for k in range(2))
               for q in range(3)) == (87, 69, 51), "descending coefficient residues")
    for n, length in ((1, 16), (5, 16), (120, 24)):
        state = list(range(1 - length, 0)) + list(range(n))
        need(all(state[j + length - 1] == j for j in range(n)), "window last word")
        need(state[n:n + length - 1] == state[-(length - 1):], "retained input history")

    def f32(x: Fraction) -> Fraction:
        return Fraction.from_float(unpack("<f", pack("<f", float(x)))[0])

    delta = Fraction(1, 1 << 23)
    tap1 = (1 + delta) * (1 - delta)
    need(f32(Fraction(-1) + tap1) == -delta**2, "bulk first-three rounding")
    need(f32(f32(tap1) - 1) == 0, "bulk fourth and scalar-tail rounding")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("OK: FIR reverse residues, grouped rounding order, history and four veneer bytes")


if __name__ == "__main__":
    main()
