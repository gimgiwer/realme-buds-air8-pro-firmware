#!/usr/bin/env python3
"""Verify nominal CP0 RESHAPE and VMUL addressing, conversion and arithmetic."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
FLASH, CP = 0x2C018000, 0x00200B80
SPANS = ((0x02625C, 0x026260), (0x026364, 0x026370), (0x02679C, 0x0267AC))

OPS = """
20912e str r3, [r1, #0x44]
209132 bx lr
20913a ldrh r3, [r0, #0x12]
20913c ldr r4, [r0, #0x18]
20913e ldr r5, [r0, #0x20]
209140 ldr r6, [r4]
209142 ldrh r1, [r5, #2]
209144 ldrh r2, [r5, #4]
209146 ldrh.w lr, [r6, #0xc]
20914c add.w r3, r3, r3, lsl #2
209150 mul r2, r1, r2
209158 ldr.w r1, [r4, r3, lsl #2]
20915e ldrh.w ip, [r1, #0xc]
209168 beq #0x2091c6
209170 ldr r5, [r1, #4]
209172 ldrd r1, r4, [r4, #4]
209176 add r4, r1
20917a add.w r0, r1, r4, lsl #1
20917e ldrd r1, r3, [r3, #4]
209182 cmp.w ip, #0x200
209186 add r3, r1
209188 beq #0x2091b8
20918a ldrsh.w r4, [r6, #0x10]
20918e lsr.w r1, ip, #8
209192 rsb.w r4, r4, #0xf
209196 mla r1, r3, r1, r5
2091aa vdiv.f32 s0, s15, s0
2091ae bl #0x201c60
2091ba lsls r2, r2, #1
2091bc add.w r0, r5, r3, lsl #1
2091c0 bl #0x2b3014
2091d0 ldrd r4, r3, [r3, #4]
2091d8 add.w r7, r7, r1, lsl #2
2091dc add r4, r3
2091de beq #0x2091f2
2091e4 lsls r2, r2, #2
2091e8 mla r0, r4, ip, r0
2091ec bl #0x2b3014
2091f2 ldrsh.w r1, [r6, #0x10]
2091f6 str r2, [sp, #4]
2091f8 rsb.w r1, r1, #0xf
2091fe lsls r3, r1
209204 add.w r4, r0, r4, lsl #1
209208 mov r1, r4
20920a mov r0, r7
20920c vcvt.f32.s32 s0, s0
209210 bl #0x201b44
209214 ldrh r3, [r5, #2]
209216 ldr r2, [sp, #4]
20921c mov r1, r4
20921e vcvt.f32.u32 s0, s0
209222 mov r0, r7
209224 bl #0x201b44
209232 bl #0x2b2a70
209238 b #0x2091b4
209464 ldrh r3, [r0, #0x12]
209466 ldr r2, [r0, #0x18]
209468 subs r3, #1
20946a add.w r3, r3, r3, lsl #2
209474 ldr.w r0, [r2, r3, lsl #2]
209478 ldr r5, [r2]
209480 ldrh r1, [r0, #0xc]
209484 lsrs r1, r1, #8
209486 mla sb, r1, r3, r0
20948a ldr r3, [r4, #0x20]
20948c ldrh r6, [r3]
20948e ldrh r3, [r5, #0xc]
209494 beq.w #0x209632
20949e beq.w #0x2095f8
2094a8 bl #0x2b2a70
2094ac ldrh r1, [r4, #0x12]
2094b2 subs r1, #1
2094b6 bls #0x20958e
2094b8 lsl.w r8, r6, #2
2094bc movs r5, #1
2094c8 bl #0x2b2a70
2094cc ldr r2, [r4, #0x24]
2094ce ldr r1, [r4, #0x28]
2094d0 mov r3, r6
2094d2 mov r0, r2
2094d4 bl #0x20269c
2094e0 adds r5, #1
2094e2 cmp r1, r5
2094e4 bls #0x20958e
2094e6 add.w r2, r5, r5, lsl #2
2094ea add.w r3, ip, r2, lsl #2
2094ee ldr.w r0, [ip, r2, lsl #2]
2094f2 ldrh.w lr, [r3, #0xc]
2094f6 ldrh r2, [r0, #0xc]
2094f8 cmp.w lr, #1
2094fc beq #0x209550
209502 beq #0x20951e
20950e ldr r0, [r4, #0x28]
209512 add.w r1, r1, r3, lsl #2
209518 bl #0x2b3014
20951e ldrsh.w r1, [r0, #0x10]
20953e vdiv.f32 s0, s0, s15
209542 ldr r1, [r4, #0x28]
209544 add.w r0, r0, r3, lsl #1
20954a bl #0x201c60
209550 cmp.w r2, #0x200
209554 beq #0x2095c2
20956a vldr s14, [r3]
209572 ldr r3, [r4, #0x24]
209574 add.w r2, r8, r3
209578 vldr s15, [r3]
20957c vmul.f32 s15, s15, s14
209580 vstmia r3!, {s15}
209586 bne #0x209578
2095b0 bl #0x2b2a70
2095b4 ldrh r1, [r4, #0x12]
2095c2 ldrsh.w r2, [r0, #0x10]
2095cc lsl.w lr, lr, r2
2095dc vdiv.f32 s13, s14, s15
2095e6 ldrsh.w r3, [r0, r3, lsl #1]
2095ee vcvt.f32.s32 s14, s14
2095f2 vmul.f32 s14, s14, s13
2095fe ldr r0, [r4, #0x24]
209608 bl #0x2b3014
20960e ldrsh.w r2, [r2, #0x10]
209614 rsb.w r2, r2, #0xf
209622 vcvt.f32.s32 s0, s0
209628 bl #0x201b44
209632 ldrsh.w r1, [r5, #0x10]
209652 vdiv.f32 s0, s0, s15
209656 ldr r1, [r4, #0x24]
20965e bl #0x201c60
209664 ldr r1, [r4, #0x24]
209666 lsls r2, r6, #2
20966a bl #0x2b3014
209670 pop.w {r3, r4, r5, r6, r7, r8, sb, pc}
20968a ldrh r5, [r2]
209694 str r3, [r1, #0x44]
2096a6 lsls r5, r5, #2
2096ac movs r2, #0x10
2096b2 bl #0x20e280
2096b6 movs r2, #0x10
2096b8 str r0, [r4, #0x24]
2096be bl #0x20e280
2096c4 str r0, [r4, #0x28]
2096c6 ldrh r3, [r3, #0xc]
2096c8 cmp r3, #1
2096ca beq #0x2096d2
2096d4 bl #0x2b2a70
2096d8 movs r0, #0
2096dc pop {r4, r5, pc}
20272a vmul.f32 s15, s15, s14
20272e vstmia r2!, {s15}
201c30 vmul.f32 s15, s0, s15
201c48 vcvt.s32.f32 s15, s15
201c50 ssat r3, #0x10, r3
201c54 strh r3, [r1], #2
"""


def need(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def rn(x: Fraction | int) -> Fraction:
    """Round finite rationals to binary32 with nearest/even rounding."""
    q = Fraction(x)
    if q == 0:
        return q
    a = abs(q)
    e = a.numerator.bit_length() - a.denominator.bit_length()
    if a < Fraction(2)**e:
        e -= 1
    ulp = Fraction(2)**max(-149, e - 23)
    n, rem = divmod(a, ulp)
    n += 2 * rem > ulp or (2 * rem == ulp and bool(n & 1))
    return (-1 if q < 0 else 1) * n * ulp


def pack16(x: Fraction | int, factor: int) -> int:
    scaled = rn(x * factor)
    biased = rn(scaled + Fraction(1 if scaled > 0 else -1, 2))
    return max(-32768, min(32767, int(biased)))


def fpword(word: int) -> Fraction:
    return Fraction(unpack("<f", pack("<I", word))[0])


def verify(data: bytes) -> None:
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", data, 0x1C1414)
    start, end = (directory[k] - FLASH for k in (26, 39))
    need((start, end) == (0x01DCA8, 0x02B3B8), "slot 0 text placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        return start + addr - CP

    for line in OPS.strip().splitlines():
        raw_addr, mnemonic, operands = line.split(maxsplit=2)
        addr = int(raw_addr, 16)
        p = off(addr)
        ins = next(md.disasm(data[p:p + 4], addr, count=1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for src, dst, register, value in (
        (0x0020912C, 0x00209134, "r3", 0x00209139),
        (0x0020922C, 0x0020923C, "r1", 0x2C21F3F8),
        (0x0020922E, 0x00209240, "r0", 0x2C1BA8B8),
        (0x00209236, 0x00209244, "r0", 0x80000010),
        (0x002094A4, 0x00209674, "r1", 0x2C21F42C),
        (0x002094A6, 0x00209678, "r0", 0x2C1BA928),
        (0x002094C6, 0x0020967C, "r0", 0x2C1BA94C),
        (0x002095B6, 0x00209680, "s14", 0),
        (0x00209688, 0x002096E0, "r3", 0x00209461),
        (0x002096D2, 0x002096E4, "r0", 0x2C1BA96C),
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

    stock = unpack_from("<4I", data, 0x24252C)
    for p, pointer, kind in ((0x207408, 0x0020912D, 0x0105), (0x207438, 0x00209685, 0x010A)):
        need(FLASH + p in stock, f"stock registered descriptor {p:#x}")
        need(unpack_from("<2I", data, p) == (kind, pointer), f"descriptor id/constructor {p:#x}")
    need(sum(b - a for a, b in SPANS) == 32, "typed-byte count")

    shape1 = 3
    x = Fraction(1, 4), Fraction(-1, 2), Fraction(3, 2)
    need(tuple(pack16(v, 4) for v in x) == (1, -2, 6), "RESHAPE first output pass")
    need(tuple(pack16(v, shape1) for v in x) == (1, -2, 5), "RESHAPE final output pass")

    acc = [rn(Fraction(v, 2)) for v in (3, -4)]
    acc = [rn(v * Fraction(-3, 2)) for v in acc]
    acc = [rn(a * b) for a, b in zip(acc, (Fraction(2), Fraction(1, 2)), strict=True)]
    need(tuple(acc) == (Fraction(-9, 2), Fraction(3, 2)), "VMUL vector and scalar path")
    need(tuple(pack16(v, 1) for v in acc) == (-5, 2), "VMUL signed ties")
    a, b, c = map(fpword, (0x3F800001, 0x3F800001, 0x3FC00001))
    need(rn(rn(a * b) * c) == fpword(0x3FC00004), "observed multiplication order")
    need(rn(a * rn(b * c)) == fpword(0x3FC00005), "regrouped multiplication differs")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("OK: RESHAPE dual pack, VMUL broadcasting/rounding and 32 data bytes")


if __name__ == "__main__":
    main()
