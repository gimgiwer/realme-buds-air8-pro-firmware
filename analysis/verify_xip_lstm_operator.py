#!/usr/bin/env python3
"""Verify the LSTM wrapper, scratch partition, gate math and in-place float state."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH, CP = 0x0C018000, 0x2C018000, 0x00200B80
SPANS = ((0x0F2704, 0x0F2718), (0x2073A8, 0x2073B5))

OPS = """
0c10a694 push {r4, r5, r6, lr}
0c10a696 ldr r3, [r1, #0x20]
0c10a69a ldrh r6, [r3, #2]
0c10a6a4 str r2, [r1, #0x44]
0c10a6a6 mov r5, r0
0c10a6b8 lsls r6, r6, #4
0c10a6be movs r2, #0x10
0c10a6c0 mov r1, r6
0c10a6c4 bl #0xc106ba0
0c10a6c8 movs r2, #0x10
0c10a6ca str r0, [r4, #0x24]
0c10a6cc mov r1, r6
0c10a6d0 bl #0xc106ba0
0c10a6d4 ldrh r3, [r4, #0x14]
0c10a6d6 str r0, [r4, #0x28]
0c10a6d8 cmp r3, #3
0c10a6da bne #0xc10a6f4
0c10a6dc ldr r0, [r5, #0x24]
0c10a6de cbnz r0, #0xc10a6e4
0c10a6e2 pop {r4, r5, r6, pc}
0c10a6ea bl #0xc1b54b0
0c10a6ee ldr r0, [r5, #0x24]
0c10a6f2 pop {r4, r5, r6, pc}
0c10a6fa bl #0xc1b54b0
0c10a700 b #0xc10a6e0
0c10a718 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0c10a71c ldrh r3, [r0, #0x12]
0c10a71e ldr r2, [r0, #0x18]
0c10a720 subs r3, #1
0c10a726 add.w r3, r3, r3, lsl #2
0c10a72c ldrd ip, r8, [lr, #0x1c]
0c10a730 ldr.w r1, [r2, r3, lsl #2]
0c10a734 ldr r0, [r2]
0c10a736 ldrsh.w r4, [r1, #0x10]
0c10a73a ldrsh.w r5, [r0, #0x10]
0c10a742 ldr r7, [r2, #0x14]
0c10a760 ldrh.w r4, [r8, #2]
0c10a772 ldrd r6, r5, [r2, #4]
0c10a77c ldrh.w sb, [r8, #4]
0c10a782 mla r0, r6, r5, r0
0c10a78a add.w r3, r2, r3, lsl #2
0c10a78e ldrd r5, r6, [lr, #0x24]
0c10a792 ldrd lr, r2, [r2, #0x18]
0c10a796 add r2, lr
0c10a798 ldrh.w lr, [r7, #0xc]
0c10a7a8 ldr r7, [r7, #4]
0c10a7b2 mla r2, lr, r2, r7
0c10a7b6 vdiv.f32 s16, s14, s15
0c10a7ba ldrd r7, r3, [r3, #4]
0c10a7be str r2, [sp, #0x24]
0c10a7c0 ldrh r2, [r1, #0xc]
0c10a7c4 ldr r7, [r1, #4]
0c10a7cc mla r7, r2, r3, r7
0c10a7d0 ldr.w r3, [ip, #0x24]
0c10a7d4 ldr.w r2, [ip, #0x44]
0c10a7f0 vdiv.f32 s0, s14, s0
0c10a7f4 mov r3, r6
0c10a7f6 bl #0xc1b5890
0c10a80e mul r4, r4, sb
0c10a812 vmov.f32 s0, s16
0c10a816 mov r3, r5
0c10a818 mov r2, r6
0c10a81a mov r0, r7
0c10a81c bl #0xc1b5890
0c10a820 add.w sl, r6, r4, lsl #3
0c10a824 mov r2, r4
0c10a826 mov r1, r6
0c10a828 mov r0, r5
0c10a82a bl #0xc1b5c30
0c10a82e add.w r8, r5, r4, lsl #2
0c10a832 add.w fp, r6, r4, lsl #2
0c10a836 mov r2, r4
0c10a838 mov r1, sl
0c10a83a add.w r0, r5, r4, lsl #3
0c10a83e bl #0xc1b61e0
0c10a842 lsl.w sb, r4, #1
0c10a846 mov r2, r4
0c10a848 mov r1, fp
0c10a84a mov r0, r8
0c10a84c bl #0xc1b5c30
0c10a850 add.w r0, sb, r4
0c10a854 add.w sb, r6, r0, lsl #2
0c10a858 mov r2, r4
0c10a85a add.w r0, r5, r0, lsl #2
0c10a85e mov r1, sb
0c10a860 bl #0xc1b5c30
0c10a864 mov r1, fp
0c10a866 ldr.w fp, [sp, #0x24]
0c10a86a mov r3, r4
0c10a86c mov r2, r8
0c10a86e mov r0, fp
0c10a870 bl #0xc1b6410
0c10a874 mov r3, r4
0c10a876 mov r2, r5
0c10a878 mov r1, sl
0c10a87a mov r0, r6
0c10a87c bl #0xc1b6410
0c10a880 mov r3, r4
0c10a882 mov r2, fp
0c10a884 mov r1, r5
0c10a886 mov r0, r8
0c10a888 bl #0xc1b5610
0c10a88c mov r2, r4
0c10a88e mov r1, r5
0c10a890 mov r0, fp
0c10a892 bl #0xc1b61e0
0c10a896 mov r3, r4
0c10a898 mov r2, r5
0c10a89a mov r1, sb
0c10a89c mov r0, r5
0c10a89e bl #0xc1b6410
0c10a8a2 ldr r3, [sp, #0x1c]
0c10a8a6 rsb.w r3, r3, #0xf
0c10a8aa lsl.w r3, r2, r3
0c10a8b2 mov r0, r5
0c10a8b4 vcvt.f32.s32 s0, s0
0c10a8b8 mov r2, r4
0c10a8ba mov r1, r7
0c10a8bc bl #0xc1b6550
0c10a8c0 movs r0, #0
0c10a8c8 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
00202a60 vmov.f32 s2, #1.000000e+01
00202a72 b.w #0x200b84
00202aac vmov.f32 s2, #6.000000e+00
00202abe b.w #0x200b84
00200ba4 mov r7, r0
00200ba6 mov r6, r1
00200bae mov sb, r0
00200bb0 mov r8, r1
00200c68 vstr s14, [r8, #-8]
00200cde vstr s15, [r6]
002026c8 vldr s15, [r3, #-0x10]
002026cc vldr s14, [ip, #-0x10]
002026d0 vmul.f32 s15, s15, s14
002026d6 vstr s15, [r0, #-0x10]
00202722 vldmia r0!, {s15}
00202726 vldmia r1!, {s14}
0020272a vmul.f32 s15, s15, s14
0020272e vstmia r2!, {s15}
0020268e vadd.f32 s15, s15, s14
00202692 vstmia r2!, {s15}
00201c30 vmul.f32 s15, s0, s15
00201c48 vcvt.s32.f32 s15, s15
00201c50 ssat r3, #0x10, r3
00201c54 strh r3, [r1], #2
"""


def need(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def rn(x: Fraction) -> Fraction:
    """Round a finite rational to binary32, with ties to even."""
    if x == 0:
        return x
    a = abs(x)
    e = a.numerator.bit_length() - a.denominator.bit_length()
    if a < Fraction(2)**e:
        e -= 1
    ulp = Fraction(2)**max(-149, e - 23)
    n, rem = divmod(a, ulp)
    n += 2 * rem > ulp or (2 * rem == ulp and bool(n & 1))
    return (-1 if x < 0 else 1) * n * ulp


def verify(data: bytes) -> None:
    need(sha256(data).hexdigest() == DIGEST, "unpacked image SHA-256")
    directory = unpack_from("<52I", data, 0x1C1414)
    start, end = (directory[k] - FLASH for k in (26, 39))
    need((start, end) == (0x01DCA8, 0x02B3B8), "slot 0 text placement")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def off(addr: int) -> int:
        return addr - XIP if addr >= XIP else start + addr - CP

    for line in OPS.strip().splitlines():
        raw_addr, mnemonic, operands = line.split(maxsplit=2)
        addr = int(raw_addr, 16)
        p = off(addr)
        ins = next(md.disasm(data[p:p + 4], addr, count=1), None)
        need(ins is not None and (ins.mnemonic, ins.op_str) == (mnemonic, operands), line)

    for src, dst, register, value in (
        (0x0C10A698, 0x0C10A704, "r2", 0x0C10A719),
        (0x0C10A6E6, 0x0C10A708, "r1", 0x2C21F3A8),
        (0x0C10A6E8, 0x0C10A70C, "r0", 0x2C1BA820),
        (0x0C10A6F6, 0x0C10A708, "r1", 0x2C21F3A8),
        (0x0C10A6F8, 0x0C10A710, "r0", 0x2C1BA7F0),
        (0x0C10A6FE, 0x0C10A714, "r0", 0x80000010),
        (0x0C1B5892, 0x0C1B589C, "r0", 0x00200ECD),
        (0x0C1B5C32, 0x0C1B5C3C, "r0", 0x00202A61),
        (0x0C1B61E2, 0x0C1B61EC, "r0", 0x00202AAD),
        (0x0C1B6412, 0x0C1B641C, "r0", 0x0020269D),
        (0x0C1B5612, 0x0C1B561C, "r0", 0x00202601),
        (0x0C1B6552, 0x0C1B655C, "r0", 0x00201B45),
    ):
        p = off(src)
        ins = next(md.disasm(data[p:p + 4], src, count=1), None)
        if ins is None or ins.mnemonic != "ldr":
            raise ValueError(f"Evidence mismatch: load at {src:#x}")
        reg, mem = ins.operands
        need(ins.reg_name(reg.reg) == register and mem.type == ARM_OP_MEM and
             mem.mem.base == ARM_REG_PC and ((src + 4) & ~3) + mem.mem.disp == dst,
             f"literal xref at {src:#x}")
        need(unpack_from("<I", data, off(dst))[0] == value, f"literal at {dst:#x}")

    descriptor = FLASH + 0x2073B8
    need(unpack_from("<I", data, 0x242DC8)[0] == descriptor, "register-all entry six")
    need(descriptor not in unpack_from("<4I", data, 0x24252C), "separate four-entry list")
    need(unpack_from("<3I", data, 0x2073B8) == (5, 0x0C10A695, 0x2C1BA84C), "LSTM descriptor")
    need(data[0x2073A8:0x2073B5] == b"op_lstm_init\0", "constructor diagnostic name")
    need(data[0x1A284C:0x1A2851] == b"LSTM\0", "existing descriptor name")
    need(sum(b - a for a, b in SPANS) == 33, "typed-byte count")

    carried = rn(Fraction(1, 2) * Fraction(1, 2))
    added = rn(Fraction(3, 4) * Fraction(1, 2))
    need(rn(carried + added) == Fraction(5, 8), "synthetic state update")
    old = Fraction(3, 4) + Fraction(2)**-24
    keep = Fraction(1, 2) - Fraction(2)**-25
    added = rn(Fraction(3, 4) * Fraction(-1, 2))
    need(rn(rn(old * keep) + added) == 0, "observed separate products")
    need(rn(old * keep + added) == Fraction(2)**-27 - Fraction(2)**-49, "fusion differs")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("OK: LSTM gate order, signed-halfword output, separate float recurrence and 33 data bytes")


if __name__ == "__main__":
    main()
