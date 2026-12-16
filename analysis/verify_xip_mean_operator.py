#!/usr/bin/env python3
"""Verify the stock MEAN descriptor and finite signed-halfword average."""

from argparse import ArgumentParser
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
XIP, FLASH, CP = 0x0C018000, 0x2C018000, 0x00200B80
SPANS = (
    (0x0F29E4, 0x0F29F0), (0x0F2A4C, 0x0F2A58), (0x1A2854, 0x1A2876),
    (0x1A2878, 0x1A287D), (0x2073C4, 0x2073DD), (0x2073E0, 0x2073EC),
)
OPS = """
0c108dc2 ldr r7, [r5], #4
0c108ddc ldm.w r7, {r0, r1, r2}
0c108de8 stm.w r3, {r0, r1, r2}
0c108df0 cmp r4, #0x12
0c10a9f0 push {r4, r5, lr}
0c10a9f2 ldr r2, [r1, #0x20]
0c10a9f6 ldrh r5, [r2]
0c10aa00 str r3, [r1, #0x44]
0c10aa12 lsls r5, r5, #2
0c10aa18 movs r2, #0x10
0c10aa1a mov r1, r5
0c10aa1e bl #0xc106ba0
0c10aa22 movs r2, #0x10
0c10aa24 str r0, [r4, #0x24]
0c10aa26 mov r1, r5
0c10aa2a bl #0xc106ba0
0c10aa2e ldr r3, [sp, #0x1c]
0c10aa30 str r0, [r4, #0x28]
0c10aa32 cbnz r3, #0xc10aa3a
0c10aa38 pop {r4, r5, pc}
0c10aa40 bl #0xc1b54b0
0c10aa44 ldr r3, [sp, #0x1c]
0c10aa46 mov r0, r3
0c10aa4a pop {r4, r5, pc}
0c106bd0 mov r2, ip
0c106bd2 movs r1, #0
0c106bd6 bl #0xc1b6530
0c1b6538 bx ip
0c10a8cc ldr r1, [r0, #0x18]
0c10a8d2 ldr.w ip, [r1]
0c10a8d6 ldrh r3, [r0, #0x12]
0c10a8d8 ldrsh.w r6, [ip, #0x10]
0c10a8dc ldrh.w r7, [ip, #0xc]
0c10a8e0 subs r2, r3, #1
0c10a8e4 add.w r0, r2, r2, lsl #2
0c10a8e8 rsb.w r6, r6, #0xf
0c10a8ec ldr.w r5, [r1, r0, lsl #2]
0c10a8f0 lsls r2, r6
0c10a8f2 add.w r0, r1, r0, lsl #2
0c10a8fa ldrd r2, r0, [r0, #4]
0c10a8fe add r2, r0
0c10a900 ldrd r0, r1, [r1, #4]
0c10a904 add r1, r0
0c10a906 ldr.w r0, [ip, #4]
0c10a90a ldrh r6, [r5, #0xc]
0c10a90c ldrsh.w sb, [r5, #0x10]
0c10a910 lsrs r7, r7, #8
0c10a912 mla r0, r7, r1, r0
0c10a916 ldr r1, [r5, #4]
0c10a918 lsrs r6, r6, #8
0c10a91a mla r8, r6, r2, r1
0c10a91e vcvt.f32.s32 s15, s15
0c10a922 ldr r2, [r4, #0x20]
0c10a928 cmp r3, #1
0c10a92a vmov.f32 s16, #1.000000e+00
0c10a92e vdiv.f32 s0, s16, s15
0c10a932 ldrh r6, [r2]
0c10a934 bls #0xc10a9d6
0c10a938 ldr r1, [r4, #0x24]
0c10a93a bl #0xc1b5a40
0c10a940 subs r2, #1
0c10a944 bls #0xc10a9b0
0c10a946 movs r5, #1
0c10a94c add.w r1, r5, r5, lsl #2
0c10a954 ldr.w ip, [r3, r1, lsl #2]
0c10a958 ldr.w lr, [r0, #8]
0c10a95c ldrsh.w r3, [ip, #0x10]
0c10a960 ldr r1, [r0, #4]
0c10a962 ldrh.w r0, [ip, #0xc]
0c10a966 ldr.w ip, [ip, #4]
0c10a96a rsb.w r3, r3, #0xf
0c10a96e lsl.w r3, r7, r3
0c10a976 vcvt.f32.s32 s15, s15
0c10a97a add lr, r1
0c10a97c vdiv.f32 s0, s16, s15
0c10a980 lsrs r0, r0, #8
0c10a982 mla r0, r0, lr, ip
0c10a986 ldr r1, [r4, #0x28]
0c10a988 adds r5, #1
0c10a98a vmov s15, r2
0c10a98e vcvt.f32.s32 s15, s15
0c10a994 vdiv.f32 s0, s0, s15
0c10a998 bl #0xc1b5a40
0c10a99c ldr r2, [r4, #0x24]
0c10a99e ldr r1, [r4, #0x28]
0c10a9a0 mov r0, r2
0c10a9a2 mov r3, r6
0c10a9a4 bl #0xc1b5610
0c10a9a8 ldrh r2, [r4, #0x12]
0c10a9aa subs r2, #1
0c10a9ac cmp r2, r5
0c10a9ae bhi #0xc10a94a
0c10a9b0 rsb.w sb, sb, #0xf
0c10a9b6 lsl.w r3, r3, sb
0c10a9be ldr r0, [r4, #0x24]
0c10a9c0 vcvt.f32.s32 s0, s0
0c10a9c4 mov r2, r6
0c10a9c6 mov r1, r8
0c10a9c8 bl #0xc1b6550
0c10a9cc movs r0, #0
0c10a9d2 pop.w {r3, r4, r5, r6, r7, r8, sb, pc}
0c10a9dc bl #0xc1b54b0
0c10a9e2 b #0xc10a9ce
0c1b5a48 bx ip
0c1b5618 bx ip
0c1b6558 bx ip
00201c90 ldrsh r5, [r2, #-0x8]
00201c9c vcvt.f32.s32 s12, s12
00201cac vmul.f32 s12, s12, s0
00201cc0 vstr s12, [r3, #-0x10]
00201ce6 ldrsh r2, [r0], #2
00201cee vcvt.f32.s32 s15, s15
00201cf4 vmul.f32 s15, s15, s0
00201cfa vstmia r1!, {s15}
00201d00 pop {r4, r5, pc}
0020262c vldr s15, [r3, #-0x10]
00202630 vldr s14, [ip, #-0x10]
00202634 vadd.f32 s15, s15, s14
0020263a vstr s15, [r0, #-0x10]
00202686 vldmia r0!, {s15}
0020268a vldmia r1!, {s14}
0020268e vadd.f32 s15, s15, s14
00202692 vstmia r2!, {s15}
0020269a pop {r4, r5, r6, pc}
00201b58 vmov.f32 s11, #5.000000e-01
00201b70 vmul.f32 s14, s0, s14
00201b78 vcmpe.f32 s14, #0
00201b80 ite gt
00201b82 vadd.f32 s14, s14, s11
00201b86 vsub.f32 s14, s14, s11
00201b92 vcvt.s32.f32 s14, s14
00201ba2 ssat r3, #0x10, r3
00201bde strh r3, [r2, #-0x8]
00201c28 vmov.f32 s14, #5.000000e-01
00201c30 vmul.f32 s15, s0, s15
00201c36 vcmpe.f32 s15, #0
00201c3e ite gt
00201c40 vadd.f32 s15, s15, s14
00201c44 vsub.f32 s15, s15, s14
00201c48 vcvt.s32.f32 s15, s15
00201c50 ssat r3, #0x10, r3
00201c54 strh r3, [r1], #2
00201c5c pop {r4, r5, pc}
"""


def need(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(f"Evidence mismatch: {label}")


def rn(x: Fraction | int) -> Fraction:
    """Round the finite rational examples to nearest binary32, ties even."""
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


def example(inputs: tuple, frac: tuple[int, ...], frac_out: int) -> tuple[int, ...]:
    n = len(inputs)
    q = tuple(1 << (15 - f) for f in frac)
    a = [rn(x * rn(Fraction(1, n * q[0]))) for x in inputs[0]]
    for i, vector in enumerate(inputs[1:], 1):
        alpha = rn(rn(Fraction(1, q[i])) / n)
        a = [rn(old + rn(x * alpha)) for old, x in zip(a, vector, strict=True)]
    scale = 1 << (15 - frac_out)
    out = []
    for r in a:
        x = rn(r * scale)
        biased = rn(x + Fraction(1 if x > 0 else -1, 2))
        out.append(max(-32768, min(32767, int(biased))))
    return tuple(out)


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
        (0x0C108DB0, 0x0C108E94, "r5", 0x200CCE2C),
        (0x0C10A9F4, 0x0C10AA4C, "r3", 0x0C10A8CD),
        (0x0C10AA3C, 0x0C10AA50, "r1", 0x2C21F3D0),
        (0x0C10AA3E, 0x0C10AA54, "r0", 0x2C1BA6B4),
        (0x0C10A9D8, 0x0C10A9E4, "r1", 0x2C21F3C4),
        (0x0C10A9DA, 0x0C10A9E8, "r0", 0x2C1BA854),
        (0x0C10A9E0, 0x0C10A9EC, "r0", 0x80000010),
        (0x0C1B5A42, 0x0C1B5A4C, "r0", 0x00201C61),
        (0x0C1B5612, 0x0C1B561C, "r0", 0x00202601),
        (0x0C1B6552, 0x0C1B655C, "r0", 0x00201B45),
        (0x0C1B6532, 0x0C1B653C, "r0", 0x002B3011),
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

    descriptor = FLASH + 0x2073E0
    need(unpack_from("<I", data, 0x242DD8)[0] == descriptor, "register-all entry ten")
    need(descriptor not in unpack_from("<4I", data, 0x24252C), "separate four-entry list")
    need(unpack_from("<3I", data, 0x2073E0) == (8, 0x0C10A9F1, 0x2C1BA878), "MEAN descriptor")
    for p, label in (
        (0x1A2854, b"%s.%s error: invalid link_num=%d\n\0"),
        (0x1A2878, b"MEAN\0"),
        (0x2073C4, b"op_mean_run\0op_mean_init\0"),
    ):
        need(data[p:p + len(label)] == label, f"linked diagnostic/name at {p:#x}")

    end_of_prior = 0
    for first, last in SPANS:
        need(end_of_prior <= first < last, "span separation")
        end_of_prior = last
    need(sum(b - a for a, b in SPANS) == 100, "typed-byte count")
    need(example(((1, -1), (2, -2)), (15, 15), 15) == (2, -2), "ties away from zero")
    need(example(((32767, -32768),), (15,), 14) == (32767, -32768), "output saturation")
    need(example(((32767,), (2,), (-32767,)), (15, 0, 15), 0) == (0,), "observed link order")
    need(example(((32767,), (-32767,), (2,)), (15, 15, 0), 0) == (1,), "reordered link example")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked_image", type=Path)
    try:
        verify(parser.parse_args().unpacked_image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(2, f"{err}\n")
    print("OK: MEAN linkwise arithmetic, signed-halfword rounding and 100 data bytes")


if __name__ == "__main__":
    main()
