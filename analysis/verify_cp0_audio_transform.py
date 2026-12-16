#!/usr/bin/env python3
"""Verify the slot-0 real FFT setup, table builders and packed-bin adapters."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x020CC8, 0x020CCC), (0x020D50, 0x020D54), (0x02134C, 0x021358),
         (0x0214C0, 0x0214C4), (0x19E2AC, 0x19E2B0))

LITERALS = (
    (0x00203B18, 0x020CC8, 0x3F490FDB, "vldr"),
    (0x00203BB8, 0x020D50, 0x3F490FDB, "vldr"),
    (0x0020413E, 0x02134C, 0x2001DF78, "ldr"),
    (0x00204162, 0x021350, 0x20101944, "ldr"),
    (0x0020418E, 0x021350, 0x20101944, "ldr"),
    (0x0020421A, 0x021354, 0x2001DF98, "ldr"),
    (0x0020438C, 0x0214C0, 0x20101944, "ldr"),
    (0x0C1B62A2, 0x19E2AC, 0x00204119, "ldr"),
    # Existing Main-XIP pointer span: verify but do not claim it again.
    (0x0C10840C, 0x0F0428, 0x00204231, "ldr"),
    (0x0C10840E, 0x0F042C, 0x002042CD, "ldr"),
    (0x0C108410, 0x0F0430, 0x0020438D, "ldr"),
    (0x0020E162, 0x02B294, 0x0C1B2F29, "ldr"),
    (0x0020E1A2, 0x02B2D4, 0x0C1B2FB1, "ldr"),
)

OPS = """
0c1083f2 movw r3, #0x403
0c1083fa beq #0xc108404
0c1083fc movw r3, #0x804
0c108402 bne #0xc108420
0c108408 bl #0xc1b62a0
0c108412 str r3, [r4, #0xc]
0c108414 strd r1, r2, [r4, #4]
0c108418 cbz r0, #0xc108420
0c10841a str r0, [r4]
0c108436 ldr r3, [r0, #4]
0c10843a ldr r0, [r0]
0c10843c bx r3
0c10844a ldr r3, [r0, #8]
0c10844e ldr r0, [r0]
0c108450 bx r3
0c10845e ldr r3, [r0, #0xc]
0c108462 ldr r0, [r0]
0c108464 bx r3
0c1084fc bl #0xc1083e0
0c10859c lsl.w r2, sl, #2
0c1085a4 movs r1, #0
0c1085a6 bl #0xc1b6530
0c1b62a4 mov ip, r0
0c1b62a8 bx ip
203146 str r3, [r1]
20326a str.w r8, [r6, #4]
20326e str.w sb, [r6]
203272 str.w lr, [r5]
203276 str r7, [r5, #4]
2036ac bx lr
203aec pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
203b1c vdiv.f32 s18, s15, s0
203b24 str r3, [r2]
203b28 str r3, [r2, #4]
203b36 bl #0x2081f4
203b3e vstr s0, [r5]
203b42 vstr s0, [r5, #4]
203b58 adds r5, #2
203b64 bl #0x2081f4
203b70 bl #0x2081f0
203b76 vstr s16, [r7, #8]
203b7a vstr s0, [r7, #0xc]
203b7e vstr s0, [r6]
203b82 vstr s16, [r6, #4]
203b9c b.w #0x20313c
203bc0 vdiv.f32 s18, s15, s0
203bc8 vmov.f32 s17, #5.000000e-01
203bd0 bl #0x2081f4
203bd4 vmul.f32 s15, s0, s17
203bde vstr s0, [r5]
203be2 vstr s15, [r3]
203bfa vmul.f32 s16, s16, s18
203c02 bl #0x2081f4
203c06 vmul.f32 s15, s0, s17
203c0e vstmia r6!, {s15}
203c12 bl #0x2081f0
203c16 vmul.f32 s0, s0, s17
203c1c vstmdb r5!, {s0}
203c26 pop {r3, r4, r5, r6, r7, pc}
203c3a cmp.w ip, #0
203c52 blt.w #0x203d8e
203c58 bl #0x20313c
203e74 bl #0x20313c
203eea bl #0x2033bc
203f00 bl #0x2036b0
2040be bl #0x2033bc
2040d0 bl #0x2036b0
2040f4 bl #0x20313c
204124 bl #0x20e120
20412a cmp.w r5, #0x1e0
204130 beq #0x204204
204132 bgt #0x20414e
204134 cmp r5, #0xf0
204136 beq #0x2041f0
204138 cmp.w r5, #0x100
20413c beq #0x20418e
204142 bl #0x2b2a70
20414a pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
20414e cmp.w r5, #0x200
204152 bne #0x20413e
204154 mov sl, r5
204156 mov.w fp, #0x80
20415a mov.w sb, #0x800
20415e mov.w r1, #0x400
204164 str r5, [r4]
204168 cbz r3, #0x2041a6
20416a ldr r2, [r6, #4]
20416c cmp r2, r5
20416e bne #0x204218
204170 adds r3, #1
204172 str r3, [r6]
204174 ldrd r3, r2, [r6, #8]
204178 strd r3, r2, [r4, #4]
204182 bl #0x20e280
204186 str r0, [r4, #0xc]
20418a pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
204190 str r5, [r4]
204194 mov sl, r5
204196 mov.w fp, #0x40
20419a mov.w sb, #0x400
20419e mov.w r1, #0x200
2041aa bl #0x20e120
2041b0 str r0, [r4, #8]
2041b2 movs r1, #0x40
2041b6 bl #0x20e120
2041ba ldr r3, [r7, #0x18]
2041bc str r0, [r4, #4]
2041c0 cmp r3, #0
2041c2 bne #0x204146
2041c4 strd r5, r0, [r6, #4]
2041cc str r5, [r6, #0xc]
2041ce str r3, [r6]
2041d0 cmp r0, #0
2041d2 beq #0x20417c
2041d4 cmp r5, #0
2041d6 beq #0x20417c
2041dc mov r0, fp
2041de bl #0x203af0
2041e2 add.w r2, r5, sl
2041e8 mov r0, fp
2041ea bl #0x203ba4
2041f0 mov.w sl, #0x100
2041f4 mov.w fp, #0x40
2041f8 mov.w sb, #0x400
2041fc mov.w r1, #0x200
204200 mov r5, sl
204202 b #0x204162
204204 mov.w sl, #0x200
204208 mov.w fp, #0x80
20420c mov.w sb, #0x800
204210 mov.w r1, #0x400
204214 mov r5, sl
204216 b #0x204162
20421c bl #0x2b2a70
204220 b #0x204146
204252 add.w r1, r3, r0, lsl #2
204256 ldr r2, [r3], #4
20425a str r2, [ip], #4
204260 bne #0x204256
20426e movs r1, #1
204270 bl #0x203c2c
204274 ldr r3, [r7]
204276 str r3, [r6]
204278 movs r2, #0
20427e str r2, [r6, #4]
204288 sub.w r1, r7, #8
20428c add.w r1, r1, r8, lsl #3
204298 ldr r2, [r3, #8]
20429a str r2, [r0, #8]
20429c vldr s15, [r3, #0xc]
2042a4 vneg.f32 s15, s15
2042aa vstr s15, [r0, #4]
2042ae bne #0x204298
2042b0 ldr r1, [r7, #4]
2042b2 ldrsh.w r3, [r4, #0xa]
2042ba str.w r1, [r8]
2042be str.w r2, [r8, #4]
2042c2 strh r3, [r5, #0xa]
2042c6 pop.w {r4, r5, r6, r7, r8, pc}
2042e4 ldr r2, [r3]
2042e8 str r2, [r4]
2042ea add.w r2, r3, lr, lsl #3
2042f2 ldr r2, [r2]
2042f4 str r2, [r4, #4]
2042fe ldr r1, [r3, #8]
204300 str.w r1, [ip, #8]
204304 vldr s15, [r3, #0xc]
20430e vneg.f32 s15, s15
204314 vstr s15, [ip, #4]
20431c bgt #0x2042fe
204326 mov.w r1, #-1
20432c bl #0x203c2c
204334 vcvt.f32.s32 s15, s15
204338 vmov.f32 s13, #2.000000e+00
20433c vdiv.f32 s14, s13, s15
204342 add.w r8, r4, r8, lsl #2
204346 vldmia r3!, {s15}
20434a vmul.f32 s15, s14, s15
204350 vstmia r5!, {s15}
204354 bne #0x204346
204356 ldrsh.w r3, [r6, #0xa]
20435a strh r3, [r7, #0xa]
20435e pop.w {r4, r5, r6, r7, r8, pc}
20436a mov.w r1, #-1
204370 bl #0x203c2c
204378 ble #0x204356
204386 vdiv.f32 s14, s13, s15
20438a b #0x204340
20438e movs r2, #0x10
204390 movs r1, #0
204392 b.w #0x2b3010
2081f0 b.w #0x20e1a0
2081f4 b.w #0x20e160
20e168 bx ip
20e1a8 bx ip
2b2aa2 bx lr
2b3010 b.w #0x2b028c
"""


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: {got!r} != {expected!r}")


def offset(v):
    if 0x00200B80 <= v < 0x0020E290:
        return v - 0x00200B80 + 0x01DCA8
    if 0x002B0200 <= v < 0x002B96F8:
        return v - 0x002B0200 + 0x0020B0
    if 0x0C073C6C <= v < 0x0C1E0E10:
        return v - 0x0C018000
    raise ValueError(f"unmapped witness {v:#x}")


def f32(value):
    return unpack("<f", pack("<f", value))[0]


def verify_arithmetic():
    n = 256
    words = [9.0, -2.0, 3.0, -4.0] + [0.0] * (n - 6) + [5.0, -6.0]
    bins = [(words[0], 0.0)]
    bins.extend((words[j], -words[j + 1]) for j in range(2, n, 2))
    bins.append((words[1], 0.0))
    equal((len(bins), bins[0], bins[1], bins[-2], bins[-1]),
          (129, (9.0, 0.0), (3.0, 4.0), (5.0, 6.0), (-2.0, 0.0)), "forward bins")
    equal(pack("<f", bins[0][1]), bytes(4), "positive imaginary zero")
    bins[0], bins[-1] = (9.0, 99.0), (-2.0, -99.0)
    repacked = [bins[0][0], bins[-1][0]]
    repacked.extend(x for real, imag in bins[1:-1] for x in (real, -imag))
    equal(repacked, words, "inverse repack ignores endpoint imaginary inputs")
    values = (32, -16, 0, 128)
    for count, expected in ((256, (0.25, -0.125, 0, 1)), (512, (0.125, -0.0625, 0, 0.5))):
        equal(tuple(f32(value * f32(2 / count)) for value in values), expected, "inverse scale")


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(v):
        p = offset(v)
        result = next(md.disasm(image[p:p + 4], v, count=1), None)
        if result is None:
            raise ValueError(f"cannot decode {v:#x}")
        return result

    for line in OPS.strip().splitlines():
        address, mnemonic, operands = line.split(maxsplit=2)
        i = insn(int(address, 16))
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb {address}")
    for v, p, value, mnemonic in LITERALS:
        i = insn(v)
        op = i.operands[-1]
        equal((i.mnemonic, op.type, op.mem.base), (mnemonic, ARM_OP_MEM, ARM_REG_PC),
              f"literal load {v:#x}")
        equal(offset(((v + 4) & ~3) + op.mem.disp), p, f"literal displacement {v:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal word {p:#x}")

    for pointer, content in (
        (0x2001DF78, b"Not supported FFT Points, %d\n\0"),
        (0x2001DF98, b"FFT table reuse error, %d, %d\n\0"),
    ):
        p = pointer - 0x20010300 + 0x042180
        equal(image[p:p + len(content)], content, "CP0 FFT diagnostic text")
    equal(sum(hi - lo for lo, hi in SPANS), 28, "literal byte count")
    verify_arithmetic()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("CP0 real FFT: 4 grounded roots, 5 literal spans (28 bytes), packed-bin and scaling checks passed")


if __name__ == "__main__":
    main()
