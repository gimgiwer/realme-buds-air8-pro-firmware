#!/usr/bin/env python3
"""Verify the LEC callback, cross-spectrum state, and residual selection."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x020148, 0x02014C), (0x0EEB28, 0x0EEB2C), (0x0EEB34, 0x0EEB38),
         (0x19E36C, 0x19E370), (0x19E4CC, 0x19E4D0),
         (0x206CB4, 0x206CC0), (0x206E90, 0x206E98))
LITERALS = (
    (0x00202E32, 0x020148, 0x24E69595, "vldr"),
    (0x0C106A80, 0x0EEB24, 0x2C1C12E5, "ldr"),
    (0x0C106AD2, 0x0EEB28, 0x3F7AE148, "ldr"),
    (0x0C106AF8, 0x0EEB34, 0x2C21ECB4, "ldr"),
    (0x0C1B6362, 0x19E36C, 0x00202D65, "ldr"),
    (0x0C1B64C2, 0x19E4CC, 0x00202B01, "ldr"),
)
OPS = """
0c106924 cmp r2, #0x18
0c10693c str r3, [r0, #8]
0c106942 ldr r3, [r1, #4]
0c106944 str r3, [r0, #0xc]
0c10694a ldr r3, [r1, #8]
0c10694c str r3, [r0, #0x10]
0c106998 ldrd r5, sb, [r0, #0x24]
0c1069a4 ldr.w fp, [r1, r5, lsl #2]
0c1069dc ldr r7, [r4, #8]
0c1069e0 beq #0xc106a6a
0c1069e2 ldr.w r1, [fp, #8]
0c1069ec bl #0xc105c64
0c1069f6 strb.w r0, [r3, #0x5c]
0c1069fe cbz r0, #0xc106a18
0c106a00 strd sb, r5, [sp]
0c106a06 ldr r2, [r4, #0x30]
0c106a08 vldr s1, [r4, #0x10]
0c106a0c vldr s0, [r4, #0xc]
0c106a14 bl #0xc1b64c0
0c106a18 strd sb, r5, [sp, #8]
0c106a24 ldr r2, [r4, #0x30]
0c106a2c bl #0xc1b6360
0c106a96 ldrh r5, [r7, #0x12]
0c106a9a subs r5, #1
0c106aa4 ldrh r7, [r7, #8]
0c106aa8 ldrh.w r3, [r6, #0x4c]
0c106aac cmp r7, r3
0c106ab0 movhs r7, r3
0c106ab4 lsls r1, r7, #2
0c106ab8 bl #0xc106bf8
0c106abe lsl.w sl, r7, #3
0c106ac2 str r0, [r8, #0x30]!
0c106acc blt #0xc106b0c
0c106ad4 str r3, [r4, #0xc]
0c106ad6 str r3, [r4, #0x10]
0c106ad8 strd r5, r7, [r4, #0x24]
0c106afc strd r3, r6, [r4]
0c106b0e mov r1, sl
0c106b12 bl #0xc106bf8
0c106b1a str r0, [r8, #4]!
0c1b6364 mov ip, r0
0c1b6368 bx ip
0c1b64c4 mov ip, r0
0c1b64c8 bx ip
202b00 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
202b08 ldr r3, [sp, #0x4c]
202b0a ldr r4, [sp, #0x48]
202b0c ldr r0, [r0]
202b4a cmp r4, #0
202b4c ble.w #0x202d5e
202b6c vsub.f32 s10, s9, s0
202b78 vldr s15, [r0]
202b7c vldr s14, [r0, #-4]
202b80 vldr s12, [r2]
202b84 vmul.f32 s13, s15, s15
202b8a vfma.f32 s13, s14, s14
202b92 vmul.f32 s13, s13, s10
202b96 vfma.f32 s13, s12, s0
202b9a vstmia r2!, {s13}
202b9e ble.w #0x202d56
202ba6 vldr s8, [fp]
202baa vldr s7, [fp, #4]
202bb2 vmul.f32 s12, s15, s8
202bb6 vmul.f32 s11, s7, s15
202bba vfms.f32 s12, s7, s14
202bc4 vfma.f32 s11, s14, s8
202bc8 vsub.f32 s13, s9, s1
202bd4 vmul.f32 s12, s13, s12
202bd8 vmul.f32 s11, s13, s11
202bdc vfma.f32 s12, s1, s8
202be0 vfma.f32 s11, s1, s7
202be4 vstr s12, [fp, #4]
202be8 vstr s11, [fp]
202d56 adds r0, #8
202d5a bne.w #0x202b78
202d60 pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
202d64 push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
202d8c ble.w #0x202ee8
202d98 beq.w #0x202f72
202e2e cmp r4, #0
202e30 ble #0x202ee8
202e56 cmp.w sl, #0
202e5a beq #0x202eee
202e60 vldmia fp!, {s14}
202e74 vadd.f32 s14, s14, s7
202e7a vdiv.f32 s15, s12, s14
202e8a vdiv.f32 s9, s13, s14
202e8e vnmul.f32 s14, s15, s10
202e92 vmul.f32 s15, s15, s8
202e96 vfma.f32 s14, s9, s8
202ea2 vfma.f32 s15, s9, s10
202ea6 vsub.f32 s9, s13, s14
202eaa vsub.f32 s8, s12, s15
202eae vmul.f32 s11, s13, s13
202eb2 vmul.f32 s10, s9, s9
202eb6 vfma.f32 s11, s12, s12
202eba vfma.f32 s10, s8, s8
202ebe vcmpe.f32 s10, s11
202ec6 ittee le
202ec8 vstrle s8, [r1, #-8]
202ecc vstrle s9, [r1, #-4]
202ed0 vstrgt s12, [r1, #-8]
202ed4 vstrgt s13, [r1, #-4]
202eda vstr s15, [sl, #-8]
202ede vstr s14, [sl, #-4]
202eea pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
202ef2 vldmia sl!, {s14}
202f06 vadd.f32 s14, s14, s7
202f0c vdiv.f32 s15, s12, s14
202f18 vdiv.f32 s11, s13, s14
202f1c vnmul.f32 s14, s15, s9
202f20 vmul.f32 s15, s15, s8
202f24 vfma.f32 s14, s8, s11
202f30 vfma.f32 s15, s9, s11
202f34 vsub.f32 s14, s13, s14
202f38 vsub.f32 s15, s12, s15
202f3c vmul.f32 s10, s13, s13
202f40 vmul.f32 s11, s14, s14
202f44 vfma.f32 s10, s12, s12
202f48 vfma.f32 s11, s15, s15
202f4c vcmpe.f32 s10, s11
202f54 ittee pl
202f56 vstrpl s15, [r1, #-8]
202f5a vstrpl s14, [r1, #-4]
202f5e vstrmi s12, [r1, #-8]
202f62 vstrmi s13, [r1, #-4]
202f70 b #0x202ee8
20301c b #0x202fdc
"""


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: {got!r} != {expected!r}")


def offset(v):
    if 0x00200B80 <= v < 0x0020E290:
        return v - 0x00200B80 + 0x01DCA8
    if 0x0C073C6C <= v < 0x0C1E0E10:
        return v - 0x0C018000
    raise ValueError(f"unmapped witness {v:#x}")


def f32(value):
    return unpack("<f", pack("<f", value))[0]


def verify_arithmetic(eps):
    # The fused products/sums for these small examples are exact in binary64;
    # this is not a general binary32 emulator.
    def fma(x, y, a):
        return f32(x * y + a)

    def power(x):
        return fma(x[0], x[0], f32(x[1] * x[1]))

    def observe(r, x):
        return (fma(r[0], x[0], f32(r[1] * x[1])),
                fma(-r[0], x[1], f32(r[1] * x[0])))

    def retain(old, fresh, a):
        return fma(old, a, f32(fresh * f32(1 - a)))

    def select(r, x, p, c):
        denominator = f32(p + eps)
        hr, hi = (f32(a / denominator) for a in c)
        predicted = (fma(hr, r[0], f32(hi * r[1])),
                     fma(hr, r[1], -f32(hi * r[0])))
        residual = tuple(f32(a - b) for a, b in zip(x, predicted, strict=True))
        return (residual if power(residual) <= power(x) else x), predicted

    r, x = (2, 1), (3, -4)
    cross = observe(r, x)
    equal(cross, (2, 11), "reference-times-conjugate-input")
    p = retain(3, power(r), 0.5)
    c = tuple(retain(old, new, 0.25) for old, new in zip((2, -1), cross, strict=True))
    equal((p, c), (4, (2, 8)), "independent retained weights")
    equal(select(r, x, p, c), ((0, -0.5), (3, -3.5)), "lower-power residual")
    equal(select(r, (1, 0), 4, (16, 0)), ((1, 0), (8, 4)), "kept input and predicted pair")
    equal(select((1, 0), (1, 0), 1, (2, 0)), ((-1, 0), (2, 0)), "equal-power residual")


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

    # Thumb-2 IT store suffixes are available when decoding from the IT
    # instruction; single-instruction decoding omits the condition suffix.
    conditioned = {
        op.address: op
        for start in (0x0C106AAE, 0x00202EC6, 0x00202F54)
        for op in md.disasm(image[offset(start):offset(start) + 18], start)
    }
    for line in OPS.strip().splitlines():
        address, mnemonic, operands = line.split(maxsplit=2)
        v = int(address, 16)
        i = conditioned.get(v) or insn(v)
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb {address}")
    for v, p, value, mnemonic in LITERALS:
        i = insn(v)
        op = i.operands[-1]
        equal((i.mnemonic, op.type, op.mem.base), (mnemonic, ARM_OP_MEM, ARM_REG_PC),
              f"literal load {v:#x}")
        equal(offset(((v + 4) & ~3) + op.mem.disp), p, f"literal displacement {v:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal word {p:#x}")

    equal(unpack_from("<2I", image, 0x206E90), (0x2C21ECB4, 0x020000), "LEC registration")
    equal(unpack_from("<3I", image, 0x206CB4), (0x0C106A79, 0x0C106995, 0x0C106925),
          "constructor, process and setter slots")
    equal(image[0x1A92E5:0x1A92E9], b"lec\0", "constructor name bytes")
    equal(unpack_from("<3I", image, 0x00A120), (1, 0x3F7C28F6, 0x3F7C28F6),
          "nominal enable and the two preset weights")
    equal(sum(hi - lo for lo, hi in SPANS), 40, "literal byte count")
    verify_arithmetic(unpack_from("<f", image, 0x020148)[0])


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("CP0 LEC: two worker entries, seven data spans (40 bytes), cross-spectrum and residual checks passed")


if __name__ == "__main__":
    main()
