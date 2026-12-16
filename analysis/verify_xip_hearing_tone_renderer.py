#!/usr/bin/env python3
"""Verify the HD tone callback, envelope, phase and signed fixed output."""

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC

DIGEST = "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
SPANS = ((0x07B2B4, 0x07B2B8), (0x07B5E4, 0x07B604), (0x07B620, 0x07B630),
         (0x07B768, 0x07B79C))
LITERALS = (
    (0x0C0931FC, 0x07B2B4, 0x0C0930B1, "ldr"),
    (0x0C09352A, 0x07B5E4, 0x200C8CD4, "ldr"),
    (0x0C093542, 0x07B5E8, 0x200D6C4C, "ldr"),
    (0x0C093548, 0x07B5EC, 0x200D6C64, "ldr"),
    (0x0C09354A, 0x07B5F0, 0x2C1BE18C, "ldr"),
    (0x0C09356E, 0x07B5F4, 0x461C4000, "vldr"),
    (0x0C093582, 0x07B5F8, 0x2C1BE1A0, "ldr"),
    (0x0C093588, 0x07B5FC, 0x200C8CD0, "ldr"),
    (0x0C0935CE, 0x07B600, 0x2C1BE16C, "ldr"),
    (0x0C09360C, 0x07B620, 0x200D6C4A, "ldr"),
    (0x0C09360E, 0x07B624, 0x200C8CCC, "ldr"),
    (0x0C093610, 0x07B628, 0x200D6C6C, "ldr"),
    (0x0C093612, 0x07B62C, 0x200D6C68, "ldr"),
    (0x0C093634, 0x07B768, 0x200D6C6C, "ldr"),
    (0x0C093666, 0x07B76C, 0x200D6C68, "ldr"),
    (0x0C093668, 0x07B770, 0x200D6C4A, "ldr"),
    (0x0C09366E, 0x07B774, 0x200C8CD0, "ldr"),
    (0x0C0936A0, 0x07B778, 0x2C1D9220, "ldr"),
    (0x0C0936CE, 0x07B77C, 0x2AAAAAAB, "ldr"),
    (0x0C093704, 0x07B780, 0x2C1BE1FC, "ldr"),
    (0x0C093730, 0x07B784, 0x2C1BE1B0, "ldr"),
    (0x0C09373C, 0x07B788, 0x2C1BE1C4, "ldr"),
    (0x0C093746, 0x07B78C, 0x2C1BE1D8, "ldr"),
    (0x0C093750, 0x07B790, 0x2C1BE1EC, "ldr"),
    (0x0C09366A, 0x07B794, 0x200C8CCC, "ldr.w"),
    (0x0C093670, 0x07B798, 0x200C8CD8, "ldr.w"),
    # Shared with the compensation path; verified here but not claimed.
    (0x0C1B5ED2, 0x19DEDC, 0x002BA0ED, "ldr"),
)
OPS = """
0c0930b2 mov r4, r1
0c0930b4 lsrs r1, r1, #2
0c0930b6 bl #0xc093630
0c0930ba mov r0, r4
0c0930bc pop {r4, pc}
0c09317c bl #0xc093604
0c093190 bl #0xc0937b0
0c093200 str r3, [sp, #0x2c]
0c093542 ldr r3, [pc, #0xa4]
0c093544 vldr s16, [r3, #8]
0c093552 vldr s15, [r4]
0c093556 vcvt.f32.s32 s15, s15
0c09355a vmov.f32 s1, #2.000000e+01
0c09355e vadd.f32 s15, s15, s16
0c093562 vmov.f32 s0, #1.000000e+01
0c093566 vdiv.f32 s1, s15, s1
0c09356a bl #0xc1b5ed0
0c093572 vmul.f32 s15, s0, s15
0c093576 vcvt.s32.f32 s15, s15
0c09357a vmov.f32 s16, s0
0c093584 bl #0xc1b6260
0c09358e vstr s16, [r3]
0c0935a0 vldr s16, [r3]
0c0935b6 vldr s16, [r3, #0x14]
0c0935be vldr s16, [r3, #0xc]
0c0935c6 vldr s16, [r3, #4]
0c0935d0 vldr s16, [r3]
0c0935dc vldr s16, [r3, #0x10]
0c093604 movs r3, #0
0c093606 mov.w r1, #0x480
0c093614 strh r3, [r0]
0c093616 strh r1, [r2]
0c093618 str r3, [r5]
0c09361a str r3, [r4]
0c09361e bx lr
0c093638 ldr r3, [r5]
0c09363a mov r8, r1
0c09363e beq #0xc09372a
0c093644 cmp r0, #0
0c093646 beq.w #0xc093760
0c09364c cmp r3, #0x1f
0c09364e ble #0xc093712
0c093650 cmp r3, #0x3f
0c093652 add.w r2, r3, #1
0c093656 bne #0xc093758
0c093658 movs r3, #0
0c09365a mov sl, r3
0c09365c str r3, [r5]
0c093662 ble #0xc093724
0c093678 ldrsh.w r3, [sb]
0c09367c strh r2, [r6]
0c093680 beq #0xc093704
0c093682 ldrsh.w r2, [r6]
0c09368e vcvt.f32.s32 s14, s15
0c093692 vcvt.f32.s32 s13, s13
0c093696 vdiv.f32 s15, s13, s14
0c09369a vldr s14, [r1]
0c09369e ldr r3, [r4]
0c0936a2 vmul.f32 s14, s15, s14
0c0936a6 ldrsh.w r3, [r2, r3, lsl #1]
0c0936b0 vcvt.f32.s32 s15, s15
0c0936b4 vmul.f32 s15, s15, s14
0c0936b8 vcvt.s32.f32 s15, s15, #8
0c0936c0 str r3, [r7, #4]!
0c0936c4 ldr r3, [r4]
0c0936c6 ldr.w r2, [fp]
0c0936cc add r3, r2
0c0936d0 smull r2, r0, r2, r3
0c0936d4 asr.w r2, r3, #0x1f
0c0936d8 rsb r2, r2, r0, asr #4
0c0936dc add.w r2, r2, r2, lsl #1
0c0936e0 sub.w r3, r3, r2, lsl #5
0c0936e4 str r3, [r4]
0c0936e8 ldrsh.w r3, [r6]
0c0936ec cmp r3, sl
0c0936ee add.w r2, r3, #1
0c0936f2 blt #0xc093678
0c0936f4 itt gt
0c0936f6 addgt.w r3, r3, #-1
0c0936fa strhgt r3, [r6]
0c093702 bne #0xc093682
0c09370a vmov.f32 s15, #1.000000e+00
0c093710 b #0xc09369a
0c093716 adds r3, #1
0c09371c ldrsh.w sl, [sb]
0c093720 str r3, [r5]
0c093722 bgt #0xc093664
0c093724 movs r0, #0
0c093726 pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0c093756 b #0xc093640
0c093758 mov.w sl, #0
0c09375c str r2, [r5]
0c09375e b #0xc09365e
0c093760 mov.w r0, #-1
0c093764 b #0xc093726
0c1b5ed8 bx ip
"""


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: {got!r} != {expected!r}")


def off(v):
    return v - 0x0C018000


def f32(value):
    return unpack("<f", pack("<f", value))[0]


def verify_arithmetic(table):
    def model(counter, e, phase, count, m=1152, gain=0.25, step=16):
        target = m if counter < 32 else 0
        out = []
        for _ in range(count):
            e += (e < target) - (e > target)
            g = f32((f32(e / m) if m else 1.0) * gain)
            s = f32(table[phase] * g)
            out.append(int(s * 256))
            phase = (phase + step) % 96
        return out, (counter + 1) % 64, e, phase

    equal(model(31, 1151, 0, 1), ([1482688], 32, 1152, 16), "last rising call and old phase")
    equal(model(32, 1152, 16, 1), ([740668], 33, 1151, 32), "first falling call")
    equal(model(63, 1, 95, 1), ([0], 0, 0, 15), "counter wrap without a phase reset")
    equal(model(31, 100, 5, 0), ([], 32, 100, 5), "empty admitted call only advances counter")
    equal(model(32, 0, 48, 1, m=0), ([-1482688], 33, 0, 64), "zero-divider local fallback")
    equal(model(32, 1151, 32, 1), ([-740025], 33, 1150, 48), "negative truncation")
    for step in (1, 2, 4, 8, 12, 16):
        for phase in range(96):
            s = phase + step
            high = (s * 0x2AAAAAAB) >> 32
            equal(s - (high >> 4) * 96, s % 96, "integer phase remainder")


def verify(image):
    if sha256(image).hexdigest() != DIGEST:
        raise ValueError("unrecognized unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_MCLASS | CS_MODE_THUMB)
    md.detail = True

    def insn(v):
        p = off(v)
        result = next(md.disasm(image[p:p + 4], v, count=1), None)
        if result is None:
            raise ValueError(f"cannot decode {v:#x}")
        return result

    conditional = {i.address: i for i in md.disasm(image[off(0x0C0936F4):off(0x0C0936FE)], 0x0C0936F4)}
    for line in OPS.strip().splitlines():
        address, mnemonic, operands = line.split(maxsplit=2)
        v = int(address, 16)
        i = conditional.get(v) or insn(v)
        equal((i.mnemonic, i.op_str), (mnemonic, operands), f"Thumb {address}")
    for v, p, value, mnemonic in LITERALS:
        i = insn(v)
        op = i.operands[-1]
        equal((i.mnemonic, op.type, op.mem.base), (mnemonic, ARM_OP_MEM, ARM_REG_PC),
              f"literal load {v:#x}")
        equal(off(((v + 4) & ~3) + op.mem.disp), p, f"literal displacement {v:#x}")
        equal(unpack_from("<I", image, p)[0], value, f"literal word {p:#x}")

    equal(sum(hi - lo for lo, hi in SPANS), 104, "new data byte count")
    verify_arithmetic(unpack_from("<96h", image, 0x1C1220))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("HD tone renderer: callback, envelope and phase checks; four spans (104 data bytes)")


if __name__ == "__main__":
    main()
