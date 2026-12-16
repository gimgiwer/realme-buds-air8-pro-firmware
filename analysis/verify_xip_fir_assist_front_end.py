#!/usr/bin/env python3
"""Verify the stored MCU FIR-assist pointers and nominal float front end."""
from argparse import ArgumentParser
from cmath import exp
from hashlib import sha256
from itertools import pairwise
from math import cos, isclose, pi, sin
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_OP_MEM, ARM_REG_PC
from map_firmware import DIGEST

DATA = (
    (0x0C97C8, 0x0C97CC, "angle-scale"),
    (0x0CC440, 0x0CC45C, "eq-init-pool"),
    (0x0CC47C, 0x0CC480, "eq-context-array"),
    (0x0DF298, 0x0DF29C, "reducer-return"),
    (0x0DF4CC, 0x0DF4DC, "frame-pool"),
    (0x0DFA08, 0x0DFA14, "registration-pool"),
    (0x19ED8C, 0x19EDA5, "frame-label"),
    (0x1A86CC, 0x1A86D4, "registry-label"),
    (0x2058B8, 0x2058BC, "rate-callback"),
    (0x2058C4, 0x2058C8, "frame-callback"),
    (0x2058C8, 0x2058CC, "init-callback"),
    (0x241C38, 0x241C40, "table-pair"),
)

# Selected ordinary instructions: registration/selection, setup, coefficient
# ordering, five-lane filter/copy, and multi-section recurrence witnesses.
OPS = """
0c0f79ea mov r1, r5
0c0f79f0 bl #0xc0f621c
0c0f79f8 mov r2, r5
0c0f79fe bl #0xc0f61f4
0c0f622e ldr r0, [r1]
0c0f6234 str.w r0, [r1, r3, lsl #2]
0c0f61fa ldr r2, [r2, #4]
0c0f61fe str.w r2, [r3, r1, lsl #2]
0c0f55d8 tst r3, r5
0c0f55e2 ldr r3, [r3]
0c0f55e6 blx r3
0c0f55e8 orrs r7, r0
0c0f55f0 ubfx r0, r7, #0, #0x14
0c0f727e bl #0xc0f70e8
0c0f7282 movs r2, #1
0c0f7288 str r2, [r3, #0x4c]
0c0f7296 pop {r3, pc}
0c0f7274 mov.w r0, #0x7d00
0c0f7278 bx lr
0c0f645a ldr r2, [r3, #0x1c]
0c0f645e ldr r3, [r3, #0x10]
0c0f6462 blx r3
0c0f6464 cmp.w r0, #0x7d00
0c0f646e ldr r3, [r3, #0x1c]
0c0f6470 blx r3
0c0f64e0 cmp.w r0, #0x3e80
0c0f7860 movs r1, #0xf0
0c0f7862 mov.w r0, #0x7d00
0c0f7866 bl #0xc0e43d8
0c0f786e bl #0xc0f6388
0c0f7936 bl #0xc0f77c4
0c0e43de mov r6, r0
0c0e43e8 mov r5, r1
0c0e43f2 movs r1, #0
0c0e43f6 mov.w r2, #0x1ec
0c0e43fa add r0, sp, #4
0c0e43fe bl #0xc1b5ce0
0c0e4402 movs r3, #3
0c0e4404 movs r0, #2
0c0e4410 add.w r7, r4, #0x14
0c0e4414 str r0, [sp, #0xc]
0c0e4416 str r1, [sp, #0x14]
0c0e4418 str r1, [sp, #0x2c]
0c0e441a str r2, [sp, #0x1c]
0c0e441c str r2, [sp, #0x34]
0c0e441e strb.w r3, [sp, #0x10]
0c0e4422 strb.w r3, [sp, #0x28]
0c0e4428 mov r1, r5
0c0e442a mov r0, r6
0c0e442c add r2, sp, #4
0c0e442e bl #0xc1b4938
0c0e4432 str r0, [r4], #4
0c0e4436 cmp r4, r7
0c0e4438 bne #0xc0e4426
0c1b4976 movs r2, #1
0c1b497c strd r7, r6, [r4, #8]
0c1b4988 str r2, [r4, #0x10]
0c1b498a bl #0xc0e1a20
0c0e1a32 ldr r3, [r1]
0c0e1a38 str r3, [r0]
0c0e1a3a vldr s0, [r1, #4]
0c0e1a3e vmul.f32 s0, s0, s15
0c0e1a44 bl #0xc1b5f50
0c0e1a4a vstr s0, [r7, #0x14]
0c0e1a60 ldr.w r3, [sb, #8]
0c0e1a66 str r3, [r4, #0x1c]
0c0e1b2e vstr s16, [r2]
0c0e1b32 vstr s16, [r2, #4]
0c0e1b36 vstr s16, [r2, #8]
0c0e1b3a vstr s16, [r2, #0xc]
0c0e1b40 add.w r1, r5, r5, lsl #2
0c0e1b48 str r2, [r3]
0c0e1b50 str r2, [r3, #4]
0c0e1b56 vneg.f32 s14, s14
0c0e1b5a vneg.f32 s15, s15
0c0e1b60 vstr s14, [r3, #0xc]
0c0e1b64 vstr s15, [r3, #0x10]
0c0e1b68 str r2, [r3, #8]
0c0e1b70 add.w r4, r4, #0x18
0c0e1b76 ldrb r3, [r4, #0xc]
0c0e1b7e vldr s15, [r4, #0x10]
0c0e1b9c vldr s1, [r4, #0x18]
0c0e1ba0 vldr s0, [r4, #0x14]
0c0e1baa bl #0xc0e13c4
0c0e13c6 subs r3, #2
0c0e13e4 tbh [pc, r3, lsl #1]
0c0e15be vmul.f32 s15, s15, s13
0c0e15c2 vdiv.f32 s18, s15, s14
0c0e15ca bl #0xc1b2fb0
0c0e15d6 vmul.f32 s15, s15, s17
0c0e15de vdiv.f32 s18, s15, s16
0c0e15e2 bl #0xc1b2f28
0c0e15ea vadd.f32 s11, s18, s13
0c0e15ee vadd.f32 s15, s0, s13
0c0e15f6 vdiv.f32 s14, s13, s11
0c0e15fe vsub.f32 s18, s13, s18
0c0e1606 vnmul.f32 s15, s14, s15
0c0e159c vstr s15, [r4, #0xc]
0c0e15a0 vstr s0, [r4]
0c0e15a4 vstr s18, [r4, #4]
0c0e15a8 vstr s17, [r4, #8]
0c0e15ac vstr s17, [r4, #0x10]
0035ee0c vcmpe.f32 s0, s10
0035ee24 it pl
0035ee26 vmov.f32 s12, s10
0035ee2a vadd.f32 s14, s15, s14
0035ee36 vadd.f32 s15, s15, s12
0035ee3e vsub.f32 s13, s13, s15
0035ee42 vdiv.f32 s0, s7, s13
0035ee4a vadd.f32 s0, s0, s14
0035ee52 vfms.f32 s0, s15, s8
0035ee56 vmul.f32 s0, s0, s9
0035ee5a vcvt.u32.f32 s0, s0
0c0f7454 bl #0xc0f61c4
0c0f7458 ldr r3, [r0, #4]
0c0f745c beq #0xc0f74c2
0c0f745e movs r2, #0
0c0f7460 ldr r3, [r4]
0c0f7462 ldr r1, [r4, #8]
0c0f7464 ldr r0, [r3]
0c0f7466 ldr r3, [r4, #0x10]
0c0f7468 str r0, [sp]
0c0f746a ldr r1, [r1]
0c0f746e str r1, [sp, #4]
0c0f7470 ldr r1, [r3]
0c0f7472 ldr r3, [r4, #0x18]
0c0f7474 str r1, [sp, #8]
0c0f7476 ldr r1, [r3]
0c0f747a str r1, [sp, #0xc]
0c0f747c ldr r3, [r3, #4]
0c0f747e movs r1, #0xf0
0c0f7480 ldr r7, [r4, #0x24]
0c0f7482 str r3, [sp, #0x10]
0c0f7484 str r2, [sp, #0x14]
0c0f7488 bl #0xc0e445c
0c0e4462 subs r4, r0, #4
0c0e4464 add.w r6, r0, #0x10
0c0e4468 ldr r1, [r4, #4]!
0c0e446c mov r2, r7
0c0e446e ldr r0, [r5], #4
0c0e4472 bl #0xc0e1dc4
0c0e4476 cmp r4, r6
0c0e4478 bne #0xc0e4468
0c0e1dca ldr r2, [r0, #0xc]
0c0e1dce cmp r2, r8
0c0e1dd2 ldr r5, [r0]
0c0e1dd6 cbnz r5, #0xc0e1e16
0c0e1de2 vldr s14, [r2]
0c0e1de6 vldr s15, [r7, #0x14]
0c0e1dea vmul.f32 s15, s15, s14
0c0e1df2 vstmia r2!, {s15}
0c0e1df8 ldr r0, [r7, #0x10]
0c0e1e04 ldr r3, [r6]
0c0e1e1e sdiv r3, r8, r0
0c0e1e22 mov r2, r4
0c0e1e24 mov r1, r4
0c0e1e26 str r0, [sp]
0c0e1e2a bl #0xc1b64e0
0c1b64e8 bx ip
0035d466 ldr r7, [sp, #0x40]
0035d46a cmp r7, #1
0035d470 ldr.w fp, [r0]
0035d47e bne.w #0x35d5f6
0035d620 vldr s7, [fp, #-0x14]
0035d624 vldr s6, [fp, #-0x10]
0035d628 vldr s5, [fp, #-0xc]
0035d62c vldr s9, [fp, #-8]
0035d630 vldr s8, [fp, #-4]
0035d634 vldr s10, [sl, #-0x10]
0035d638 vldr s11, [sl, #-0xc]
0035d63c vldr s14, [sl, #-8]
0035d640 vldr s15, [sl, #-4]
0035d64e vmul.f32 s12, s8, s15
0035d652 vfma.f32 s12, s5, s11
0035d656 vfma.f32 s12, s6, s10
0035d65e vfma.f32 s12, s9, s14
0035d666 vfma.f32 s12, s7, s3
0035d752 vstr s10, [sl, #-0x10]
0035d758 vstr s11, [sl, #-0xc]
0035d75c vstr s14, [sl, #-8]
0035d760 vstr s15, [sl, #-4]
0035d764 add.w fp, fp, #0x14
0035d768 add.w sl, sl, #0x10
0035d772 ldr r1, [sp]
0035d774 b #0x35d61e
0c0f748e add r5, sp, #0x14
0c0f7490 mov r0, r3
0c0f7492 ldr r1, [r4], #4
0c0f7496 mov.w r2, #0x3c0
0c0f749a bl #0xc1b5710
0c0f749e cmp r4, r5
0c0f74a0 add.w r3, r0, #0x3c0
0c0f74a4 bne #0xc0f7490
0c0f74b0 str r7, [sp, #0x2c]
0c0f74b2 str r6, [sp, #0x18]
0c0f74b4 str r6, [sp, #0x28]
0c0f74b8 bl #0xc11072c
0c0f74c6 bl #0xc1b60c0
"""


def need(ok, what):
    if not ok:
        raise ValueError(f"Evidence mismatch: {what}")


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def bits(x):
    return unpack("<f", pack("<I", x))[0]


def verify(image):
    need(sha256(image).hexdigest() == DIGEST, "unpacked image SHA-256")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True

    def phys(v):
        if 0x0C018000 <= v < 0x0C2604C8:
            return v - 0x0C018000
        if 0x0035C000 <= v < 0x0035F540:
            return 0x019B88 + v - 0x0035C000
        raise ValueError(f"unmapped witness {v:#x}")

    def decode(v):
        p = phys(v)
        return next(md.disasm(image[p:p+4], v, count=1), None)

    def word(p):
        return unpack_from("<I", image, p)[0]

    def literal(v, p, x, mnemonic="ldr"):
        it = decode(v)
        need(it is not None and it.mnemonic.split(".")[0] == mnemonic, f"literal {v:#x}")
        o = it.operands[-1]
        need(o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC, f"PC literal {v:#x}")
        need(phys(((v+4) & ~3)+o.mem.disp) == p and word(p) == x, f"value {v:#x}")

    for line in OPS.strip().splitlines():
        p, m, o = line.split(maxsplit=2)
        it = decode(int(p, 16))
        need(it is not None and (it.mnemonic, it.op_str) == (m, o), line)
    for v,p,x in (
        (0x0C0F79E6,0x0DFA08,0x200CBCB4),
        (0x0C0F79E8,0x0DFA0C,0x2C1C06CC),
        (0x0C0F79F6,0x0DFA10,0x200F104C),
        (0x0C0F7294,0x0DF298,0x000C0007),
        (0x0C0F55D0,0x0DD5F8,0x200E7178),
        (0x0C0F70F6,0x0DF104,0x200CBCCC),
        (0x0C0F786A,0x0DF8B0,0x200F104C),
        (0x0C0F7452,0x0DF4CC,0x2C1B98E4),
        (0x0C0F746C,0x0DF4D0,0x200F1050),
        (0x0C0F74C2,0x0DF4D4,0x2C1B6D8C),
        (0x0C0F74C4,0x0DF4D8,0x2C1C06B0),
        (0x0C0E43DC,0x0CC440,0x200E0458),
        (0x0C0E43E0,0x0CC444,0x200DEAF4),
        (0x0C0E43F4,0x0CC448,0x200E045C),
        (0x0C0E4406,0x0CC44C,0x42480000),
        (0x0C0E4408,0x0CC450,0x3F34FDF4),
        (0x0C0E440A,0x0CC454,0x200DEAE0),
        (0x0C0E440C,0x0CC458,0x200CA788),
        (0x0C0E4460,0x0CC47C,0x200DEAE0),
        (0x0C1B5F52,0x19DF5C,0x0035EDF9),
        (0x0C1B64E2,0x19E4EC,0x0035D461),
    ):
        literal(v,p,x)
    literal(0x0C0E15B2,0x0C97C8,0x40C90FDB,"vldr")
    literal(0x0C0E1A34,0x0C9C04,0x3D4CCCCD,"vldr")

    need(0x23E104+0x200CBCB4-0x200C8180 == 0x241C38, "pair file mapping")
    first, second = unpack_from("<2I", image, 0x241C38)
    need((first, second) == (0x2C21D8C8, 0x2C21D8A8), "table pointer order")
    for p,table,slot,entry in (
        (0x2058C8,first,0,0x0C0F727C),
        (0x2058B8,second,0x10,0x0C0F7274),
        (0x2058C4,second,0x1C,0x0C0F744C),
    ):
        need(p == table + slot - 0x2C018000 and word(p) == entry+1, f"slot {p:#x}")
    need(image[0x19ED8C:0x19EDA5] == b"voice_assist_fir_process\0", "local frame name")
    need(image[0x1A86CC:0x1A86D4] == b"fir_lms\0", "registry name")
    need(image[0x1A18E4:0x1A18E8] == b"anc\0", "separate lookup name")
    off = unpack_from("<H", image, 0x0C93EA)[0]
    need(0x0C0E13E8 + 2 * off == 0x0C0E15B2, "type 3 high-pass branch")

    # Arithmetic oracle: only the nominal positive-rate, finite 50 Hz preset.
    mask = word(0x0DF298) & ((1 << 20) - 1)
    need([i for i in range(20) if mask & (1 << i)] == [0,1,2,18,19], "reducer contribution")
    a,b,c,mul = (bits(word(p)) for p in (0x01C9F4,0x01C9F8,0x01C9FC,0x01CA04))
    zero_gain_bits = int(f32(f32(f32(c/b)+a)*mul))
    need(zero_gain_bits == 0x3F800000, "exact gain at 0 dB input")
    rate, count = 32000, 240
    freq, q = (bits(word(p)) for p in (0x0CC44C,0x0CC450))
    w = 2*pi*freq/rate
    alpha, cw = sin(w)/(2*q), cos(w)
    scale = 1+alpha
    b0, b1, b2 = (1+cw)/(2*scale), -(1+cw)/scale, (1+cw)/(2*scale)
    a1, a2 = -2*cw/scale, (1-alpha)/scale

    def ideal_amplitude(angle):
        z = exp(-1j*angle)
        return abs((b0+b1*z+b2*z*z)/(1+a1*z+a2*z*z))**2

    need(ideal_amplitude(0) == 0, "ideal DC zero")
    need(isclose(ideal_amplitude(pi), 1, abs_tol=1e-12), "ideal Nyquist unity")
    need(isclose(ideal_amplitude(w), q*q, abs_tol=1e-10), "ideal two-section center gain")

    fixture = [tuple((lane,i) for i in range(count)) for lane in range(5)]
    planar = [sample for lane in fixture for sample in lane]
    need([4*(i*count) for i in range(5)] == [0,960,1920,2880,3840], "nominal byte offsets")
    need(all(planar[i*count:(i+1)*count] == list(fixture[i]) for i in range(5)), "lane order")
    need(len(planar)*4 == 4800 and count/rate == .0075, "nominal copy size and duration")
    need(all(b <= c for (_, b, _), (c, _, _) in pairwise(DATA)), "disjoint spans")
    need(sum(b-a for a,b,_ in DATA) == 121, "typed byte total")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    args = parser.parse_args()
    try:
        verify(args.unpacked.read_bytes())
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("OK: FIR-assist callback pair, five float lanes, two 50 Hz sections, 12 spans / 121 bytes")


if __name__ == "__main__":
    main()
